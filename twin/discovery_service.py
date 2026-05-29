from twin.models import Link
from twin.storage import load_all_settings, save_snapshot
from twin.vmware_adapter import discover_vmware_inventory
from twin.real_vmware_adapter import discover_real_vmware_inventory
from twin.snmp_adapter import discover_snmp_inventory
from twin.ssh_adapter import apply_ssh_enrichment_to_devices
from twin.snapshot_builder import build_snapshot
from twin.stats_builder import build_stats
from twin.baseline_store import persist_snapshot_baselines


NETWORK_DEVICE_ROLES = {"firewall", "router", "switch"}
VMWARE_PRIMARY_ROLES = {"hypervisor", "management", "storage", "server", "database"}


def _device_priority(device):
    role = str(device.role).lower().strip()
    if role in NETWORK_DEVICE_ROLES:
        return 3
    if role in VMWARE_PRIMARY_ROLES:
        return 2
    return 1


def _same_subnet_24(ip_a: str, ip_b: str) -> bool:
    try:
        a = ip_a.split(".")
        b = ip_b.split(".")
        return len(a) == 4 and len(b) == 4 and a[:3] == b[:3]
    except Exception:
        return False


def _merge_devices(base_devices, overlay_devices):
    merged_by_id = {device.device_id: device for device in base_devices}

    def _find_existing_by_ip(ip_address):
        if not ip_address:
            return None
        for existing in merged_by_id.values():
            if existing.ip_address and existing.ip_address == ip_address:
                return existing
        return None

    for overlay in overlay_devices:
        if overlay.device_id in merged_by_id:
            merged_by_id[overlay.device_id] = overlay
            continue

        existing_same_ip = _find_existing_by_ip(overlay.ip_address)
        if not existing_same_ip:
            merged_by_id[overlay.device_id] = overlay
            continue

        existing_priority = _device_priority(existing_same_ip)
        overlay_priority = _device_priority(overlay)

        if overlay_priority > existing_priority:
            del merged_by_id[existing_same_ip.device_id]
            merged_by_id[overlay.device_id] = overlay

    return list(merged_by_id.values())


def _best_switch_attachment_for_device(device, devices):
    if str(device.role).lower().strip() in NETWORK_DEVICE_ROLES:
        return None

    switches = [d for d in devices if str(d.role).lower().strip() == "switch"]
    if not switches:
        return None

    same_subnet = [d for d in switches if _same_subnet_24(device.ip_address, d.ip_address)]
    if same_subnet:
        return same_subnet[0].device_id

    return switches[0].device_id


def _merge_links(base_links, overlay_links, valid_device_ids, final_devices):
    merged = []
    seen = set()

    def add_link(link):
        if link.source not in valid_device_ids or link.target not in valid_device_ids:
            return

        key = (link.source, link.target, link.relation)
        reverse_key = (link.target, link.source, link.relation)

        if key in seen or reverse_key in seen:
            return

        seen.add(key)
        merged.append(link)

    for link in base_links:
        add_link(link)

    for link in overlay_links:
        add_link(link)

    existing_link_pairs = {(l.source, l.target) for l in merged} | {(l.target, l.source) for l in merged}

    for device in final_devices:
        attach_target = _best_switch_attachment_for_device(device, final_devices)
        if not attach_target:
            continue

        pair = (attach_target, device.device_id)
        reverse_pair = (device.device_id, attach_target)

        if pair in existing_link_pairs or reverse_pair in existing_link_pairs:
            continue

        inferred_link = Link(
            source=attach_target,
            target=device.device_id,
            relation="inferred-access",
            status="active",
            inferred=True,
        )
        add_link(inferred_link)
        existing_link_pairs.add(pair)
        existing_link_pairs.add(reverse_pair)

    return merged


def run_discovery_for_tenant(tenant_id: str):
    settings_map = load_all_settings()

    if tenant_id not in settings_map:
        raise ValueError(f"No settings found for tenant: {tenant_id}")

    settings = settings_map[tenant_id]
    mode = str(settings.discovery_mode).lower().strip()

    if mode == "real":
        vmware_snapshot = discover_real_vmware_inventory(settings)
    else:
        vmware_snapshot = discover_vmware_inventory(settings)

    final_devices = list(vmware_snapshot.devices)
    final_links = list(vmware_snapshot.links)
    environment_name = vmware_snapshot.environment_name

    if settings.snmp_enabled:
        snmp_snapshot = discover_snmp_inventory(settings)
        final_devices = _merge_devices(final_devices, snmp_snapshot.devices)

        valid_ids = {device.device_id for device in final_devices}
        final_links = _merge_links(final_links, snmp_snapshot.links, valid_ids, final_devices)

        if snmp_snapshot.devices:
            environment_name = f"{vmware_snapshot.environment_name} + SNMP Overlay"

    if settings.ssh_enabled:
        final_devices = apply_ssh_enrichment_to_devices(final_devices, settings)
        environment_name = f"{environment_name} + SSH Read-Only"

    final_stats = build_stats(final_devices, final_links)

    final_snapshot = build_snapshot(
        tenant_id=settings.tenant_id,
        tenant_name=settings.tenant_name,
        environment_name=environment_name,
        devices=final_devices,
        links=final_links,
        stats=final_stats,
    )

    save_snapshot(final_snapshot)
    baseline_summary = persist_snapshot_baselines(final_snapshot)

    return {
        "snapshot": final_snapshot,
        "baseline_summary": baseline_summary,
    }