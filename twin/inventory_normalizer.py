from twin.discovery_models import RawInventoryBundle
from twin.models import Device, Link


def _classify_status(power_state: str) -> str:
    value = str(power_state).lower().strip()
    if value in {"poweredon", "on", "active", "running"}:
        return "Active"
    if value in {"warning", "degraded"}:
        return "Warning"
    return "Inactive"


def _health_from_metrics(cpu_usage: int, memory_usage: int, storage_usage: int, status: str) -> float:
    if status == "Inactive":
        return 0.0

    weighted_penalty = (cpu_usage * 0.30) + (memory_usage * 0.30) + (storage_usage * 0.20)
    base = 100.0 - (weighted_penalty / 2.0)

    if status == "Warning":
        base -= 8.0

    return round(max(50.0, min(99.5, base)), 1)


def _normalize_vm_role(role_hint: str) -> str:
    value = str(role_hint).lower().strip()
    valid_roles = {"server", "database", "hypervisor", "management", "firewall", "router", "switch", "storage"}
    if value in valid_roles:
        return value
    return "server"


def normalize_inventory(bundle: RawInventoryBundle):
    devices = []
    links = []

    host_ids = set()
    datastore_ids = set()
    management_ids = set()
    appliance_ids = set()

    for node in bundle.management_nodes:
        status = _classify_status(node.power_state)
        devices.append(
            Device(
                device_id=node.node_id,
                name=node.name,
                ip_address=node.ip_address,
                role="management",
                vendor=node.vendor,
                status=status,
                health_score=_health_from_metrics(node.cpu_usage, node.memory_usage, node.storage_usage, status),
                cpu_usage=node.cpu_usage,
                memory_usage=node.memory_usage,
                storage_usage=node.storage_usage,
                labels=node.labels,
                os_version=node.os_version,
                model=node.model,
                notes=node.notes,
            )
        )
        management_ids.add(node.node_id)

    for host in bundle.hosts:
        status = _classify_status(host.power_state)
        devices.append(
            Device(
                device_id=host.host_id,
                name=host.name,
                ip_address=host.ip_address,
                role="hypervisor",
                vendor=host.vendor,
                status=status,
                health_score=_health_from_metrics(host.cpu_usage, host.memory_usage, host.storage_usage, status),
                cpu_usage=host.cpu_usage,
                memory_usage=host.memory_usage,
                storage_usage=host.storage_usage,
                labels=host.labels,
                os_version=host.os_version,
                model=host.model,
                notes=host.notes,
            )
        )
        host_ids.add(host.host_id)

    for datastore in bundle.datastores:
        status = _classify_status(datastore.power_state)
        devices.append(
            Device(
                device_id=datastore.datastore_id,
                name=datastore.name,
                ip_address=datastore.ip_address,
                role="storage",
                vendor=datastore.vendor,
                status=status,
                health_score=_health_from_metrics(18, 32, datastore.storage_usage, status),
                cpu_usage=18,
                memory_usage=32,
                storage_usage=datastore.storage_usage,
                labels=datastore.labels,
                os_version=datastore.os_version,
                model=datastore.model,
                notes=datastore.notes,
            )
        )
        datastore_ids.add(datastore.datastore_id)

    for appliance in bundle.appliances:
        status = _classify_status(appliance.power_state)
        role = appliance.appliance_type
        devices.append(
            Device(
                device_id=appliance.appliance_id,
                name=appliance.name,
                ip_address=appliance.ip_address,
                role=role,
                vendor=appliance.vendor,
                status=status,
                health_score=_health_from_metrics(appliance.cpu_usage, appliance.memory_usage, appliance.storage_usage, status),
                cpu_usage=appliance.cpu_usage,
                memory_usage=appliance.memory_usage,
                storage_usage=appliance.storage_usage,
                labels=appliance.labels,
                os_version=appliance.os_version,
                model=appliance.model,
                notes=appliance.notes,
            )
        )
        appliance_ids.add(appliance.appliance_id)

    for vm in bundle.vms:
        status = _classify_status(vm.power_state)
        role = _normalize_vm_role(vm.role_hint)
        devices.append(
            Device(
                device_id=vm.vm_id,
                name=vm.name,
                ip_address=vm.ip_address,
                role=role,
                vendor=vm.vendor,
                status=status,
                health_score=_health_from_metrics(vm.cpu_usage, vm.memory_usage, vm.storage_usage, status),
                cpu_usage=vm.cpu_usage,
                memory_usage=vm.memory_usage,
                storage_usage=vm.storage_usage,
                labels=vm.labels,
                os_version=vm.guest_os,
                model=vm.model,
                notes=vm.notes,
            )
        )

        if vm.host_id in host_ids:
            links.append(
                Link(
                    source=vm.host_id,
                    target=vm.vm_id,
                    relation="vm-host",
                    status="active",
                    inferred=True,
                )
            )

    for management_node in bundle.management_nodes:
        for host in bundle.hosts:
            links.append(
                Link(
                    source=management_node.node_id,
                    target=host.host_id,
                    relation="vmware-host",
                    status="active",
                    inferred=True,
                )
            )

    for datastore in bundle.datastores:
        for host in bundle.hosts:
            links.append(
                Link(
                    source=datastore.datastore_id,
                    target=host.host_id,
                    relation="datastore",
                    status="active",
                    inferred=True,
                )
            )

    appliance_by_type = {}
    for appliance in bundle.appliances:
        appliance_by_type[appliance.appliance_type] = appliance.appliance_id

    firewall_id = appliance_by_type.get("firewall")
    router_id = appliance_by_type.get("router")
    switch_id = appliance_by_type.get("switch")

    if firewall_id and switch_id:
        links.append(Link(source=firewall_id, target=switch_id, relation="upstream", status="active", inferred=False))

    if router_id and switch_id:
        links.append(Link(source=router_id, target=switch_id, relation="core-uplink", status="active", inferred=False))

    if switch_id:
        for management_node in bundle.management_nodes:
            links.append(Link(source=switch_id, target=management_node.node_id, relation="management", status="active", inferred=True))

        for datastore in bundle.datastores:
            links.append(Link(source=switch_id, target=datastore.datastore_id, relation="storage-network", status="active", inferred=True))

        for vm in bundle.vms:
            if vm.role_hint in {"database", "server"}:
                links.append(Link(source=switch_id, target=vm.vm_id, relation="server-access", status="active", inferred=True))

    devices = _deduplicate_devices(devices)
    links = _deduplicate_links(links)

    return devices, links


def _deduplicate_devices(devices):
    seen = set()
    result = []
    for device in devices:
        if device.device_id not in seen:
            result.append(device)
            seen.add(device.device_id)
    return result


def _deduplicate_links(links):
    seen = set()
    result = []
    for link in links:
        key = (link.source, link.target, link.relation)
        reverse_key = (link.target, link.source, link.relation)

        if key in seen or reverse_key in seen:
            continue

        seen.add(key)
        result.append(link)

    return result