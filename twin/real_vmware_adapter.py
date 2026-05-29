import ssl
from typing import Any, List

from twin.discovery_models import (
    RawInventoryBundle,
    RawVM,
    RawHost,
    RawDatastore,
    RawManagementNode,
)
from twin.inventory_normalizer import normalize_inventory
from twin.snapshot_builder import build_snapshot
from twin.stats_builder import build_stats

try:
    from pyVim.connect import SmartConnect, Disconnect
    from pyVmomi import vim
    PYVMOMI_AVAILABLE = True
except ImportError:
    SmartConnect = None
    Disconnect = None
    vim = None
    PYVMOMI_AVAILABLE = False


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        if value is None:
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _first_ip(guest) -> str:
    if guest is None:
        return ""
    ip = getattr(guest, "ipAddress", None)
    if ip:
        return str(ip)

    net_list = getattr(guest, "net", None) or []
    for net in net_list:
        ip_config = getattr(net, "ipConfig", None)
        ip_addresses = getattr(ip_config, "ipAddress", None) if ip_config else None
        if ip_addresses:
            for entry in ip_addresses:
                candidate = getattr(entry, "ipAddress", None)
                if candidate and ":" not in str(candidate):
                    return str(candidate)
    return ""


def _guest_os_name(vm_obj) -> str:
    guest = getattr(vm_obj, "guest", None)
    if guest is None:
        return "Unknown"
    full_name = getattr(guest, "guestFullName", None)
    if full_name:
        return str(full_name)
    guest_id = getattr(guest, "guestId", None)
    return str(guest_id or "Unknown")


def _power_state_name(obj) -> str:
    runtime = getattr(obj, "runtime", None)
    if runtime is None:
        return "unknown"
    state = getattr(runtime, "powerState", None)
    return str(state or "unknown")


def _network_name_from_vm(vm_obj) -> str:
    try:
        networks = getattr(vm_obj, "network", None) or []
        if networks:
            first = networks[0]
            name = getattr(first, "name", None)
            return str(name or "Unknown-Network")
    except Exception:
        pass
    return "Unknown-Network"


def _network_name_from_host(host_obj) -> str:
    try:
        network_system = getattr(host_obj.configManager, "networkSystem", None)
        if network_system:
            return "Host-Network"
    except Exception:
        pass
    return "Host-Network"


def _role_hint_from_name(name: str) -> str:
    n = str(name).lower()
    if "db" in n or "sql" in n or "postgres" in n:
        return "database"
    if "vc" in n or "vcenter" in n:
        return "management"
    if "fw" in n or "firewall" in n:
        return "firewall"
    if "router" in n:
        return "router"
    if "switch" in n:
        return "switch"
    return "server"


def _collect_objects(content, vimtype) -> List[Any]:
    container = content.viewManager.CreateContainerView(
        content.rootFolder,
        vimtype,
        True
    )
    try:
        return list(container.view)
    finally:
        container.Destroy()


def _validate_settings(settings):
    if not getattr(settings, "vmware_url", "").strip():
        raise ValueError("VMware URL is required in real mode.")
    if not getattr(settings, "vmware_username", "").strip():
        raise ValueError("VMware username is required in real mode.")
    if not getattr(settings, "vmware_password", "").strip():
        raise ValueError("VMware password is required in real mode.")


def _extract_host_from_url(url: str) -> str:
    return url.strip().replace("https://", "").replace("http://", "").split("/")[0]


def connect_service_instance(settings):
    if not PYVMOMI_AVAILABLE:
        raise RuntimeError(
            "pyVmomi is not installed. Run: py -m pip install -r requirements.txt"
        )

    host = _extract_host_from_url(settings.vmware_url)

    ssl_context = ssl.create_default_context() if settings.verify_ssl else ssl._create_unverified_context()

    try:
        service_instance = SmartConnect(
            host=host,
            user=settings.vmware_username,
            pwd=settings.vmware_password,
            sslContext=ssl_context,
        )
        return service_instance
    except Exception as exc:
        raise RuntimeError(f"VMware connection failed: {exc}") from exc


def disconnect_service_instance(service_instance):
    if service_instance is None:
        return
    try:
        Disconnect(service_instance)
    except Exception:
        pass


def test_real_vmware_connection(settings):
    _validate_settings(settings)
    service_instance = connect_service_instance(settings)
    try:
        content = service_instance.RetrieveContent()
        about = getattr(content, "about", None)
        full_name = getattr(about, "fullName", None) if about else None
        api_type = getattr(about, "apiType", None) if about else None
        version = getattr(about, "version", None) if about else None

        label = full_name or "VMware endpoint reachable"
        if api_type or version:
            label = f"{label} | apiType={api_type or 'unknown'} | version={version or 'unknown'}"
        return label
    finally:
        disconnect_service_instance(service_instance)


def _build_bundle_from_service_instance(settings, service_instance) -> RawInventoryBundle:
    content = service_instance.RetrieveContent()

    vm_objects = _collect_objects(content, [vim.VirtualMachine])
    host_objects = _collect_objects(content, [vim.HostSystem])
    datastore_objects = _collect_objects(content, [vim.Datastore])

    hosts = []
    vms = []
    datastores = []
    management_nodes = []

    management_nodes.append(
        RawManagementNode(
            node_id="vc-01",
            name="vCenter Server" if "vcenter" in settings.vmware_url.lower() else "VMware Endpoint",
            ip_address=_extract_host_from_url(settings.vmware_url),
            power_state="poweredOn",
            cpu_usage=20,
            memory_usage=35,
            storage_usage=25,
            network_name="Management",
            notes="Discovered from configured VMware endpoint",
        )
    )

    host_lookup = {}

    for host in host_objects:
        summary = getattr(host, "summary", None)
        quick_stats = getattr(summary, "quickStats", None) if summary else None

        cpu_usage = _safe_int(getattr(quick_stats, "overallCpuUsage", None), 38)
        mem_usage_mb = _safe_int(getattr(quick_stats, "overallMemoryUsage", None), 54)

        host_name = getattr(host, "name", "Unknown-Host")
        host_ip = str(host_name)

        host_id = f"host::{host_name}"
        host_lookup[str(host_name)] = host_id
        host_lookup[str(host_name).split(".")[0]] = host_id

        hosts.append(
            RawHost(
                host_id=host_id,
                name=str(host_name),
                ip_address=host_ip,
                power_state=_power_state_name(host),
                cpu_usage=min(cpu_usage, 100) if cpu_usage > 0 else 38,
                memory_usage=min(mem_usage_mb // 100, 100) if mem_usage_mb > 0 else 54,
                storage_usage=62,
                network_name=_network_name_from_host(host),
                notes="Collected from real VMware host inventory",
            )
        )

    for datastore in datastore_objects:
        summary = getattr(datastore, "summary", None)
        capacity = getattr(summary, "capacity", None) if summary else None
        free_space = getattr(summary, "freeSpace", None) if summary else None

        storage_pct = 70
        try:
            if capacity and free_space is not None and capacity > 0:
                used = capacity - free_space
                storage_pct = int((used / capacity) * 100)
        except Exception:
            storage_pct = 70

        name = getattr(datastore, "name", "Unknown-Datastore")
        datastores.append(
            RawDatastore(
                datastore_id=f"ds::{name}",
                name=str(name),
                ip_address="",
                power_state="poweredOn",
                storage_usage=max(0, min(storage_pct, 100)),
                network_name="Storage-Network",
                notes="Collected from real VMware datastore inventory",
            )
        )

    for vm_obj in vm_objects:
        summary = getattr(vm_obj, "summary", None)
        quick_stats = getattr(summary, "quickStats", None) if summary else None
        runtime = getattr(vm_obj, "runtime", None)
        guest = getattr(vm_obj, "guest", None)

        host_ref = getattr(runtime, "host", None) if runtime else None
        host_name = getattr(host_ref, "name", "") if host_ref else ""
        host_id = host_lookup.get(str(host_name), host_lookup.get(str(host_name).split(".")[0], ""))

        cpu_usage = _safe_int(getattr(quick_stats, "overallCpuUsage", None), 24)
        guest_mem_mb = _safe_int(getattr(quick_stats, "guestMemoryUsage", None), 41)

        vm_name = getattr(vm_obj, "name", "Unknown-VM")
        role_hint = _role_hint_from_name(vm_name)

        if role_hint == "database":
            labels = ["database"]
        elif role_hint == "management":
            labels = ["management"]
        else:
            labels = ["application"]

        vms.append(
            RawVM(
                vm_id=f"vm::{vm_name}",
                name=str(vm_name),
                ip_address=_first_ip(guest),
                guest_os=_guest_os_name(vm_obj),
                power_state=_power_state_name(vm_obj),
                cpu_usage=min(cpu_usage, 100) if cpu_usage > 0 else 24,
                memory_usage=min(guest_mem_mb // 100, 100) if guest_mem_mb > 0 else 41,
                storage_usage=36,
                host_id=host_id,
                network_name=_network_name_from_vm(vm_obj),
                role_hint=role_hint,
                vendor="VMware",
                labels=labels,
                model="Virtual Machine",
                notes="Collected from real VMware VM inventory",
            )
        )

    return RawInventoryBundle(
        tenant_id=settings.tenant_id,
        tenant_name=settings.tenant_name,
        environment_name="VMware Environment - Live Discovery",
        vms=vms,
        hosts=hosts,
        datastores=datastores,
        appliances=[],
        management_nodes=management_nodes,
    )


def discover_real_vmware_inventory(settings):
    _validate_settings(settings)

    service_instance = connect_service_instance(settings)
    try:
        raw_bundle = _build_bundle_from_service_instance(settings, service_instance)
    finally:
        disconnect_service_instance(service_instance)

    devices, links = normalize_inventory(raw_bundle)
    stats = build_stats(devices, links)

    return build_snapshot(
        tenant_id=raw_bundle.tenant_id,
        tenant_name=raw_bundle.tenant_name,
        environment_name=raw_bundle.environment_name,
        devices=devices,
        links=links,
        stats=stats,
    )