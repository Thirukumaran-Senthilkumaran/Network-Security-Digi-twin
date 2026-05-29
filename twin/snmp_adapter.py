import asyncio
from typing import List, Tuple, Dict

from twin.models import Device, Link
from twin.snapshot_builder import build_snapshot
from twin.stats_builder import build_stats

try:
    from pysnmp.hlapi.v3arch.asyncio import (
        SnmpEngine,
        CommunityData,
        UsmUserData,
        UdpTransportTarget,
        ContextData,
        ObjectType,
        ObjectIdentity,
        get_cmd,
    )
    PYSMNP_AVAILABLE = True
except ImportError:
    SnmpEngine = None
    CommunityData = None
    UsmUserData = None
    UdpTransportTarget = None
    ContextData = None
    ObjectType = None
    ObjectIdentity = None
    get_cmd = None
    PYSMNP_AVAILABLE = False


SYS_DESCR_OID = "1.3.6.1.2.1.1.1.0"
SYS_NAME_OID = "1.3.6.1.2.1.1.5.0"
SYS_UPTIME_OID = "1.3.6.1.2.1.1.3.0"
SYS_CONTACT_OID = "1.3.6.1.2.1.1.4.0"
SYS_LOCATION_OID = "1.3.6.1.2.1.1.6.0"
IF_NUMBER_OID = "1.3.6.1.2.1.2.1.0"

IF_DESCR_BASE_OID = "1.3.6.1.2.1.2.2.1.2"
IF_OPER_STATUS_BASE_OID = "1.3.6.1.2.1.2.2.1.8"

OPER_STATUS_MAP = {
    "1": "up",
    "2": "down",
    "3": "testing",
    "4": "unknown",
    "5": "dormant",
    "6": "notPresent",
    "7": "lowerLayerDown",
}


def _validate_snmp_settings(settings):
    if not getattr(settings, "network_range", "").strip():
        raise ValueError("Network Range is required for SNMP testing.")

    mode = str(settings.snmp_mode).lower().strip()
    version = str(settings.snmp_version).lower().strip()

    if mode not in {"mock", "real"}:
        raise ValueError("SNMP mode must be either 'mock' or 'real'.")

    if version not in {"v2c", "v3"}:
        raise ValueError("SNMP version must be either v2c or v3.")

    if version == "v2c":
        if not getattr(settings, "snmp_community", "").strip():
            raise ValueError("SNMP community is required for SNMP v2c.")
    else:
        if not getattr(settings, "snmp_username", "").strip():
            raise ValueError("SNMP username is required for SNMP v3.")
        if not getattr(settings, "snmp_auth_password", "").strip():
            raise ValueError("SNMP auth password is required for SNMP v3.")


def _candidate_hosts_from_settings(settings) -> List[str]:
    manual_target = str(getattr(settings, "snmp_target_ip", "")).strip()
    if manual_target:
        return [manual_target]

    cidr = str(settings.network_range).strip()
    if "/" not in cidr:
        return [cidr]

    base = cidr.split("/")[0]
    octets = base.split(".")
    if len(octets) != 4:
        raise ValueError("Only IPv4 CIDR ranges are supported in this scaffold.")

    prefix = ".".join(octets[:3])
    return [
        f"{prefix}.1",
        f"{prefix}.2",
        f"{prefix}.254",
    ]


def _build_v2c_auth(settings):
    return CommunityData(settings.snmp_community, mpModel=1)


def _build_v3_auth(settings):
    return UsmUserData(
        userName=settings.snmp_username,
        authKey=settings.snmp_auth_password,
        privKey=settings.snmp_priv_password or None,
    )


def _timeout(settings) -> int:
    try:
        return max(1, int(getattr(settings, "snmp_timeout", 1)))
    except Exception:
        return 1


def _retries(settings) -> int:
    try:
        return max(0, int(getattr(settings, "snmp_retries", 0)))
    except Exception:
        return 0


async def _snmp_get(host: str, auth, oid: str, timeout: int = 1, retries: int = 0, port: int = 161) -> Tuple[bool, str]:
    if not PYSMNP_AVAILABLE:
        raise RuntimeError("pysnmp is not installed. Run: py -m pip install -r requirements.txt")

    result = await get_cmd(
        SnmpEngine(),
        auth,
        await UdpTransportTarget.create((host, port), timeout=timeout, retries=retries),
        ContextData(),
        ObjectType(ObjectIdentity(oid)),
    )

    error_indication, error_status, error_index, var_binds = result

    if error_indication:
        return False, str(error_indication)

    if error_status:
        return False, str(error_status.prettyPrint())

    if not var_binds:
        return False, "No SNMP response data"

    value = var_binds[0][1]
    return True, str(value.prettyPrint())


async def _snmp_collect_core_oids(host: str, auth, timeout: int, retries: int) -> Dict[str, str]:
    results = {}
    checks = [
        ("sysName", SYS_NAME_OID),
        ("sysDescr", SYS_DESCR_OID),
        ("sysUpTime", SYS_UPTIME_OID),
        ("sysContact", SYS_CONTACT_OID),
        ("sysLocation", SYS_LOCATION_OID),
        ("ifNumber", IF_NUMBER_OID),
    ]

    for key, oid in checks:
        ok, value = await _snmp_get(host, auth, oid, timeout=timeout, retries=retries)
        results[key] = value if ok else ""

    return results


async def _snmp_collect_interface_summary(host: str, auth, timeout: int, retries: int, max_interfaces: int = 12) -> Dict:
    ok_ifnum, ifnum_value = await _snmp_get(host, auth, IF_NUMBER_OID, timeout=timeout, retries=retries)
    if not ok_ifnum:
        return {"interfaces": [], "up_count": 0, "down_count": 0}

    try:
        if_number = int(str(ifnum_value).strip())
    except Exception:
        if_number = 0

    if_number = max(0, min(if_number, max_interfaces))
    interfaces = []

    for index in range(1, if_number + 1):
        ok_descr, descr = await _snmp_get(host, auth, f"{IF_DESCR_BASE_OID}.{index}", timeout=timeout, retries=retries)
        ok_status, status = await _snmp_get(host, auth, f"{IF_OPER_STATUS_BASE_OID}.{index}", timeout=timeout, retries=retries)

        if not ok_descr and not ok_status:
            continue

        status_text = OPER_STATUS_MAP.get(str(status), str(status)) if ok_status else "unknown"
        name = descr if ok_descr else f"if{index}"

        interfaces.append(
            {
                "index": str(index),
                "name": str(name),
                "status": status_text,
            }
        )

    up_count = sum(1 for item in interfaces if item["status"] == "up")
    down_count = sum(1 for item in interfaces if item["status"] == "down")

    return {
        "interfaces": interfaces,
        "up_count": up_count,
        "down_count": down_count,
    }


def _normalize_text(value: str) -> str:
    return str(value or "").strip()


def _parse_if_number(value: str) -> int:
    try:
        return int(str(value).strip())
    except Exception:
        return 0


def _parse_uptime_ticks(value: str) -> int:
    text = str(value or "").strip()
    digits = ""

    if "(" in text and ")" in text:
        inner = text.split("(", 1)[1].split(")", 1)[0]
        if inner.isdigit():
            return int(inner)

    for ch in text:
        if ch.isdigit():
            digits += ch
        elif digits:
            break

    return int(digits) if digits else 0


def _format_uptime(value: str) -> str:
    ticks = _parse_uptime_ticks(value)
    if ticks <= 0:
        return "unknown"

    total_seconds = ticks // 100
    days = total_seconds // 86400
    hours = (total_seconds % 86400) // 3600
    minutes = (total_seconds % 3600) // 60

    if days > 0:
        return f"{days}d {hours}h {minutes}m"
    if hours > 0:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def _infer_role_vendor_model(sys_name: str, sys_descr: str):
    combined = f"{sys_name} {sys_descr}".lower()

    role = "server"
    vendor = "Unknown"
    model = "SNMP Device"

    if any(token in combined for token in ["sophos", "firewall", "utm", "xgs"]):
        role = "firewall"
        vendor = "Sophos"
        model = "Firewall"
    elif any(token in combined for token in ["vyos", "router", "edgeos", "mikrotik", "juniper"]):
        role = "router"
        vendor = "Network Vendor"
        model = "Router"
    elif any(token in combined for token in ["cisco", "switch", "catalyst", "arista"]):
        role = "switch"
        vendor = "Cisco" if "cisco" in combined or "catalyst" in combined else "Network Vendor"
        model = "Switch"
    elif any(token in combined for token in ["ubuntu", "linux", "debian", "centos", "red hat", "kernel"]):
        role = "server"
        vendor = "Ubuntu" if "ubuntu" in combined else "Linux"
        model = "Linux Server"
    elif any(token in combined for token in ["windows", "microsoft"]):
        role = "server"
        vendor = "Microsoft"
        model = "Windows Server"
    elif any(token in combined for token in ["vmware", "esxi"]):
        role = "hypervisor"
        vendor = "VMware"
        model = "Hypervisor"

    return role, vendor, model


def _metrics_from_role_and_interfaces(role: str, interface_count: int, up_count: int = 0, down_count: int = 0):
    interface_count = max(interface_count, 1)

    if role == "firewall":
        cpu = min(20 + interface_count * 2, 85)
        mem = min(30 + interface_count * 2, 85)
        storage = 25
        health = 96.0
    elif role == "router":
        cpu = min(18 + interface_count * 2, 80)
        mem = min(24 + interface_count * 2, 80)
        storage = 20
        health = 95.0
    elif role == "switch":
        cpu = min(12 + interface_count, 75)
        mem = min(20 + interface_count, 75)
        storage = 18
        health = 96.0
    elif role == "hypervisor":
        cpu = 35
        mem = 48
        storage = 45
        health = 94.0
    else:
        cpu = 16 + min(interface_count, 8)
        mem = 24 + min(interface_count, 10)
        storage = 22
        health = 95.0

    if down_count > 0 and interface_count > 0:
        health = max(80.0, health - min(10.0, down_count * 1.5))

    return cpu, mem, storage, round(health, 1)


def _labels_for_real_device(role: str, interface_count: int, up_count: int, down_count: int):
    labels = ["snmp", "real"]
    if role == "firewall":
        labels += ["security", "edge"]
    elif role == "router":
        labels += ["wan", "routing"]
    elif role == "switch":
        labels += ["switching"]
    else:
        labels += ["server"]

    labels.append(f"interfaces:{interface_count}")
    labels.append(f"interfaces_up:{up_count}")
    labels.append(f"interfaces_down:{down_count}")
    return labels


def _same_subnet_24(ip_a: str, ip_b: str) -> bool:
    try:
        a = ip_a.split(".")
        b = ip_b.split(".")
        return len(a) == 4 and len(b) == 4 and a[:3] == b[:3]
    except Exception:
        return False


def _choose_attachment_target(snmp_device: Device, all_snmp_devices: List[Device]) -> str | None:
    if snmp_device.role in {"firewall", "router", "switch"}:
        return None

    switches = [d for d in all_snmp_devices if d.role == "switch"]
    if not switches:
        return None

    same_subnet = [d for d in switches if _same_subnet_24(snmp_device.ip_address, d.ip_address)]
    if same_subnet:
        return same_subnet[0].device_id

    return switches[0].device_id


def _build_interface_notes(core_data: Dict[str, str], uptime: str, interface_summary: Dict) -> str:
    interfaces = interface_summary.get("interfaces", [])
    up_count = interface_summary.get("up_count", 0)
    down_count = interface_summary.get("down_count", 0)

    lines = [
        f"Real SNMP scaffold discovery | uptime={uptime} | interfaces={len(interfaces)} | up={up_count} | down={down_count}"
    ]

    if core_data.get("sysLocation"):
        lines.append(f"Location: {core_data['sysLocation']}")
    if core_data.get("sysContact"):
        lines.append(f"Contact: {core_data['sysContact']}")

    if interfaces:
        preview = interfaces[:8]
        preview_parts = [f"{item['name']}({item['status']})" for item in preview]
        lines.append("Interface Preview: " + ", ".join(preview_parts))

    return "\n".join(lines)


async def _test_real_snmp_async(settings) -> str:
    version = str(settings.snmp_version).lower().strip()
    auth = _build_v2c_auth(settings) if version == "v2c" else _build_v3_auth(settings)
    timeout = _timeout(settings)
    retries = _retries(settings)

    candidates = _candidate_hosts_from_settings(settings)
    attempted = []

    for host in candidates:
        data = await _snmp_collect_core_oids(host, auth, timeout, retries)

        if data.get("sysName") or data.get("sysDescr"):
            sys_name = data.get("sysName") or "Unknown SNMP device"
            sys_descr = data.get("sysDescr") or "sysDescr unavailable"
            uptime = _format_uptime(data.get("sysUpTime", ""))
            if_count = _parse_if_number(data.get("ifNumber", ""))

            iface_summary = await _snmp_collect_interface_summary(host, auth, timeout, retries)
            up_count = iface_summary.get("up_count", 0)
            down_count = iface_summary.get("down_count", 0)

            return (
                f"SNMP reachable on {host} | "
                f"sysName={sys_name} | "
                f"sysDescr={sys_descr} | "
                f"uptime={uptime} | "
                f"ifNumber={if_count} | "
                f"ifUp={up_count} | "
                f"ifDown={down_count}"
            )

        attempted.append(f"{host}: No SNMP response received before timeout")

    raise RuntimeError(
        "SNMP polling failed on configured scaffold targets. "
        f"Attempts: {' | '.join(attempted)}"
    )


def test_snmp_connection(settings):
    if not settings.snmp_enabled:
        raise ValueError("SNMP is disabled for this tenant.")

    _validate_snmp_settings(settings)

    mode = str(settings.snmp_mode).lower().strip()
    version = str(settings.snmp_version).lower().strip()

    if mode == "mock":
        target = settings.snmp_target_ip.strip() or settings.network_range
        return f"SNMP mock mode ready | version={version} | target={target}"

    return asyncio.run(_test_real_snmp_async(settings))


def _mock_snmp_devices_for_tenant(tenant_id: str):
    if tenant_id == "acme-corp":
        return [
            Device(
                device_id="snmp-fw-01",
                name="Edge Firewall",
                ip_address="192.168.1.2",
                role="firewall",
                vendor="Sophos",
                status="Active",
                health_score=97.5,
                cpu_usage=21,
                memory_usage=38,
                storage_usage=40,
                labels=["snmp", "security", "edge", "interfaces:8", "interfaces_up:7", "interfaces_down:1"],
                os_version="SFOS 20",
                model="Sophos Virtual Firewall",
                notes="Mock SNMP-discovered firewall\nLocation: Branch Edge\nContact: NetOps\nInterface Preview: port1(up), port2(up), port3(down)",
            ),
            Device(
                device_id="snmp-rt-01",
                name="WAN Router",
                ip_address="192.168.1.254",
                role="router",
                vendor="VyOS",
                status="Active",
                health_score=96.2,
                cpu_usage=24,
                memory_usage=33,
                storage_usage=22,
                labels=["snmp", "wan", "routing", "interfaces:4", "interfaces_up:3", "interfaces_down:1"],
                os_version="1.4",
                model="Virtual Router",
                notes="Mock SNMP-discovered router\nLocation: WAN Rack\nContact: NetOps\nInterface Preview: eth0(up), eth1(up), eth2(down)",
            ),
            Device(
                device_id="snmp-sw-01",
                name="Access Switch",
                ip_address="192.168.1.1",
                role="switch",
                vendor="Cisco",
                status="Active",
                health_score=97.0,
                cpu_usage=15,
                memory_usage=27,
                storage_usage=18,
                labels=["snmp", "switching", "access", "interfaces:24", "interfaces_up:18", "interfaces_down:6"],
                os_version="IOS-XE",
                model="Catalyst Virtual",
                notes="Mock SNMP-discovered switch\nLocation: Access Closet\nContact: NetOps\nInterface Preview: Gi0/1(up), Gi0/2(up), Gi0/3(down)",
            ),
        ]

    if tenant_id == "techstart":
        return [
            Device(
                device_id="snmp-fw-01",
                name="Edge Firewall",
                ip_address="10.10.10.2",
                role="firewall",
                vendor="Sophos",
                status="Warning",
                health_score=91.8,
                cpu_usage=36,
                memory_usage=49,
                storage_usage=41,
                labels=["snmp", "security", "edge", "interfaces:8", "interfaces_up:6", "interfaces_down:2"],
                os_version="SFOS 20",
                model="Sophos Virtual Firewall",
                notes="Mock SNMP-discovered firewall with elevated usage",
            ),
            Device(
                device_id="snmp-sw-01",
                name="Access Switch",
                ip_address="10.10.10.1",
                role="switch",
                vendor="Cisco",
                status="Active",
                health_score=95.4,
                cpu_usage=22,
                memory_usage=31,
                storage_usage=19,
                labels=["snmp", "switching", "access", "interfaces:24", "interfaces_up:20", "interfaces_down:4"],
                os_version="IOS-XE",
                model="Catalyst Virtual",
                notes="Mock SNMP-discovered switch",
            ),
        ]

    if tenant_id == "global-logistics":
        return [
            Device(
                device_id="snmp-fw-01",
                name="Edge Firewall",
                ip_address="172.16.20.2",
                role="firewall",
                vendor="Sophos",
                status="Active",
                health_score=96.9,
                cpu_usage=23,
                memory_usage=35,
                storage_usage=37,
                labels=["snmp", "security", "edge", "interfaces:8", "interfaces_up:8", "interfaces_down:0"],
                os_version="SFOS 20",
                model="Sophos Virtual Firewall",
                notes="Mock SNMP-discovered firewall",
            ),
            Device(
                device_id="snmp-sw-01",
                name="Access Switch",
                ip_address="172.16.20.1",
                role="switch",
                vendor="Cisco",
                status="Active",
                health_score=96.1,
                cpu_usage=18,
                memory_usage=28,
                storage_usage=18,
                labels=["snmp", "switching", "access", "interfaces:24", "interfaces_up:22", "interfaces_down:2"],
                os_version="IOS-XE",
                model="Catalyst Virtual",
                notes="Mock SNMP-discovered switch",
            ),
        ]

    return []


def _links_from_devices(snmp_devices):
    ids = {device.role: device.device_id for device in snmp_devices}
    links = []

    if "firewall" in ids and "switch" in ids:
        links.append(Link(source=ids["firewall"], target=ids["switch"], relation="snmp-upstream", status="active", inferred=False))
    if "router" in ids and "switch" in ids:
        links.append(Link(source=ids["router"], target=ids["switch"], relation="snmp-core-uplink", status="active", inferred=False))

    for device in snmp_devices:
        attach_target = _choose_attachment_target(device, snmp_devices)
        if attach_target:
            links.append(
                Link(
                    source=attach_target,
                    target=device.device_id,
                    relation="snmp-server-access",
                    status="active",
                    inferred=True,
                )
            )

    return links


async def _discover_real_snmp_async(settings):
    version = str(settings.snmp_version).lower().strip()
    auth = _build_v2c_auth(settings) if version == "v2c" else _build_v3_auth(settings)
    timeout = _timeout(settings)
    retries = _retries(settings)

    candidates = _candidate_hosts_from_settings(settings)
    devices = []

    for host in candidates:
        data = await _snmp_collect_core_oids(host, auth, timeout, retries)

        sys_name = _normalize_text(data.get("sysName"))
        sys_descr = _normalize_text(data.get("sysDescr"))

        if not sys_name and not sys_descr:
            continue

        interface_count = _parse_if_number(data.get("ifNumber", ""))
        uptime = _format_uptime(data.get("sysUpTime", ""))

        iface_summary = await _snmp_collect_interface_summary(host, auth, timeout, retries)
        up_count = iface_summary.get("up_count", 0)
        down_count = iface_summary.get("down_count", 0)

        role, vendor, model = _infer_role_vendor_model(sys_name or host, sys_descr)
        cpu, mem, storage, health = _metrics_from_role_and_interfaces(role, interface_count, up_count, down_count)
        labels = _labels_for_real_device(role, interface_count, up_count, down_count)

        display_name = sys_name or host
        notes = _build_interface_notes(data, uptime, iface_summary)

        devices.append(
            Device(
                device_id=f"snmp::{host}",
                name=display_name,
                ip_address=host,
                role=role,
                vendor=vendor,
                status="Active",
                health_score=health,
                cpu_usage=cpu,
                memory_usage=mem,
                storage_usage=storage,
                labels=labels,
                os_version=sys_descr or "Unknown SNMP device",
                model=model,
                notes=notes,
            )
        )

    return devices


def discover_snmp_inventory(settings):
    if not settings.snmp_enabled:
        return build_snapshot(
            tenant_id=settings.tenant_id,
            tenant_name=settings.tenant_name,
            environment_name="SNMP Discovery Disabled",
            devices=[],
            links=[],
            stats=build_stats([], []),
        )

    _validate_snmp_settings(settings)

    if str(settings.snmp_mode).lower().strip() == "real":
        devices = asyncio.run(_discover_real_snmp_async(settings))
        links = _links_from_devices(devices)
        stats = build_stats(devices, links)
        return build_snapshot(
            tenant_id=settings.tenant_id,
            tenant_name=settings.tenant_name,
            environment_name="SNMP Real Discovery",
            devices=devices,
            links=links,
            stats=stats,
        )

    devices = _mock_snmp_devices_for_tenant(settings.tenant_id)
    links = _links_from_devices(devices)
    stats = build_stats(devices, links)

    return build_snapshot(
        tenant_id=settings.tenant_id,
        tenant_name=settings.tenant_name,
        environment_name="SNMP Discovery Overlay",
        devices=devices,
        links=links,
        stats=stats,
    )