"""Sophos Firewall (SFOS / XG) full backup parser (v0.3.0c).

SFOS exports are XML rooted at `<Configuration>` (capital C). Two common
shapes are supported:

1. **Full backup XML** — the contents of `Configuration.xml` from a
   `tar`-extracted backup archive.
2. **API XML** — the `<Response><Configuration>...</Configuration></Response>`
   shape returned by the SFOS XML API.

Like the FortiGate parser, this is a two-stage pipeline:

1. **XML walk** — Python's stdlib `xml.etree.ElementTree`, with namespace
   stripping so element lookups don't have to know about XML namespaces.
2. **Section mappers** — emit a canonical `BackupConfig`, resolving
   `IPHost` and `Services` references into actual IPs and `(protocol, port)`
   pairs so the diff/risk engines see the same shape they do for Cisco IOS,
   Cisco ASA, and FortiGate. A new "permit SSH inbound" rule shows up as
   `destination=10.20.30.99 port=22 protocol=tcp` regardless of whether the
   change came from a Cisco ACL, a FortiGate `firewall policy`, or a Sophos
   `<FirewallRule>`.

Sections supported in v0.3.0c:

- `<System>`               → hostname, version (from SFOSVersion / DeviceName)
- `<Interface><Configuration>` → InterfaceConfig (with public-IP marking)
- `<IPHost>`               → ObjectGroup (network) + address-resolution table
- `<IPHostGroup>`          → ObjectGroup (network, group)
- `<Services>`             → ObjectGroup (service) + service-resolution table
- `<FirewallRule>`         → ACL rules with resolved IPs / ports
- `<NATRule>`              → NATRule (inbound static / SNAT / DNAT)
- `<StaticRoute>`          → StaticRoute (with default-route detection)
- `<Login>` / `<User>`     → LocalUser (Administrator profile → priv 15)
- `<SNMPCommunity>`        → SNMPCommunity
- `<RADIUSServer>` / `<TACACSServer>` → AAAServer
- `<IPSecConnection>`      → VPNPeer (encryption / hashing / DH)
- `<SystemServices>`       → ServiceFlags (SSHv1, Telnet, HTTP, HTTPS)

Out of scope (deferred to later slices):
- Web filter / IPS / antivirus profile diffing
- BGP / OSPF dynamic routing
- DHCP scopes / DDNS
- Certificates and WAF rules
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from xml.etree import ElementTree as ET

from parsers.backup_model import (
    AAAServer,
    BackupConfig,
    InterfaceConfig,
    LocalUser,
    NATRule,
    ObjectGroup,
    SNMPCommunity,
    StaticRoute,
    VPNPeer,
    is_public_ipv4,
)


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


_SOPHOS_ROOT_RE = re.compile(r"<\s*Configuration\b")
_SOPHOS_TAG_HINTS = (
    "<FirewallRule",
    "<IPHost",
    "<SystemServices",
    "<NetworkPolicy",
    "<IPSecConnection",
    "<Login",
    "<APIVersion",
    "<SFOSVersion",
)


def _looks_like_sophos(text: str) -> bool:
    if not text or not text.strip():
        return False
    sample = text[:60_000]
    if not _SOPHOS_ROOT_RE.search(sample):
        return False
    score = sum(1 for tag in _SOPHOS_TAG_HINTS if tag in sample)
    return score >= 1


# Backwards-compat alias
looks_like_sophos = _looks_like_sophos


# ---------------------------------------------------------------------------
# XML helpers
# ---------------------------------------------------------------------------


def _strip_namespaces(elem: ET.Element) -> None:
    """Remove XML namespaces in-place so `find('foo')` works without prefixes."""
    for child in elem.iter():
        if isinstance(child.tag, str) and "}" in child.tag:
            child.tag = child.tag.split("}", 1)[1]


def _parse_xml_root(text: str) -> Optional[ET.Element]:
    """Parse a Sophos XML blob, tolerating both `<Configuration>` root and
    `<Response><Configuration>...</Configuration></Response>` API shape."""
    try:
        root = ET.fromstring(text.strip())
    except ET.ParseError:
        return None
    _strip_namespaces(root)
    if root.tag == "Configuration":
        return root
    # API shape: <Response>... <Configuration>...</Configuration> ...</Response>
    config = root.find(".//Configuration")
    if config is not None:
        return config
    # Some exports use `<Login>` directly under root for partial backups —
    # fall back to the top element so partial exports still parse.
    return root


def _text(elem: Optional[ET.Element], default: str = "") -> str:
    if elem is None or elem.text is None:
        return default
    return elem.text.strip()


def _all_text(parent: Optional[ET.Element], child_tag: str) -> List[str]:
    """Return text content of every direct or nested `<child_tag>` under `parent`."""
    if parent is None:
        return []
    return [t.strip() for t in (e.text or "" for e in parent.iter(child_tag)) if t.strip()]


def _direct_text(parent: Optional[ET.Element], child_tag: str, default: str = "") -> str:
    if parent is None:
        return default
    child = parent.find(child_tag)
    return _text(child, default)


def _mask_to_prefix(mask: str) -> Optional[int]:
    parts = mask.split(".")
    if len(parts) != 4:
        return None
    try:
        bits = "".join(format(int(p), "08b") for p in parts)
    except ValueError:
        return None
    if "01" in bits:
        return None
    return bits.count("1")


def _format_subnet(ip: str, mask: str) -> str:
    """Render IP+mask: 0/0 → 'any', /32 → bare IP, else CIDR, else 'IP MASK'."""
    if ip == "0.0.0.0" and mask == "0.0.0.0":
        return "any"
    prefix = _mask_to_prefix(mask)
    if prefix is None:
        return f"{ip} {mask}".strip()
    if prefix == 32:
        return ip
    return f"{ip}/{prefix}"


# ---------------------------------------------------------------------------
# Resolution tables
# ---------------------------------------------------------------------------
#
# Sophos `<IPHost>` describes a single network object. Common HostType values:
#   - "IP"       single IP (use IPAddress)
#   - "Network"  subnet (use IPAddress + Subnet)
#   - "IPRange"  start/end (StartIP, EndIP)
#   - "FQDN"     hostname (FQDN)
#   - "IPList"   list of IPs (IPList/IP)
#
# `<IPHostGroup>` groups N IPHost names together.
#
# `<Services>` lists `<ServiceDetails><ServiceDetail>` entries, each with
# Protocol + DestinationPort (and optional SourcePort).


_SOPHOS_BUILTIN_SERVICES: Dict[str, Tuple[str, str]] = {
    "ANY": ("ip", "any"),
    "ALL": ("ip", "any"),
    "HTTPS": ("tcp", "443"),
    "HTTP": ("tcp", "80"),
    "SSH": ("tcp", "22"),
    "TELNET": ("tcp", "23"),
    "FTP": ("tcp", "21"),
    "SMTP": ("tcp", "25"),
    "SMTPS": ("tcp", "465"),
    "POP3": ("tcp", "110"),
    "POP3S": ("tcp", "995"),
    "IMAP": ("tcp", "143"),
    "IMAPS": ("tcp", "993"),
    "DNS": ("udp", "53"),
    "NTP": ("udp", "123"),
    "SNMP": ("udp", "161"),
    "TFTP": ("udp", "69"),
    "RDP": ("tcp", "3389"),
    "VNC": ("tcp", "5900"),
    "MYSQL": ("tcp", "3306"),
    "MS-SQL": ("tcp", "1433"),
    "POSTGRES": ("tcp", "5432"),
    "LDAP": ("tcp", "389"),
    "LDAPS": ("tcp", "636"),
    "SMB": ("tcp", "445"),
    "PING": ("icmp", "any"),
}


def _build_address_table(root: ET.Element) -> Dict[str, str]:
    """Return `{name: resolved_string}` for every `<IPHost>` and `<IPHostGroup>`.

    Single hosts → bare IP; networks → CIDR; 0/0 → "any"; ranges → "X - Y".
    """
    table: Dict[str, str] = {"Any": "any", "any": "any", "ANY": "any"}
    for host in root.findall(".//IPHost"):
        name = _direct_text(host, "Name")
        if not name:
            continue
        host_type = _direct_text(host, "HostType")
        ip = _direct_text(host, "IPAddress") or _direct_text(host, "IPv4Address")
        if host_type == "Network":
            mask = _direct_text(host, "Subnet") or _direct_text(host, "Netmask")
            table[name] = _format_subnet(ip or "0.0.0.0", mask or "0.0.0.0")
        elif host_type == "IPRange":
            start = _direct_text(host, "StartIPAddress") or _direct_text(host, "StartIP")
            end = _direct_text(host, "EndIPAddress") or _direct_text(host, "EndIP")
            table[name] = f"{start} - {end}".strip()
        elif host_type == "FQDN":
            fqdn = _direct_text(host, "FQDN") or _direct_text(host, "Domain")
            table[name] = f"fqdn:{fqdn}"
        else:  # default: single host IP
            table[name] = ip or name

    for grp in root.findall(".//IPHostGroup"):
        name = _direct_text(grp, "Name")
        if not name:
            continue
        members = []
        host_list = grp.find("HostList")
        if host_list is not None:
            members = [(h.text or "").strip() for h in host_list.findall("Host")]
        if not members:
            members = [(h.text or "").strip() for h in grp.findall("Host")]
        resolved = [table.get(m, m) for m in members if m]
        table[name] = ",".join(resolved) if resolved else name
    return table


def _build_service_table(root: ET.Element) -> Dict[str, Tuple[str, str]]:
    """Return `{service_name: (protocol, port)}` for built-ins + custom services."""
    table: Dict[str, Tuple[str, str]] = dict(_SOPHOS_BUILTIN_SERVICES)
    for svc in root.findall(".//Services"):
        name = _direct_text(svc, "Name")
        if not name:
            continue
        details = svc.find("ServiceDetails")
        if details is None:
            continue
        first = details.find("ServiceDetail")
        if first is None:
            continue
        protocol = (_direct_text(first, "Protocol") or "TCP").lower()
        if protocol in ("tcp", "udp"):
            port = (
                _direct_text(first, "DestinationPort")
                or _direct_text(first, "DstPort")
                or "any"
            )
            table[name] = (protocol, port)
        elif protocol == "icmp":
            table[name] = ("icmp", "any")
        else:
            table[name] = (protocol or "ip", "any")
    return table


# ---------------------------------------------------------------------------
# Section mappers
# ---------------------------------------------------------------------------


def _parse_globals(root: ET.Element, backup: BackupConfig) -> None:
    system = root.find(".//System")
    if system is not None:
        host = _direct_text(system, "Hostname") or _direct_text(system, "DeviceName")
        if host:
            backup.hostname = host
        version = (
            _direct_text(system, "SFOSVersion")
            or _direct_text(system, "Version")
            or _direct_text(system, "FirmwareVersion")
        )
        if version:
            backup.version = version
    # Some exports place hostname directly under <Configuration>
    if not backup.hostname:
        host = _direct_text(root, "Hostname") or _direct_text(root, "DeviceName")
        if host:
            backup.hostname = host
    if not backup.version:
        backup.version = _direct_text(root, "SFOSVersion") or None
        if not backup.version:
            api_version_attr = root.attrib.get("APIVersion")
            if api_version_attr:
                backup.version = f"API {api_version_attr}"


def _parse_interfaces(root: ET.Element, backup: BackupConfig) -> None:
    for iface_block in root.findall(".//Interface"):
        for cfg in iface_block.findall("Configuration"):
            name = _direct_text(cfg, "Name")
            if not name:
                continue
            ip = _direct_text(cfg, "IPAddress") or _direct_text(cfg, "IPv4Address")
            mask = _direct_text(cfg, "NetMask") or _direct_text(cfg, "Subnet")
            zone = _direct_text(cfg, "Zone")
            cidr = None
            if ip and mask:
                prefix = _mask_to_prefix(mask)
                if prefix is not None:
                    cidr = f"{ip}/{prefix}"
            iface = InterfaceConfig(
                name=name,
                description=_direct_text(cfg, "Description"),
                ip_address=ip or None,
                subnet_mask=mask or None,
                cidr=cidr,
                vlan=_direct_text(cfg, "VLANID") or None,
                shutdown=_direct_text(cfg, "Status").lower() == "disable",
                nameif=zone or None,
                is_public=is_public_ipv4(ip or ""),
                raw=ET.tostring(cfg, encoding="unicode"),
            )
            backup.interfaces.append(iface)


def _parse_address_objects(root: ET.Element, backup: BackupConfig) -> None:
    for host in root.findall(".//IPHost"):
        name = _direct_text(host, "Name")
        if not name:
            continue
        host_type = _direct_text(host, "HostType")
        members: List[str] = []
        ip = _direct_text(host, "IPAddress") or _direct_text(host, "IPv4Address")
        if host_type == "Network":
            mask = _direct_text(host, "Subnet") or _direct_text(host, "Netmask")
            members.append(_format_subnet(ip or "0.0.0.0", mask or "0.0.0.0"))
        elif host_type == "IPRange":
            start = _direct_text(host, "StartIPAddress") or _direct_text(host, "StartIP")
            end = _direct_text(host, "EndIPAddress") or _direct_text(host, "EndIP")
            members.append(f"{start} - {end}".strip())
        elif host_type == "FQDN":
            members.append(f"fqdn:{_direct_text(host, 'FQDN')}")
        else:
            members.append(ip or "(empty)")
        backup.object_groups.append(
            ObjectGroup(name=name, group_type="network",
                        members=members, raw=ET.tostring(host, encoding="unicode"))
        )

    for grp in root.findall(".//IPHostGroup"):
        name = _direct_text(grp, "Name")
        if not name:
            continue
        members = []
        host_list = grp.find("HostList")
        if host_list is not None:
            members = [(h.text or "").strip() for h in host_list.findall("Host") if (h.text or "").strip()]
        if not members:
            members = [(h.text or "").strip() for h in grp.findall("Host") if (h.text or "").strip()]
        backup.object_groups.append(
            ObjectGroup(name=name, group_type="network",
                        members=members, raw=ET.tostring(grp, encoding="unicode"))
        )

    for svc in root.findall(".//Services"):
        name = _direct_text(svc, "Name")
        if not name:
            continue
        details = svc.find("ServiceDetails")
        members = []
        if details is not None:
            for d in details.findall("ServiceDetail"):
                proto = (_direct_text(d, "Protocol") or "TCP").lower()
                port = (
                    _direct_text(d, "DestinationPort")
                    or _direct_text(d, "DstPort")
                    or "any"
                )
                members.append(f"{proto}/{port}")
        backup.object_groups.append(
            ObjectGroup(name=name, group_type="service",
                        members=members or ["(empty)"],
                        raw=ET.tostring(svc, encoding="unicode"))
        )


def _parse_firewall_rules(
    root: ET.Element,
    backup: BackupConfig,
    address_table: Dict[str, str],
    service_table: Dict[str, Tuple[str, str]],
) -> None:
    for rule in root.findall(".//FirewallRule"):
        name = _direct_text(rule, "Name") or _direct_text(rule, "RuleID") or "rule"
        action = (_direct_text(rule, "Action") or "Drop").lower()
        canonical_action = "allow" if action in ("accept", "permit", "allow") else "deny"
        status = _direct_text(rule, "Status").lower()
        disabled = status == "disable"

        # Element truthiness is deprecated; use explicit None check.
        network_policy = rule.find("NetworkPolicy")
        policy = network_policy if network_policy is not None else rule

        sources = _all_text(policy.find("SourceNetworks"), "Network")
        if not sources:
            sources = _all_text(rule, "SourceNetworks")
        if not sources:
            sources = ["Any"]

        destinations = _all_text(policy.find("DestinationNetworks"), "Network")
        if not destinations:
            destinations = _all_text(rule, "DestinationNetworks")
        if not destinations:
            destinations = ["Any"]

        services = _all_text(policy.find("Services"), "Service")
        if not services:
            services = _all_text(rule, "Services")
        if not services:
            services = ["Any"]

        src_zones = _all_text(policy.find("SourceZones"), "Zone")
        dst_zones = _all_text(policy.find("DestinationZones"), "Zone")
        rule_id_attr = rule.attrib.get("transactionid") or _direct_text(rule, "RuleID")

        single_expansion = (
            len(sources) == 1 and len(destinations) == 1 and len(services) == 1
        )
        for source in sources:
            for destination in destinations:
                for service in services:
                    src_resolved = address_table.get(source, source)
                    dst_resolved = address_table.get(destination, destination)
                    proto, port = service_table.get(
                        service.upper(),
                        service_table.get(service, ("ip", f"service:{service}")),
                    )
                    if single_expansion:
                        rule_id = f"rule-{name}"
                    else:
                        rule_id = f"rule-{name}::{src_resolved}->{dst_resolved}:{service}"
                    canonical = {
                        "rule_id": rule_id,
                        "policy_name": name,
                        "action": canonical_action,
                        "source": src_resolved.lower() if src_resolved == "any" else src_resolved,
                        "destination": dst_resolved.lower() if dst_resolved == "any" else dst_resolved,
                        "port": port,
                        "source_port": "any",
                        "protocol": proto,
                        "has_explicit_id": True,
                        "format_type": "sophos",
                        "raw": ET.tostring(rule, encoding="unicode"),
                        "src_zones": src_zones,
                        "dst_zones": dst_zones,
                        "service_label": service,
                        "disabled": disabled,
                    }
                    if rule_id_attr:
                        canonical["transaction_id"] = rule_id_attr
                    if isinstance(port, str) and port.startswith("service:"):
                        canonical["unresolved_service"] = service
                    backup.acls.append(canonical)


def _parse_nat_rules(
    root: ET.Element,
    backup: BackupConfig,
    address_table: Dict[str, str],
) -> None:
    for nat in root.findall(".//NATRule"):
        name = _direct_text(nat, "Name") or "nat"
        # SFOS distinguishes "Source NAT" / "Destination NAT" via fields.
        original_source = _all_text(nat.find("OriginalSourceNetworks"), "Network")
        translated_source = _direct_text(nat, "TranslatedSource")
        original_dest = _all_text(nat.find("OriginalDestinationNetworks"), "Network")
        translated_dest = _direct_text(nat, "TranslatedDestination")
        outbound_iface = _direct_text(nat, "OutboundInterface")
        inbound_iface = _direct_text(nat, "InboundInterface")
        services_in = _all_text(nat.find("OriginalServices"), "Service")
        services_out = _direct_text(nat, "TranslatedService")

        nat_type = "static" if translated_dest else ("dynamic" if translated_source else "static")
        direction = "inbound" if translated_dest else "outbound"

        backup.nat_rules.append(
            NATRule(
                rule_id=f"nat-{name}",
                nat_type=nat_type,
                direction=direction,
                original_source=",".join(address_table.get(s, s) for s in original_source) or None,
                translated_source=address_table.get(translated_source, translated_source) or None,
                original_destination=",".join(address_table.get(d, d) for d in original_dest) or None,
                translated_destination=address_table.get(translated_dest, translated_dest) or None,
                original_port=services_in[0] if services_in else None,
                translated_port=services_out or None,
                protocol="ip",
                interface_in=inbound_iface or None,
                interface_out=outbound_iface or None,
                raw=ET.tostring(nat, encoding="unicode"),
            )
        )


def _parse_static_routes(root: ET.Element, backup: BackupConfig) -> None:
    for sr in root.findall(".//StaticRoute"):
        destination = _direct_text(sr, "Destination") or _direct_text(sr, "Network")
        netmask = _direct_text(sr, "Netmask") or _direct_text(sr, "Subnet")
        if destination:
            dest_str = _format_subnet(destination, netmask or "0.0.0.0")
            if dest_str == "any":
                dest_str = "0.0.0.0/0"
        else:
            dest_str = "0.0.0.0/0"
        gateway = _direct_text(sr, "Gateway")
        interface = _direct_text(sr, "Interface")
        priority = _direct_text(sr, "Distance") or _direct_text(sr, "Metric")
        try:
            metric = int(priority) if priority else None
        except (TypeError, ValueError):
            metric = None
        backup.static_routes.append(
            StaticRoute(
                destination=dest_str,
                next_hop=gateway or None,
                interface=interface or None,
                metric=metric,
                raw=ET.tostring(sr, encoding="unicode"),
            )
        )


def _parse_users(root: ET.Element, backup: BackupConfig) -> None:
    """SFOS uses `<Login>` for admin users and `<User>` for regular users."""
    seen: set[str] = set()
    for elem_tag in ("Login", "User"):
        for user in root.findall(f".//{elem_tag}"):
            username = _direct_text(user, "Username") or _direct_text(user, "Name")
            if not username or username in seen:
                continue
            seen.add(username)
            profile = _direct_text(user, "Profile") or _direct_text(user, "UserType")
            privilege = (
                15 if profile.lower() in ("administrator", "admin", "super admin", "superuser")
                else None
            )
            password = _direct_text(user, "Password") or _direct_text(user, "EncryptedPassword")
            secret_type: Optional[str] = None
            if password:
                # Sophos exports passwords as encrypted hashes by default.
                secret_type = "encrypted"
            backup.users.append(
                LocalUser(
                    username=username,
                    privilege=privilege,
                    secret_type=secret_type,
                    role=profile or None,
                    raw=ET.tostring(user, encoding="unicode"),
                )
            )


def _parse_snmp(root: ET.Element, backup: BackupConfig) -> None:
    for snmp in root.findall(".//SNMPCommunity"):
        community = _direct_text(snmp, "Community") or _direct_text(snmp, "Name")
        if not community:
            continue
        access_raw = _direct_text(snmp, "Access") or _direct_text(snmp, "AccessType")
        access = "RW" if access_raw.lower() in ("rw", "read-write", "readwrite") else "RO"
        acl_hosts = _all_text(snmp.find("AuthorizedHosts"), "Host")
        backup.snmp_communities.append(
            SNMPCommunity(
                community=community,
                access=access,
                acl=",".join(acl_hosts) if acl_hosts else None,
                version="v2c",
                raw=ET.tostring(snmp, encoding="unicode"),
            )
        )


def _parse_aaa(root: ET.Element, backup: BackupConfig) -> None:
    for tag, server_type in (
        ("RADIUSServer", "radius"),
        ("AuthRADIUSServer", "radius"),
        ("TACACSServer", "tacacs+"),
        ("AuthTACACSServer", "tacacs+"),
    ):
        for srv in root.findall(f".//{tag}"):
            address = (
                _direct_text(srv, "ServerIP")
                or _direct_text(srv, "ServerAddress")
                or _direct_text(srv, "Server")
            )
            secret_present = bool(
                _direct_text(srv, "SharedSecret")
                or _direct_text(srv, "Secret")
                or _direct_text(srv, "EncryptedSharedSecret")
            )
            backup.aaa_servers.append(
                AAAServer(
                    server_type=server_type,
                    address=address or None,
                    key_present=secret_present,
                    raw=ET.tostring(srv, encoding="unicode"),
                )
            )


def _parse_vpn(root: ET.Element, backup: BackupConfig) -> None:
    for ipsec in root.findall(".//IPSecConnection"):
        name = _direct_text(ipsec, "Name") or _direct_text(ipsec, "ConnectionName") or "ipsec"
        peer = _direct_text(ipsec, "RemoteHost") or _direct_text(ipsec, "PeerAddress")
        # SFOS may expose proposal fields directly or under a Phase1 block.
        encryption = _direct_text(ipsec, "Encryption") or _direct_text(
            ipsec.find("Phase1"), "Encryption"
        ) if ipsec.find("Phase1") is not None else _direct_text(ipsec, "Encryption")
        hashing = _direct_text(ipsec, "Authentication2") or _direct_text(ipsec, "AuthHash")
        if not hashing:
            phase1 = ipsec.find("Phase1")
            if phase1 is not None:
                hashing = _direct_text(phase1, "Authentication") or _direct_text(phase1, "Hash")
        # Sophos exports sometimes have <Authentication> twice (auth method
        # AND hash). The second occurrence is the hash on Phase1. Walk all.
        if not hashing:
            for auth in ipsec.findall(".//Authentication"):
                txt = (auth.text or "").strip().lower()
                if txt in ("md5", "sha1", "sha256", "sha384", "sha512"):
                    hashing = txt
                    break
        dh_group = _direct_text(ipsec, "DHGroup") or _direct_text(ipsec, "PFSGroup")
        psk_present = bool(
            _direct_text(ipsec, "PSKKey")
            or _direct_text(ipsec, "PresharedKey")
            or _direct_text(ipsec, "EncryptedPresharedKey")
        )
        # Normalize encryption tokens (Sophos uses "AES256" vs FortiGate "aes256").
        enc_norm = (encryption or "").lower().replace("aes-256", "aes256").replace("aes-128", "aes128")
        if enc_norm.startswith("aes") and "-" in enc_norm:
            enc_norm = enc_norm.split("-", 1)[0]
        backup.vpn_peers.append(
            VPNPeer(
                peer_id=name,
                peer_address=peer or None,
                ike_version=_direct_text(ipsec, "IKEVersion") or "1",
                encryption=enc_norm or None,
                hashing=(hashing or "").lower() or None,
                dh_group=dh_group or None,
                psk_present=psk_present,
                raw=ET.tostring(ipsec, encoding="unicode"),
            )
        )


def _parse_service_flags(root: ET.Element, backup: BackupConfig) -> None:
    flags = backup.service_flags
    services_node = root.find(".//SystemServices")
    if services_node is None:
        return

    def _enabled(tag: str) -> Optional[bool]:
        val = _direct_text(services_node, tag).lower()
        if not val:
            return None
        return val in ("enable", "enabled", "on", "yes", "true")

    def _first_known(*tags: str) -> Optional[bool]:
        """Return the first non-None _enabled() result.

        We can't use `_enabled("HTTP") or _enabled("WebAdminHTTP")` because
        that would treat the legitimate `False` value (HTTP explicitly
        disabled) as missing and fall through to the next tag.
        """
        for tag in tags:
            val = _enabled(tag)
            if val is not None:
                return val
        return None

    sshv1 = _enabled("SSHv1")
    if sshv1 is True:
        flags.ssh_version = 1
    elif sshv1 is False and flags.ssh_version is None:
        flags.ssh_version = 2

    telnet = _enabled("Telnet")
    if telnet is not None:
        flags.telnet_enabled = telnet

    http = _first_known("HTTP", "WebAdminHTTP")
    if http is not None:
        flags.http_server_enabled = http

    https = _first_known("HTTPS", "WebAdminHTTPS")
    if https is not None:
        flags.https_server_enabled = https

    ssh = _first_known("SSH", "ManagementSSH")
    if ssh is not None:
        flags.ssh_enabled = ssh


# ---------------------------------------------------------------------------
# Top-level entry
# ---------------------------------------------------------------------------


def parse_sophos_backup(text: str) -> BackupConfig:
    """Parse a Sophos SFOS XML backup into a canonical BackupConfig."""
    backup = BackupConfig(vendor="sophos", parser_confidence="High")
    if not text or not text.strip():
        backup.parser_confidence = "Low"
        backup.parse_warnings.append("Empty configuration text.")
        return backup

    root = _parse_xml_root(text)
    if root is None:
        backup.parser_confidence = "Low"
        backup.parse_warnings.append(
            "Could not parse Sophos XML — input is not well-formed XML."
        )
        return backup

    address_table = _build_address_table(root)
    service_table = _build_service_table(root)

    _parse_globals(root, backup)
    _parse_interfaces(root, backup)
    _parse_address_objects(root, backup)
    _parse_firewall_rules(root, backup, address_table, service_table)
    _parse_nat_rules(root, backup, address_table)
    _parse_static_routes(root, backup)
    _parse_users(root, backup)
    _parse_snmp(root, backup)
    _parse_aaa(root, backup)
    _parse_vpn(root, backup)
    _parse_service_flags(root, backup)

    if backup.section_counts["interfaces"] == 0 and backup.section_counts["acls"] == 0:
        backup.parser_confidence = "Low"
        backup.parse_warnings.append(
            "No interfaces or firewall rules detected. Confirm this is a Sophos SFOS XML backup."
        )

    return backup


__all__ = [
    "_build_address_table",
    "_build_service_table",
    "_looks_like_sophos",
    "looks_like_sophos",
    "parse_sophos_backup",
]
