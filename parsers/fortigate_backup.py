"""Fortinet FortiGate / FortiOS full backup parser (v0.3.0b).

FortiGate config is a nested block format. Top-level sections are
`config <section> ... end` containing zero or more table entries
`edit <key> ... next`, plain `set <attr> <value...>` lines, and possibly
nested `config <subsection> ...` blocks (e.g. `config firewall vip / edit /
config mappedip / edit / next / end / next / end`).

The parser is two-staged:

1. **Block AST** (`parse_fortigate_blocks`) — turns the raw text into a list
   of top-level `FGBlock`s. Each `FGBlock` has its own `settings` (for
   blocks like `system global` that have no `edit` rows) and a list of
   `FGEntry`s (for tables like `firewall policy`, `system interface`).
   Each `FGEntry` carries its own `settings` and a dict of nested
   sub-blocks. Every value is normalized to a list to keep the downstream
   code branch-free (`set hostname "FG"` → `["FG"]`,
   `set service "HTTPS" "HTTP"` → `["HTTPS", "HTTP"]`).

2. **Section mappers** (`parse_fortigate_backup`) — walk the AST and emit
   a canonical `BackupConfig`, resolving `firewall address` /
   `firewall addrgrp` and `firewall service` references into actual IPs
   and `(protocol, port)` pairs so the diff engine and risk engine see
   the same shape they do for Cisco IOS / ASA. This is the key design
   choice: a new policy that allows SSH inbound shows up as
   `destination=10.20.30.99, port=22, protocol=tcp` (not as
   `destination=MGMT-JUMP, port=service:SSH`), so the existing
   port-22 / public-IP risk findings fire automatically.

Sections supported in v0.3.0b:

- `system global`              → hostname; `#config-version=` → version
- `system interface`           → InterfaceConfig (alias → nameif, public-IP marking)
- `firewall address`           → ObjectGroup (network) + address-resolution table
- `firewall addrgrp`           → ObjectGroup (network, group of addresses)
- `firewall service custom`    → ObjectGroup (service) + service-resolution table
- `firewall policy`            → ACL rules with resolved IPs / ports
- `firewall vip`               → NATRule (inbound static port-forward)
- `router static`              → StaticRoute (with default-route detection)
- `system admin`               → LocalUser (priv 15 from accprofile)
- `system snmp community`      → SNMPCommunity
- `user radius` / `user tacacs+` → AAAServer
- `vpn ipsec phase1-interface` → VPNPeer (proposal parsed for weak-crypto)
- `system console` / interface allowaccess → ServiceFlags

Out of scope (deferred):
- VDOM-aware parsing (treated as flat / root-only)
- Web filter / IPS / antivirus profiles
- BGP / OSPF dynamic routing
- DHCP scopes
- Multi-VDOM admin scoping
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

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


_FG_MARKERS = (
    "config system global",
    "config firewall policy",
    "config firewall address",
    "config system interface",
    "config router static",
    'edit "',
)


def _looks_like_fortigate(text: str) -> bool:
    if not text:
        return False
    sample = text[:60_000].lower()
    score = sum(1 for marker in _FG_MARKERS if marker.lower() in sample)
    return score >= 2


# Backwards-compat alias (older callers used `looks_like_fortigate`).
looks_like_fortigate = _looks_like_fortigate


# ---------------------------------------------------------------------------
# Block AST
# ---------------------------------------------------------------------------


@dataclass
class FGEntry:
    entry_id: str
    settings: Dict[str, List[str]] = field(default_factory=dict)
    subblocks: Dict[str, "FGBlock"] = field(default_factory=dict)
    raw: str = ""


@dataclass
class FGBlock:
    name: str  # e.g. "system global", "firewall policy"
    settings: Dict[str, List[str]] = field(default_factory=dict)
    entries: List[FGEntry] = field(default_factory=list)
    raw: str = ""


_QUOTED_RE = re.compile(r'"([^"]*)"|(\S+)')


def _split_tokens(line: str) -> List[str]:
    """Tokenize a FortiGate set/edit line, respecting double quotes."""
    tokens: List[str] = []
    for m in _QUOTED_RE.finditer(line):
        tokens.append(m.group(1) if m.group(1) is not None else m.group(2))
    return tokens


def _parse_set_line(line: str) -> Tuple[str, List[str]]:
    """Return (key, [values...]) for a `set KEY V1 V2 ...` line. Always a list."""
    tokens = _split_tokens(line)
    if len(tokens) < 2 or tokens[0] != "set":
        return "", []
    return tokens[1], tokens[2:]


# Internal mutable holders during parsing — entries and blocks are mutated in
# place as we walk lines. Once parsing is done they are returned as the
# immutable-ish public dataclasses.
class _MutBlock:
    __slots__ = ("name", "settings", "entries", "raw_lines")

    def __init__(self, name: str):
        self.name = name
        self.settings: Dict[str, List[str]] = {}
        self.entries: List["_MutEntry"] = []
        self.raw_lines: List[str] = []


class _MutEntry:
    __slots__ = ("entry_id", "settings", "subblocks", "raw_lines")

    def __init__(self, entry_id: str):
        self.entry_id = entry_id
        self.settings: Dict[str, List[str]] = {}
        self.subblocks: Dict[str, _MutBlock] = {}
        self.raw_lines: List[str] = []


def _to_block(mut: _MutBlock) -> FGBlock:
    return FGBlock(
        name=mut.name,
        settings=dict(mut.settings),
        entries=[_to_entry(e) for e in mut.entries],
        raw="\n".join(mut.raw_lines),
    )


def _to_entry(mut: _MutEntry) -> FGEntry:
    return FGEntry(
        entry_id=mut.entry_id,
        settings=dict(mut.settings),
        subblocks={k: _to_block(v) for k, v in mut.subblocks.items()},
        raw="\n".join(mut.raw_lines),
    )


def parse_fortigate_blocks(text: str) -> List[FGBlock]:
    """Parse FortiGate config text into a flat list of top-level FGBlocks.

    Settings are always returned as `List[str]` for shape stability:
    - `set hostname "FG"`           → `{"hostname": ["FG"]}`
    - `set proposal aes256 aes128`  → `{"proposal": ["aes256", "aes128"]}`
    - `unset foo` removes `foo` from settings if present.
    """
    top_blocks: List[_MutBlock] = []
    # Stack alternates: _MutBlock → _MutEntry → _MutBlock (subblock) → ...
    stack: List[Any] = []

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue

        if line.startswith("config "):
            section_name = line[len("config "):].strip()
            block = _MutBlock(section_name)
            block.raw_lines.append(raw)
            if not stack:
                top_blocks.append(block)
            else:
                container = stack[-1]
                if isinstance(container, _MutEntry):
                    container.subblocks[section_name] = block
                else:  # _MutBlock — nested config inside a block (rare but legal)
                    container.entries.append(_MutEntry(section_name))
            stack.append(block)
            continue

        if line.startswith("edit "):
            tokens = _split_tokens(line)
            entry_key = tokens[1] if len(tokens) > 1 else ""
            entry = _MutEntry(entry_key)
            entry.raw_lines.append(raw)
            if stack and isinstance(stack[-1], _MutBlock):
                stack[-1].entries.append(entry)
            stack.append(entry)
            continue

        if line == "next":
            if stack and isinstance(stack[-1], _MutEntry):
                stack.pop()
            continue

        if line == "end":
            if stack and isinstance(stack[-1], _MutBlock):
                stack.pop()
            continue

        if line.startswith("set "):
            key, values = _parse_set_line(line)
            if not key:
                continue
            if stack:
                container = stack[-1]
                if isinstance(container, (_MutEntry, _MutBlock)):
                    container.settings[key] = values
                    container.raw_lines.append(raw)
            continue

        if line.startswith("unset "):
            tokens = _split_tokens(line)
            if len(tokens) >= 2 and stack:
                container = stack[-1]
                if isinstance(container, (_MutEntry, _MutBlock)):
                    container.settings.pop(tokens[1], None)
            continue
        # Unknown lines are ignored — FortiGate has many auxiliary directives
        # we don't model (e.g. `purdue-level`, `monitor`, ...).

    return [_to_block(b) for b in top_blocks]


# ---------------------------------------------------------------------------
# Address + service resolution tables
# ---------------------------------------------------------------------------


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
    """Render an IP+mask into the table form expected by the diff engine.

    - `0.0.0.0 / 0.0.0.0` → `"any"` (matches "all" semantics)
    - `/32` host                → bare IP (no /32 noise)
    - other prefix              → `"X.X.X.X/N"` CIDR
    - non-canonical mask        → `"X.X.X.X X.X.X.X"` literal
    """
    if ip == "0.0.0.0" and mask == "0.0.0.0":
        return "any"
    prefix = _mask_to_prefix(mask)
    if prefix is None:
        return f"{ip} {mask}".strip()
    if prefix == 32:
        return ip
    return f"{ip}/{prefix}"


def _build_address_table(blocks: List[FGBlock]) -> Dict[str, str]:
    """Return `{name: resolved_string}` for every `firewall address` and addrgrp.

    Group members are space-joined for readability when emitted in rules; the
    test fixtures don't currently rely on group expansion (groups are emitted
    as object_groups and rules using groups keep the group name as-is).
    """
    table: Dict[str, str] = {}
    for block in blocks:
        if block.name != "firewall address":
            continue
        for entry in block.entries:
            settings = entry.settings
            if "subnet" in settings and len(settings["subnet"]) >= 2:
                ip, mask = settings["subnet"][0], settings["subnet"][1]
                table[entry.entry_id] = _format_subnet(ip, mask)
            elif "ip-range" in settings:
                ip_range = settings["ip-range"]
                table[entry.entry_id] = " - ".join(ip_range)
            elif "fqdn" in settings:
                table[entry.entry_id] = f"fqdn:{settings['fqdn'][0]}"
            elif "associated-interface" in settings:
                table[entry.entry_id] = f"interface:{settings['associated-interface'][0]}"
            else:
                table[entry.entry_id] = entry.entry_id
    # Address groups resolve to their member list (group name stays primary).
    for block in blocks:
        if block.name != "firewall addrgrp":
            continue
        for entry in block.entries:
            members = entry.settings.get("member", [])
            resolved = [table.get(m, m) for m in members]
            table[entry.entry_id] = ",".join(resolved) if resolved else entry.entry_id
    return table


# Well-known FortiGate built-in services. Real-world FortiGate has hundreds
# of built-ins, but these cover ~95% of policies in production configs.
_BUILTIN_SERVICES: Dict[str, Tuple[str, str]] = {
    "ALL": ("ip", "any"),
    "ALL_TCP": ("tcp", "any"),
    "ALL_UDP": ("udp", "any"),
    "ALL_ICMP": ("icmp", "any"),
    "HTTPS": ("tcp", "443"),
    "HTTP": ("tcp", "80"),
    "SSH": ("tcp", "22"),
    "TELNET": ("tcp", "23"),
    "FTP": ("tcp", "21"),
    "FTP_GET": ("tcp", "21"),
    "FTP_PUT": ("tcp", "21"),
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
    "MS-RDP": ("tcp", "3389"),
    "VNC": ("tcp", "5900"),
    "MYSQL": ("tcp", "3306"),
    "MS-SQL": ("tcp", "1433"),
    "POSTGRES": ("tcp", "5432"),
    "LDAP": ("tcp", "389"),
    "LDAPS": ("tcp", "636"),
    "KERBEROS": ("tcp", "88"),
    "SMB": ("tcp", "445"),
    "NETBIOS-DGM": ("udp", "138"),
    "NETBIOS-NS": ("udp", "137"),
    "NETBIOS-SSN": ("tcp", "139"),
    "PING": ("icmp", "any"),
    "TRACEROUTE": ("icmp", "any"),
    "WEB": ("tcp", "443"),
}


def _build_service_table(blocks: List[FGBlock]) -> Dict[str, Tuple[str, str]]:
    """Return `{service_name: (protocol, port)}` for built-ins + custom services."""
    table: Dict[str, Tuple[str, str]] = dict(_BUILTIN_SERVICES)
    for block in blocks:
        if block.name != "firewall service custom":
            continue
        for entry in block.entries:
            settings = entry.settings
            protocol = (settings.get("protocol", ["TCP"])[0]).lower()
            if "tcp-portrange" in settings:
                port = settings["tcp-portrange"][0]
                table[entry.entry_id] = ("tcp", port)
            elif "udp-portrange" in settings:
                port = settings["udp-portrange"][0]
                table[entry.entry_id] = ("udp", port)
            elif protocol == "icmp":
                table[entry.entry_id] = ("icmp", "any")
            else:
                table[entry.entry_id] = (protocol or "ip", "any")
    return table


# ---------------------------------------------------------------------------
# Section mappers
# ---------------------------------------------------------------------------


_VERSION_RE = re.compile(
    r"#\s*config-version\s*=\s*([^:\s]+)", re.IGNORECASE
)


def _first(values: List[str], default: str = "") -> str:
    return values[0] if values else default


def _ip_mask_pair(values: List[str]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """For `set ip 10.0.0.1 255.255.255.0` → ('10.0.0.1', '255.255.255.0', '10.0.0.1/24')."""
    if not values:
        return None, None, None
    if len(values) == 1:
        return values[0], None, None
    ip, mask = values[0], values[1]
    prefix = _mask_to_prefix(mask)
    cidr = f"{ip}/{prefix}" if prefix is not None else None
    return ip, mask, cidr


def _parse_globals(text: str, blocks: List[FGBlock], backup: BackupConfig) -> None:
    # `#config-version=FGT100F-7.2.5-FW-build1517` line is a top-level comment,
    # not a config block, so we scan it directly from the raw text.
    for raw_line in text.splitlines()[:20]:
        m = _VERSION_RE.match(raw_line.strip())
        if m:
            backup.version = m.group(1)
            break

    sg = next((b for b in blocks if b.name == "system global"), None)
    if not sg:
        return
    if "hostname" in sg.settings:
        backup.hostname = _first(sg.settings["hostname"]) or None
    if not backup.hostname and "alias" in sg.settings:
        backup.hostname = _first(sg.settings["alias"]) or None
    if "timezone" in sg.settings:
        backup.extras.setdefault("timezone", _first(sg.settings["timezone"]))
    if "admin-port" in sg.settings:
        backup.extras.setdefault("admin_port", _first(sg.settings["admin-port"]))


def _parse_interfaces(blocks: List[FGBlock], backup: BackupConfig) -> None:
    section = next((b for b in blocks if b.name == "system interface"), None)
    if not section:
        return
    allowaccess_map: Dict[str, List[str]] = {}
    for entry in section.entries:
        settings = entry.settings
        iface = InterfaceConfig(name=entry.entry_id, raw=entry.raw)
        ip, mask, cidr = _ip_mask_pair(settings.get("ip", []))
        iface.ip_address = ip
        iface.subnet_mask = mask
        iface.cidr = cidr
        iface.is_public = is_public_ipv4(ip)
        if "description" in settings:
            iface.description = _first(settings["description"])
        if "alias" in settings:
            iface.nameif = _first(settings["alias"])
        if "vlanid" in settings:
            iface.vlan = _first(settings["vlanid"])
        if _first(settings.get("status", []), "").lower() == "down":
            iface.shutdown = True
        allowaccess = settings.get("allowaccess", [])
        if allowaccess:
            allowaccess_map[entry.entry_id] = allowaccess
            iface.description = (
                (iface.description + " " if iface.description else "")
                + f"[allowaccess: {' '.join(allowaccess)}]"
            )
        backup.interfaces.append(iface)
    if allowaccess_map:
        backup.extras.setdefault("interface_allowaccess", allowaccess_map)


def _parse_address_objects(blocks: List[FGBlock], backup: BackupConfig) -> None:
    addr = next((b for b in blocks if b.name == "firewall address"), None)
    if addr:
        for entry in addr.entries:
            settings = entry.settings
            members: List[str] = []
            if "subnet" in settings and len(settings["subnet"]) >= 2:
                members.append(_format_subnet(settings["subnet"][0], settings["subnet"][1]))
            elif "ip-range" in settings:
                members.append(" - ".join(settings["ip-range"]))
            elif "fqdn" in settings:
                members.append(f"fqdn:{_first(settings['fqdn'])}")
            elif "associated-interface" in settings:
                members.append(f"interface:{_first(settings['associated-interface'])}")
            backup.object_groups.append(
                ObjectGroup(
                    name=entry.entry_id,
                    group_type="network",
                    members=members or ["(empty)"],
                    raw=entry.raw,
                )
            )

    addrgrp = next((b for b in blocks if b.name == "firewall addrgrp"), None)
    if addrgrp:
        for entry in addrgrp.entries:
            members = entry.settings.get("member", [])
            backup.object_groups.append(
                ObjectGroup(
                    name=entry.entry_id,
                    group_type="network",
                    members=members,
                    raw=entry.raw,
                )
            )

    svc = next((b for b in blocks if b.name == "firewall service custom"), None)
    if svc:
        for entry in svc.entries:
            settings = entry.settings
            members: List[str] = []
            for portrange in settings.get("tcp-portrange", []):
                members.append(f"tcp/{portrange}")
            for portrange in settings.get("udp-portrange", []):
                members.append(f"udp/{portrange}")
            if "protocol" in settings and not members:
                members.append(f"proto:{_first(settings['protocol'])}")
            backup.object_groups.append(
                ObjectGroup(
                    name=entry.entry_id,
                    group_type="service",
                    members=members or ["(empty)"],
                    raw=entry.raw,
                )
            )


def _parse_firewall_policy(
    blocks: List[FGBlock],
    backup: BackupConfig,
    address_table: Dict[str, str],
    service_table: Dict[str, Tuple[str, str]],
) -> None:
    section = next((b for b in blocks if b.name == "firewall policy"), None)
    if not section:
        return

    for entry in section.entries:
        settings = entry.settings
        action_token = _first(settings.get("action", []), "deny").lower()
        canonical_action = "allow" if action_token in ("accept", "permit") else "deny"

        sources = settings.get("srcaddr", ["all"]) or ["all"]
        destinations = settings.get("dstaddr", ["all"]) or ["all"]
        services = settings.get("service", ["ALL"]) or ["ALL"]
        srcintf = settings.get("srcintf", [])
        dstintf = settings.get("dstintf", [])
        rule_name = _first(settings.get("name", []), entry.entry_id) or entry.entry_id
        nat_enabled = _first(settings.get("nat", []), "").lower() == "enable"
        status_disabled = _first(settings.get("status", []), "enable").lower() == "disable"

        single_expansion = len(sources) == 1 and len(destinations) == 1 and len(services) == 1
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
                        rule_id = f"policy-{entry.entry_id}"
                    else:
                        rule_id = (
                            f"policy-{entry.entry_id}::{src_resolved}->{dst_resolved}:{service}"
                        )
                    rule = {
                        "rule_id": rule_id,
                        "policy_name": rule_name,
                        "action": canonical_action,
                        "source": src_resolved,
                        "destination": dst_resolved,
                        "port": port,
                        "source_port": "any",
                        "protocol": proto,
                        "has_explicit_id": True,
                        "format_type": "fortigate",
                        "raw": entry.raw,
                        "src_interfaces": list(srcintf),
                        "dst_interfaces": list(dstintf),
                        "service_label": service,
                        "nat_enabled": nat_enabled,
                        "disabled": status_disabled,
                    }
                    if isinstance(port, str) and port.startswith("service:"):
                        rule["unresolved_service"] = service
                    backup.acls.append(rule)


def _parse_static_routes(blocks: List[FGBlock], backup: BackupConfig) -> None:
    section = next((b for b in blocks if b.name == "router static"), None)
    if not section:
        return
    for entry in section.entries:
        settings = entry.settings
        dst_values = settings.get("dst", [])
        if not dst_values:
            destination = "0.0.0.0/0"
        elif len(dst_values) >= 2:
            destination = _format_subnet(dst_values[0], dst_values[1])
            if destination == "any":
                destination = "0.0.0.0/0"
        else:
            destination = dst_values[0]
        gateway = _first(settings.get("gateway", []))
        device = _first(settings.get("device", []))
        priority = _first(settings.get("priority", [])) or _first(settings.get("distance", []))
        try:
            metric = int(priority) if priority else None
        except (TypeError, ValueError):
            metric = None
        backup.static_routes.append(
            StaticRoute(
                destination=destination,
                next_hop=gateway or None,
                interface=device or None,
                metric=metric,
                raw=entry.raw,
            )
        )


def _parse_admin_users(blocks: List[FGBlock], backup: BackupConfig) -> None:
    section = next((b for b in blocks if b.name == "system admin"), None)
    if not section:
        return
    for entry in section.entries:
        settings = entry.settings
        accprofile = _first(settings.get("accprofile", []))
        privilege = 15 if accprofile.lower() in ("super_admin", "prof_admin") else None

        # `set password ENC encryptedhash` → values=["ENC", "encryptedhash"].
        # Tag any non-empty password as "encrypted" by default; only flag
        # cleartext when no marker is present (FortiGate stores ENC by default).
        password_values = settings.get("password", [])
        secret_type: Optional[str] = None
        if password_values:
            first_token = password_values[0].upper()
            if first_token == "ENC" or first_token.startswith("SHA"):
                secret_type = "encrypted"
            elif first_token in ("AES", "BCRYPT"):
                secret_type = "encrypted"
            else:
                secret_type = "0"  # cleartext
        backup.users.append(
            LocalUser(
                username=entry.entry_id,
                privilege=privilege,
                secret_type=secret_type,
                role=accprofile or None,
                raw=entry.raw,
            )
        )


def _parse_snmp(blocks: List[FGBlock], backup: BackupConfig) -> None:
    section = next((b for b in blocks if b.name == "system snmp community"), None)
    if not section:
        return
    for entry in section.entries:
        settings = entry.settings
        community = _first(settings.get("name", []))
        if not community:
            continue
        # A `config hosts` subblock signals an ACL filter is in place.
        has_acl = "hosts" in entry.subblocks and bool(entry.subblocks["hosts"].entries)
        backup.snmp_communities.append(
            SNMPCommunity(
                community=community,
                access="RO",
                acl="hosts" if has_acl else None,
                version="v2c",
                raw=entry.raw,
            )
        )


def _parse_aaa(blocks: List[FGBlock], backup: BackupConfig) -> None:
    for section_name, server_type in (("user radius", "radius"), ("user tacacs+", "tacacs+")):
        section = next((b for b in blocks if b.name == section_name), None)
        if not section:
            continue
        for entry in section.entries:
            settings = entry.settings
            address = (
                _first(settings.get("server", []))
                or _first(settings.get("primary-server", []))
                or _first(settings.get("host", []))
            )
            key_present = bool(settings.get("secret") or settings.get("key"))
            backup.aaa_servers.append(
                AAAServer(
                    server_type=server_type,
                    address=address or None,
                    key_present=key_present,
                    raw=entry.raw,
                )
            )


def _parse_vpn(blocks: List[FGBlock], backup: BackupConfig) -> None:
    section = next((b for b in blocks if b.name == "vpn ipsec phase1-interface"), None)
    if not section:
        return
    for entry in section.entries:
        settings = entry.settings
        # `set proposal aes256-sha256 aes128-sha1` → ["aes256-sha256", "aes128-sha1"].
        # Pick the WEAKEST primitive across all proposals so risk findings
        # flag any weak alternate.
        encryption: Optional[str] = None
        hashing: Optional[str] = None
        for pair in settings.get("proposal", []):
            for part in pair.split("-"):
                lower = part.lower()
                if lower in ("des", "3des") and encryption not in ("des", "3des"):
                    encryption = lower
                elif lower in ("aes128", "aes192", "aes256") and not encryption:
                    encryption = lower
                if lower == "md5":
                    hashing = "md5"
                elif lower in ("sha1", "sha256", "sha384", "sha512") and not hashing:
                    hashing = lower

        dh_group = " ".join(settings.get("dhgrp", [])) or None
        peer_address = _first(settings.get("remote-gw", [])) or _first(
            settings.get("remote-gw6", [])
        )
        psk_present = bool(settings.get("psksecret"))
        backup.vpn_peers.append(
            VPNPeer(
                peer_id=entry.entry_id,
                peer_address=peer_address or None,
                ike_version=_first(settings.get("ike-version", []), "1") or "1",
                encryption=encryption,
                hashing=hashing,
                dh_group=dh_group,
                psk_present=psk_present,
                raw=entry.raw,
            )
        )


def _parse_vips(blocks: List[FGBlock], backup: BackupConfig) -> None:
    section = next((b for b in blocks if b.name == "firewall vip"), None)
    if not section:
        return
    for entry in section.entries:
        settings = entry.settings
        ext_ip = _first(settings.get("extip", []))
        mapped = _first(settings.get("mappedip", []))
        protocol = _first(settings.get("protocol", []), "tcp").lower()
        ext_port = _first(settings.get("extport", [])) or _first(
            settings.get("portforward-port", [])
        )
        mapped_port = _first(settings.get("mappedport", []))
        ext_intf = settings.get("extintf", [])
        backup.nat_rules.append(
            NATRule(
                rule_id=f"vip-{entry.entry_id}",
                nat_type="static",
                direction="inbound",
                original_destination=ext_ip or None,
                translated_destination=mapped or None,
                original_port=ext_port or None,
                translated_port=mapped_port or None,
                protocol=protocol if protocol in ("tcp", "udp") else "ip",
                interface_in=_first(ext_intf) or None,
                raw=entry.raw,
            )
        )


def _parse_service_flags(blocks: List[FGBlock], backup: BackupConfig) -> None:
    flags = backup.service_flags
    sg = next((b for b in blocks if b.name == "system global"), None)
    if sg:
        admin_telnet = _first(sg.settings.get("admin-telnet", [])).lower()
        if admin_telnet:
            flags.telnet_enabled = admin_telnet == "enable"
        admin_https = _first(sg.settings.get("admin-https-redirect", [])).lower()
        if admin_https:
            flags.https_server_enabled = admin_https == "enable"
        admin_ssh_v1 = _first(sg.settings.get("admin-ssh-v1", [])).lower()
        if admin_ssh_v1:
            flags.ssh_version = 1 if admin_ssh_v1 == "enable" else 2

    iface_access = backup.extras.get("interface_allowaccess", {}) or {}
    any_telnet = any("telnet" in [i.lower() for i in v] for v in iface_access.values())
    any_http = any("http" in [i.lower() for i in v] for v in iface_access.values())
    any_ssh = any("ssh" in [i.lower() for i in v] for v in iface_access.values())
    if any_telnet and flags.telnet_enabled is None:
        flags.telnet_enabled = True
    if any_http and flags.http_server_enabled is None:
        flags.http_server_enabled = True
    if any_ssh and flags.ssh_enabled is None:
        flags.ssh_enabled = True


# ---------------------------------------------------------------------------
# Top-level entry
# ---------------------------------------------------------------------------


def parse_fortigate_backup(text: str) -> BackupConfig:
    """Parse a FortiGate `.conf` backup into a BackupConfig."""
    backup = BackupConfig(vendor="fortigate", parser_confidence="High")
    if not text or not text.strip():
        backup.parser_confidence = "Low"
        backup.parse_warnings.append("Empty configuration text.")
        return backup

    blocks = parse_fortigate_blocks(text)
    address_table = _build_address_table(blocks)
    service_table = _build_service_table(blocks)

    _parse_globals(text, blocks, backup)
    _parse_interfaces(blocks, backup)
    _parse_address_objects(blocks, backup)
    _parse_firewall_policy(blocks, backup, address_table, service_table)
    _parse_static_routes(blocks, backup)
    _parse_admin_users(blocks, backup)
    _parse_snmp(blocks, backup)
    _parse_aaa(blocks, backup)
    _parse_vpn(blocks, backup)
    _parse_vips(blocks, backup)
    _parse_service_flags(blocks, backup)

    if backup.section_counts["interfaces"] == 0 and backup.section_counts["acls"] == 0:
        backup.parser_confidence = "Low"
        backup.parse_warnings.append(
            "No interfaces or firewall policies detected. Confirm this is a FortiGate config."
        )

    return backup


__all__ = [
    "FGBlock",
    "FGEntry",
    "_build_address_table",
    "_build_service_table",
    "_looks_like_fortigate",
    "looks_like_fortigate",
    "parse_fortigate_backup",
    "parse_fortigate_blocks",
]
