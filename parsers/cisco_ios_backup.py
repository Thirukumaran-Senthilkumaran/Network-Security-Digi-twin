"""Cisco IOS / IOS-XE full backup parser (v0.3.0).

Parses an entire `running-config` (or `show running` output) into a
`BackupConfig`. This is the section-aware companion to `parsers.cisco_ios`,
which only handles ACLs.

Sections supported:

- hostname
- domain-name
- version (best-effort from `version 15.2` line)
- interfaces (full block: description, ip address, vlan, shutdown, ip access-group)
- ACLs (delegated to parsers.cisco_ios.parse_cisco_ios_acls)
- NAT (`ip nat inside source static`, `ip nat inside source list ... pool ...`)
- static routes (`ip route ...`)
- local users (`username NAME [privilege N] secret|password TYPE STRING`)
- SNMP communities (`snmp-server community NAME [RO|RW] [acl]`)
- AAA / RADIUS / TACACS servers
- VPN: ISAKMP / IKE / crypto map proposals
- service flags (password-encryption, http server, telnet/ssh transport)
- object-groups (network / service)

What is NOT parsed (deferred / left for v0.3.0+):
- BGP/OSPF/EIGRP routing tables (we only flag the protocol presence)
- IPv6 specifics
- QoS class-maps / policy-maps
- Crypto map sequence-level inspection (PSK strength, peer trust)
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional

from parsers.backup_model import (
    AAAServer,
    BackupConfig,
    InterfaceConfig,
    LocalUser,
    NATRule,
    ObjectGroup,
    ServiceFlags,
    SNMPCommunity,
    StaticRoute,
    VPNPeer,
    is_public_ipv4,
)
from parsers.base import BaseParser
from parsers.cisco_ios import (
    _looks_like_cisco_ios,
    _wildcard_to_cidr_prefix,
    parse_cisco_ios_acls,
)


# ---------------------------------------------------------------------------
# Block iteration helper
# ---------------------------------------------------------------------------


def _iter_blocks(text: str):
    """Yield (header_line, body_lines) for every top-level block in a config.

    A "block" is a non-comment line at column 0 followed by zero or more
    indented (or `!`-terminated) lines. Standalone single lines yield a block
    with empty body.
    """
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("!"):
            i += 1
            continue
        if line.startswith(" ") or line.startswith("\t"):
            i += 1
            continue
        header = line
        body: List[str] = []
        i += 1
        while i < len(lines):
            nxt = lines[i]
            nxt_stripped = nxt.strip()
            if nxt.startswith(" ") or nxt.startswith("\t"):
                if not nxt_stripped or nxt_stripped.startswith("!"):
                    i += 1
                    continue
                body.append(nxt_stripped)
                i += 1
                continue
            break
        yield header, body


# ---------------------------------------------------------------------------
# Header / global parsing
# ---------------------------------------------------------------------------


_HOSTNAME_RE = re.compile(r"^hostname\s+(\S+)", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^ip\s+domain[-\s]name\s+(\S+)", re.IGNORECASE)
_VERSION_RE = re.compile(r"^version\s+(\S+)", re.IGNORECASE)


def _parse_globals(text: str, backup: BackupConfig) -> None:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("!"):
            continue
        if backup.hostname is None:
            m = _HOSTNAME_RE.match(stripped)
            if m:
                backup.hostname = m.group(1)
                continue
        if backup.domain_name is None:
            m = _DOMAIN_RE.match(stripped)
            if m:
                backup.domain_name = m.group(1)
                continue
        if backup.version is None:
            m = _VERSION_RE.match(stripped)
            if m:
                backup.version = m.group(1)
                continue


# ---------------------------------------------------------------------------
# Interfaces
# ---------------------------------------------------------------------------


_INTERFACE_HEADER_RE = re.compile(r"^interface\s+(\S+)", re.IGNORECASE)


def _mask_to_prefix(mask: str) -> Optional[int]:
    """Convert a *subnet* mask (255.255.255.0) to /24."""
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


def _parse_interface_block(header: str, body: List[str]) -> Optional[InterfaceConfig]:
    m = _INTERFACE_HEADER_RE.match(header.strip())
    if not m:
        return None
    iface = InterfaceConfig(name=m.group(1), raw=header.strip())

    for line in body:
        lower = line.lower()
        if lower.startswith("description "):
            iface.description = line[len("description "):].strip()
        elif lower.startswith("ip address "):
            tokens = line.split()
            if len(tokens) >= 4:
                iface.ip_address = tokens[2]
                iface.subnet_mask = tokens[3]
                prefix = _mask_to_prefix(tokens[3])
                if prefix is not None:
                    iface.cidr = f"{tokens[2]}/{prefix}"
                iface.is_public = is_public_ipv4(tokens[2])
        elif lower.startswith("encapsulation dot1q "):
            tokens = line.split()
            if len(tokens) >= 3:
                iface.vlan = tokens[2]
        elif lower == "shutdown":
            iface.shutdown = True
        elif lower.startswith("nameif "):
            iface.nameif = line.split(None, 1)[1].strip()
        elif lower.startswith("security-level "):
            try:
                iface.security_level = int(line.split()[1])
            except (IndexError, ValueError):
                pass
        elif lower.startswith("ip access-group "):
            tokens = line.split()
            if len(tokens) >= 4:
                if tokens[3].lower() == "in":
                    iface.acl_in = tokens[2]
                elif tokens[3].lower() == "out":
                    iface.acl_out = tokens[2]
    return iface


def _parse_interfaces(text: str, backup: BackupConfig) -> None:
    for header, body in _iter_blocks(text):
        if not _INTERFACE_HEADER_RE.match(header.strip()):
            continue
        iface = _parse_interface_block(header, body)
        if iface is not None:
            backup.interfaces.append(iface)


# ---------------------------------------------------------------------------
# Static routes
# ---------------------------------------------------------------------------


_IP_ROUTE_RE = re.compile(r"^ip\s+route\s+(.+)", re.IGNORECASE)


def _parse_static_routes(text: str, backup: BackupConfig) -> None:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("!"):
            continue
        m = _IP_ROUTE_RE.match(stripped)
        if not m:
            continue
        tokens = m.group(1).split()
        if len(tokens) < 3:
            continue

        # ip route 10.10.10.0 255.255.255.0 192.168.1.1 [metric]
        # ip route 0.0.0.0 0.0.0.0 GigabitEthernet0/0
        dest_addr = tokens[0]
        mask = tokens[1]
        prefix = _mask_to_prefix(mask)
        if prefix is None:
            destination = f"{dest_addr} {mask}"
        else:
            destination = f"{dest_addr}/{prefix}"

        next_hop_token = tokens[2]
        next_hop: Optional[str] = None
        interface_token: Optional[str] = None
        if re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", next_hop_token):
            next_hop = next_hop_token
        else:
            interface_token = next_hop_token

        metric: Optional[int] = None
        if len(tokens) >= 4:
            try:
                metric = int(tokens[3])
            except ValueError:
                metric = None

        backup.static_routes.append(
            StaticRoute(
                destination=destination,
                next_hop=next_hop,
                interface=interface_token,
                metric=metric,
                raw=stripped,
            )
        )


# ---------------------------------------------------------------------------
# NAT
# ---------------------------------------------------------------------------


_IP_NAT_STATIC_RE = re.compile(
    r"^ip\s+nat\s+inside\s+source\s+static\s+(?:(tcp|udp)\s+)?(.+)$",
    re.IGNORECASE,
)
_IP_NAT_DYN_RE = re.compile(
    r"^ip\s+nat\s+inside\s+source\s+list\s+(\S+)\s+(?:interface|pool)\s+(\S+)(?:\s+(overload))?",
    re.IGNORECASE,
)


def _parse_nat(text: str, backup: BackupConfig) -> None:
    counter = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("!"):
            continue

        m = _IP_NAT_STATIC_RE.match(stripped)
        if m:
            counter += 1
            protocol = (m.group(1) or "ip").lower()
            tail_tokens = m.group(2).split()
            # tail_tokens for tcp/udp: <inside_local_ip> <inside_port> <inside_global_ip> <outside_port>
            # tail_tokens for ip:      <inside_local_ip> <inside_global_ip>
            rule = NATRule(
                rule_id=f"nat-static-{counter}",
                nat_type="static",
                direction="inbound" if protocol in ("tcp", "udp") else "bi",
                protocol=protocol,
                raw=stripped,
            )
            if protocol in ("tcp", "udp") and len(tail_tokens) >= 4:
                rule.original_destination = tail_tokens[2]
                rule.translated_destination = tail_tokens[0]
                rule.original_port = tail_tokens[3]
                rule.translated_port = tail_tokens[1]
            elif len(tail_tokens) >= 2:
                rule.original_source = tail_tokens[0]
                rule.translated_source = tail_tokens[1]
            backup.nat_rules.append(rule)
            continue

        m = _IP_NAT_DYN_RE.match(stripped)
        if m:
            counter += 1
            backup.nat_rules.append(
                NATRule(
                    rule_id=f"nat-dyn-{counter}",
                    nat_type="pat" if m.group(3) else "dynamic",
                    direction="outbound",
                    protocol="ip",
                    interface_out=m.group(2),
                    raw=stripped,
                )
            )


# ---------------------------------------------------------------------------
# Local users
# ---------------------------------------------------------------------------


_USERNAME_RE = re.compile(
    r"^username\s+(\S+)"
    r"(?:\s+privilege\s+(\d+))?"
    r"(?:\s+(secret|password)\s+(\d+)\s+\S+)?",
    re.IGNORECASE,
)


def _parse_users(text: str, backup: BackupConfig) -> None:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("!"):
            continue
        m = _USERNAME_RE.match(stripped)
        if not m:
            continue
        backup.users.append(
            LocalUser(
                username=m.group(1),
                privilege=int(m.group(2)) if m.group(2) else None,
                secret_type=m.group(4),
                raw=stripped,
            )
        )


# ---------------------------------------------------------------------------
# SNMP
# ---------------------------------------------------------------------------


_SNMP_COMMUNITY_RE = re.compile(
    r"^snmp-server\s+community\s+(\S+)(?:\s+(RO|RW))?(?:\s+(\S+))?",
    re.IGNORECASE,
)


def _parse_snmp(text: str, backup: BackupConfig) -> None:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("!"):
            continue
        m = _SNMP_COMMUNITY_RE.match(stripped)
        if not m:
            continue
        backup.snmp_communities.append(
            SNMPCommunity(
                community=m.group(1),
                access=(m.group(2) or "RO").upper(),
                acl=m.group(3),
                version="v2c",
                raw=stripped,
            )
        )


# ---------------------------------------------------------------------------
# AAA / RADIUS / TACACS
# ---------------------------------------------------------------------------


_RADIUS_HOST_RE = re.compile(
    r"^(?:radius-server\s+host|radius\s+server\s+\S+\s*$)",
    re.IGNORECASE,
)
_TACACS_HOST_RE = re.compile(
    r"^(?:tacacs-server\s+host|tacacs\s+server\s+\S+\s*$)",
    re.IGNORECASE,
)


def _parse_aaa(text: str, backup: BackupConfig) -> None:
    """RADIUS / TACACS+ servers (legacy and modern syntax)."""
    for header, body in _iter_blocks(text):
        h = header.strip().lower()

        if h.startswith("radius-server host "):
            tokens = header.split()
            address = tokens[2] if len(tokens) >= 3 else None
            key_present = "key" in h
            backup.aaa_servers.append(
                AAAServer(server_type="radius", address=address, key_present=key_present, raw=header.strip())
            )
            continue
        if h.startswith("tacacs-server host "):
            tokens = header.split()
            address = tokens[2] if len(tokens) >= 3 else None
            key_present = "key" in h
            backup.aaa_servers.append(
                AAAServer(server_type="tacacs+", address=address, key_present=key_present, raw=header.strip())
            )
            continue
        if h.startswith("radius server ") or h.startswith("tacacs server "):
            stype = "radius" if h.startswith("radius") else "tacacs+"
            address: Optional[str] = None
            key_present = False
            for line in body:
                line_lower = line.lower()
                if line_lower.startswith("address ipv4 ") or line_lower.startswith("address "):
                    addr_tokens = line.split()
                    if len(addr_tokens) >= 3:
                        address = addr_tokens[2]
                if line_lower.startswith("key "):
                    key_present = True
            backup.aaa_servers.append(
                AAAServer(server_type=stype, address=address, key_present=key_present, raw=header.strip())
            )


# ---------------------------------------------------------------------------
# VPN (ISAKMP / IKE)
# ---------------------------------------------------------------------------


_ISAKMP_POLICY_RE = re.compile(r"^crypto\s+isakmp\s+policy\s+(\d+)", re.IGNORECASE)
_ISAKMP_PEER_RE = re.compile(
    r"^crypto\s+isakmp\s+key\s+\S+\s+address\s+(\S+)",
    re.IGNORECASE,
)


def _parse_vpn(text: str, backup: BackupConfig) -> None:
    for header, body in _iter_blocks(text):
        h = header.strip()

        m = _ISAKMP_POLICY_RE.match(h)
        if m:
            peer = VPNPeer(peer_id=f"isakmp-policy-{m.group(1)}", raw=h)
            for line in body:
                low = line.lower()
                if low.startswith("encryption "):
                    peer.encryption = line.split(None, 1)[1].strip()
                elif low.startswith("hash "):
                    peer.hashing = line.split(None, 1)[1].strip()
                elif low.startswith("group "):
                    peer.dh_group = line.split(None, 1)[1].strip()
                elif low.startswith("authentication pre-share"):
                    peer.psk_present = True
            backup.vpn_peers.append(peer)
            continue

        m = _ISAKMP_PEER_RE.match(h)
        if m:
            backup.vpn_peers.append(
                VPNPeer(
                    peer_id=f"isakmp-peer-{m.group(1)}",
                    peer_address=m.group(1),
                    psk_present=True,
                    raw=h,
                )
            )


# ---------------------------------------------------------------------------
# Service flags
# ---------------------------------------------------------------------------


def _parse_service_flags(text: str, backup: BackupConfig) -> None:
    flags = backup.service_flags
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("!"):
            continue
        lower = line.lower()
        if lower == "service password-encryption":
            flags.password_encryption = True
        elif lower == "no service password-encryption":
            flags.password_encryption = False
        elif lower == "ip http server":
            flags.http_server_enabled = True
        elif lower == "no ip http server":
            flags.http_server_enabled = False
        elif lower == "ip http secure-server":
            flags.https_server_enabled = True
        elif lower == "no ip http secure-server":
            flags.https_server_enabled = False
        elif lower.startswith("ip ssh version "):
            tokens = line.split()
            if len(tokens) >= 4:
                try:
                    flags.ssh_version = int(tokens[3])
                except ValueError:
                    pass
        elif lower.startswith("transport input "):
            tokens = lower.split()
            if "ssh" in tokens:
                flags.ssh_enabled = True
            if "telnet" in tokens:
                flags.telnet_enabled = True
            if tokens[-1] == "none":
                flags.ssh_enabled = False
                flags.telnet_enabled = False
        elif lower == "no cdp run":
            flags.cdp_enabled = False
        elif lower == "cdp run":
            flags.cdp_enabled = True
        elif lower == "no ip finger":
            flags.finger_enabled = False
        elif lower == "ip source-route":
            flags.ip_source_route = True
        elif lower == "no ip source-route":
            flags.ip_source_route = False
        elif lower.startswith("logging host "):
            tokens = line.split()
            if len(tokens) >= 3:
                flags.logging_destinations.append(tokens[2])


# ---------------------------------------------------------------------------
# Object groups
# ---------------------------------------------------------------------------


_OBJECT_GROUP_HEADER_RE = re.compile(
    r"^object-group\s+(network|service|protocol)\s+(\S+)",
    re.IGNORECASE,
)


def _parse_object_groups(text: str, backup: BackupConfig) -> None:
    for header, body in _iter_blocks(text):
        m = _OBJECT_GROUP_HEADER_RE.match(header.strip())
        if not m:
            continue
        group = ObjectGroup(name=m.group(2), group_type=m.group(1).lower(), raw=header.strip())
        for line in body:
            group.members.append(line)
        backup.object_groups.append(group)


# ---------------------------------------------------------------------------
# Top-level entry
# ---------------------------------------------------------------------------


def parse_cisco_ios_backup(text: str) -> BackupConfig:
    """Parse a Cisco IOS / IOS-XE running-config into a BackupConfig."""
    backup = BackupConfig(vendor="cisco_ios", parser_confidence="High")

    if not text or not text.strip():
        backup.parser_confidence = "Low"
        backup.parse_warnings.append("Empty configuration text.")
        return backup

    _parse_globals(text, backup)
    _parse_interfaces(text, backup)
    backup.acls = parse_cisco_ios_acls(text)
    _parse_nat(text, backup)
    _parse_static_routes(text, backup)
    _parse_users(text, backup)
    _parse_snmp(text, backup)
    _parse_aaa(text, backup)
    _parse_vpn(text, backup)
    _parse_service_flags(text, backup)
    _parse_object_groups(text, backup)

    if backup.section_counts["interfaces"] == 0 and backup.section_counts["acls"] == 0:
        backup.parser_confidence = "Low"
        backup.parse_warnings.append(
            "No interfaces or ACLs detected. Confirm this is a Cisco IOS/IOS-XE config."
        )

    return backup


class CiscoIOSBackupParser(BaseParser):
    """BaseParser-compatible adapter that returns just ACLs (legacy contract)."""

    vendor_name = "cisco_ios_backup"
    confidence_floor = "High"

    def can_parse(self, text: str) -> bool:
        return _looks_like_cisco_ios(text)

    def parse(self, text: str) -> List[Dict]:
        return parse_cisco_ios_backup(text).acls


__all__ = [
    "parse_cisco_ios_backup",
    "CiscoIOSBackupParser",
    "_wildcard_to_cidr_prefix",
]
