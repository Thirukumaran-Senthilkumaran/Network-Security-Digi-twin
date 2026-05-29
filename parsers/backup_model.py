"""Canonical firewall / router backup model (v0.3.0).

A `BackupConfig` is the structured representation of a full device backup —
not just ACLs. It contains every section that an MSP cares about when reviewing
a change: interfaces, ACLs, NAT, static routes, users, SNMP, VPN, AAA, and
service-policy hardening.

Every vendor parser (Cisco IOS, Cisco ASA, FortiGate, Palo Alto …) MUST emit
a `BackupConfig` with the same field names so the section diff engine and
risk engine can be vendor-agnostic.

Design choice: dataclasses with `to_dict()` rather than `dict` everywhere so
the schema is enforced and discoverable in the IDE.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class InterfaceConfig:
    """One physical or virtual interface (e.g. GigabitEthernet0/0, Vlan10)."""

    name: str
    description: str = ""
    ip_address: Optional[str] = None
    subnet_mask: Optional[str] = None
    cidr: Optional[str] = None  # convenience: "10.0.0.1/24"
    vlan: Optional[str] = None
    shutdown: bool = False
    nameif: Optional[str] = None  # ASA-specific zone name (inside/outside/dmz)
    security_level: Optional[int] = None  # ASA-specific (0-100)
    acl_in: Optional[str] = None
    acl_out: Optional[str] = None
    is_public: bool = False  # set during normalization if IP is public
    raw: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "ip_address": self.ip_address,
            "subnet_mask": self.subnet_mask,
            "cidr": self.cidr,
            "vlan": self.vlan,
            "shutdown": self.shutdown,
            "nameif": self.nameif,
            "security_level": self.security_level,
            "acl_in": self.acl_in,
            "acl_out": self.acl_out,
            "is_public": self.is_public,
        }


@dataclass
class StaticRoute:
    """A static route entry."""

    destination: str  # "0.0.0.0/0" or "10.10.10.0/24"
    next_hop: Optional[str] = None  # IP or interface
    metric: Optional[int] = None
    interface: Optional[str] = None
    raw: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "destination": self.destination,
            "next_hop": self.next_hop,
            "metric": self.metric,
            "interface": self.interface,
        }

    @property
    def is_default_route(self) -> bool:
        return self.destination in ("0.0.0.0/0", "0.0.0.0 0.0.0.0")


@dataclass
class NATRule:
    """A NAT entry (port-forward, hide-NAT, or 1:1)."""

    rule_id: str
    nat_type: str  # "static", "dynamic", "pat", "twice"
    direction: str = "outbound"  # "inbound" / "outbound"
    original_source: Optional[str] = None
    translated_source: Optional[str] = None
    original_destination: Optional[str] = None
    translated_destination: Optional[str] = None
    original_port: Optional[str] = None
    translated_port: Optional[str] = None
    protocol: str = "ip"
    interface_in: Optional[str] = None
    interface_out: Optional[str] = None
    raw: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "nat_type": self.nat_type,
            "direction": self.direction,
            "original_source": self.original_source,
            "translated_source": self.translated_source,
            "original_destination": self.original_destination,
            "translated_destination": self.translated_destination,
            "original_port": self.original_port,
            "translated_port": self.translated_port,
            "protocol": self.protocol,
            "interface_in": self.interface_in,
            "interface_out": self.interface_out,
        }


@dataclass
class LocalUser:
    """A local administrative user account."""

    username: str
    privilege: Optional[int] = None
    secret_type: Optional[str] = None  # "5" (MD5), "8" (PBKDF2), "9" (scrypt), "0" (cleartext!)
    role: Optional[str] = None  # FortiGate / ASA role names
    raw: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "username": self.username,
            "privilege": self.privilege,
            "secret_type": self.secret_type,
            "role": self.role,
        }

    @property
    def is_weak_password(self) -> bool:
        """Cleartext passwords (Cisco type 0) and unhashed entries are weak."""
        return self.secret_type == "0"


@dataclass
class SNMPCommunity:
    """An SNMPv2 community string (or v3 user)."""

    community: str
    access: str = "RO"  # "RO" / "RW"
    acl: Optional[str] = None
    version: str = "v2c"
    raw: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "community": self.community,
            "access": self.access,
            "acl": self.acl,
            "version": self.version,
        }

    @property
    def is_default_community(self) -> bool:
        return self.community.lower() in ("public", "private", "community", "cisco")


@dataclass
class AAAServer:
    """A RADIUS / TACACS+ server entry."""

    server_type: str  # "radius" / "tacacs+"
    address: Optional[str] = None
    key_present: bool = False
    raw: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "server_type": self.server_type,
            "address": self.address,
            "key_present": self.key_present,
        }


@dataclass
class VPNPeer:
    """A site-to-site VPN peer (IKE/IPSec) — vendor-agnostic summary."""

    peer_id: str
    peer_address: Optional[str] = None
    ike_version: Optional[str] = None
    encryption: Optional[str] = None
    hashing: Optional[str] = None
    dh_group: Optional[str] = None
    psk_present: bool = False
    raw: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "peer_id": self.peer_id,
            "peer_address": self.peer_address,
            "ike_version": self.ike_version,
            "encryption": self.encryption,
            "hashing": self.hashing,
            "dh_group": self.dh_group,
            "psk_present": self.psk_present,
        }

    @property
    def is_weak_crypto(self) -> bool:
        weak_enc = {"des", "3des"}
        weak_hash = {"md5"}
        weak_dh = {"1", "2", "5"}  # DH groups 1/2/5 are deprecated for new tunnels
        if self.encryption and self.encryption.lower() in weak_enc:
            return True
        if self.hashing and self.hashing.lower() in weak_hash:
            return True
        if self.dh_group and self.dh_group in weak_dh:
            return True
        return False


@dataclass
class ServiceFlags:
    """Hardening / service-policy flags (Cisco-style: service password-encryption etc.)."""

    password_encryption: Optional[bool] = None  # service password-encryption
    http_server_enabled: Optional[bool] = None  # ip http server
    https_server_enabled: Optional[bool] = None  # ip http secure-server
    telnet_enabled: Optional[bool] = None  # transport input telnet
    ssh_enabled: Optional[bool] = None  # transport input ssh
    ssh_version: Optional[int] = None  # ip ssh version 2
    cdp_enabled: Optional[bool] = None
    finger_enabled: Optional[bool] = None
    ip_source_route: Optional[bool] = None
    logging_destinations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "password_encryption": self.password_encryption,
            "http_server_enabled": self.http_server_enabled,
            "https_server_enabled": self.https_server_enabled,
            "telnet_enabled": self.telnet_enabled,
            "ssh_enabled": self.ssh_enabled,
            "ssh_version": self.ssh_version,
            "cdp_enabled": self.cdp_enabled,
            "finger_enabled": self.finger_enabled,
            "ip_source_route": self.ip_source_route,
            "logging_destinations": list(self.logging_destinations),
        }


@dataclass
class ObjectGroup:
    """An object-group / address-object / service-object."""

    name: str
    group_type: str  # "network" / "service" / "protocol"
    members: List[str] = field(default_factory=list)
    raw: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "group_type": self.group_type,
            "members": list(self.members),
        }


@dataclass
class BackupConfig:
    """Full structured representation of a device backup.

    `acls` reuses the canonical rule dict shape from `parsers/cisco_ios.py` so
    the existing diff_engine and risk_engine work unchanged.

    Vendor parsers should populate every field they understand and leave the
    rest empty. Diff/risk engines only act on populated sections.
    """

    vendor: str = "unknown"
    hostname: Optional[str] = None
    domain_name: Optional[str] = None
    version: Optional[str] = None  # firmware/IOS version

    interfaces: List[InterfaceConfig] = field(default_factory=list)
    acls: List[Dict[str, Any]] = field(default_factory=list)  # canonical rule dicts
    nat_rules: List[NATRule] = field(default_factory=list)
    static_routes: List[StaticRoute] = field(default_factory=list)
    users: List[LocalUser] = field(default_factory=list)
    snmp_communities: List[SNMPCommunity] = field(default_factory=list)
    aaa_servers: List[AAAServer] = field(default_factory=list)
    vpn_peers: List[VPNPeer] = field(default_factory=list)
    object_groups: List[ObjectGroup] = field(default_factory=list)
    service_flags: ServiceFlags = field(default_factory=ServiceFlags)

    # Free-form extras for sections we do not yet model (banner, logging facility, etc.)
    extras: Dict[str, Any] = field(default_factory=dict)

    parser_confidence: str = "Medium"
    parse_warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vendor": self.vendor,
            "hostname": self.hostname,
            "domain_name": self.domain_name,
            "version": self.version,
            "interfaces": [i.to_dict() for i in self.interfaces],
            "acls": list(self.acls),
            "nat_rules": [n.to_dict() for n in self.nat_rules],
            "static_routes": [r.to_dict() for r in self.static_routes],
            "users": [u.to_dict() for u in self.users],
            "snmp_communities": [s.to_dict() for s in self.snmp_communities],
            "aaa_servers": [a.to_dict() for a in self.aaa_servers],
            "vpn_peers": [v.to_dict() for v in self.vpn_peers],
            "object_groups": [o.to_dict() for o in self.object_groups],
            "service_flags": self.service_flags.to_dict(),
            "extras": dict(self.extras),
            "parser_confidence": self.parser_confidence,
            "parse_warnings": list(self.parse_warnings),
        }

    @property
    def section_counts(self) -> Dict[str, int]:
        """Counts per section — used in the executive summary card."""
        return {
            "interfaces": len(self.interfaces),
            "acls": len(self.acls),
            "nat_rules": len(self.nat_rules),
            "static_routes": len(self.static_routes),
            "users": len(self.users),
            "snmp_communities": len(self.snmp_communities),
            "aaa_servers": len(self.aaa_servers),
            "vpn_peers": len(self.vpn_peers),
            "object_groups": len(self.object_groups),
        }


def is_public_ipv4(address: Optional[str]) -> bool:
    """RFC1918 + loopback + link-local + multicast → private. Everything else public."""
    if not address:
        return False
    parts = address.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b, _c, _d = [int(p) for p in parts]
    except ValueError:
        return False
    if a == 10:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 127:
        return False
    if a == 169 and b == 254:
        return False
    if a >= 224:  # multicast / reserved
        return False
    if a == 0:
        return False
    return True
