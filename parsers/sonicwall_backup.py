"""SonicWall (SonicOS Enhanced / Gen 6 / Gen 7) full backup parser (v0.3.0d).

SonicOS CLI exports (the output of `show current-config` over SSH or the
text export from the System / Settings page) are block-structured text.

Real-world exports also use: **`access-policy`** (Gen 7 alias of
`access-rule`), **`service-object tcp "Name"`**, **`subnet`** inside
`address-object`, **`ip address`** on interfaces, **`system` … `exit`**
wrappers around hostname/domain-name, and zone keywords **`from-zone` /
`to-zone`** in the rule body when the `from WAN to LAN` header form is
absent. **All CLI keywords are treated case-insensitive;** body keys are
normalized to lowercase hyphenated form (`original_destination` →
`original-destination`). A **firmware banner** in leading `#` / `!` lines
fills `BackupConfig.version` when present.

Example slice:
      zone WAN
      ip 203.0.113.10 255.255.255.252
      management ping
      no shutdown
    exit

    address-object ipv4 "Web-Server"
      host 192.168.1.50
    exit

    address-group ipv4 "Internal-Group"
      address-object ipv4 "Office-LAN"
    exit

    service-object "HTTPS-Custom"
      protocol tcp
      port-begin 443
      port-end 443
    exit

    access-rule from WAN to LAN
      name "WAN-IN-WEB"
      source-address "Any"
      destination-address "Web-Server"
      service "HTTPS"
      action allow
      enable
    exit

    nat-policy
      name "WEB-DNAT"
      type inbound
      inbound-interface X1
      original-source "Any"
      original-destination "WAN-IP"
      original-service "HTTPS"
      translated-destination "Web-Server"
      translated-service "Original"
    exit

    user "admin"
      role "Administrator"
      password "encryptedhash"
    exit

    vpn policy "VPN-HQ"
      authentication-method ike-shared-secret
      peer 198.51.100.50
      ike-version v2
      ike-encryption aes-256
      ike-authentication sha-256
      ike-dh-group 14
      pre-shared-key "encryptedpsk"
    exit

    administration
      https-management
      no http-management
      ssh-management
      no telnet-management
    exit

    hostname SonicWall-TZ370
    domain-name "corp.local"
    ip route 0.0.0.0 0.0.0.0 203.0.113.9 X1
    snmp-server enable
    snmp-server community "ops-secure" RO

The parser is two-stage:

1. **Block AST** (`parse_sonicwall_blocks`) — tokenizes the CLI text into
   a flat list of top-level `SWBlock`s. Each block has its header
   (e.g. `interface`, `access-rule`), header arguments
   (e.g. `["X1"]` or `["from", "WAN", "to", "LAN"]`), a list of body
   lines (key + values), and a list of nested sub-blocks. `exit` (or
   blank-line dedent) closes the open block. Top-level lines that
   aren't block headers (`hostname`, `ip route`, `snmp-server`, etc.)
   are kept as global directives.

2. **Section mappers** (`parse_sonicwall_backup`) — walks the AST and
   emits a canonical `BackupConfig`, **resolving address-object and
   service-object references into actual IPs and `(protocol, port)`
   pairs** so the diff and risk engines see the same shape they do for
   every other vendor. A new `access-rule` permitting SSH inbound to
   `"Jump-Host"` shows up downstream as
   `destination=192.168.1.99 port=22 protocol=tcp` — the existing
   port-22 risk finding fires automatically.

Sections supported in v0.3.0d:

- `hostname` / `domain-name` (top-level or inside `system` … `exit`)
- `interface X#`                   → InterfaceConfig (with zone → nameif)
- `address-object ipv4 "NAME"`     → ObjectGroup (network) + table entry
- `address-group ipv4 "NAME"`      → ObjectGroup (network, group)
- `service-object "NAME"` (and `service-object tcp|udp "NAME"`)
- `service-group "NAME"`           → ObjectGroup (service, group)
- `access-rule` / `access-policy` from ZONE to ZONE (or body `from-zone` / `to-zone`)
- `nat-policy`                     → NATRule (inbound DNAT / outbound SNAT)
- `ip route ...`                   → StaticRoute (with default-route detection)
- `user "NAME"`                    → LocalUser (Administrator role → priv 15)
- `snmp-server community NAME RO`  → SNMPCommunity
- `radius-server` / `tacacs-server` → AAAServer
- `vpn policy "NAME"`              → VPNPeer (with weak-crypto detection)
- `administration`                 → ServiceFlags (HTTP/HTTPS/SSH/Telnet management)

Out of scope (deferred):
- DPI-SSL / IPS / Geo-IP / botnet profile diffing
- DHCP scopes
- Layer-7 application firewall
- WAN failover / failback
- High-availability cluster sync
"""

from __future__ import annotations

import re
import shlex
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


_SW_HARD_MARKERS = (
    "address-object ipv4",
    "access-rule from",
    "nat-policy",
    "ike-encryption",
    "ike-dh-group",
    "snmp-server community",
    "https-management",
    "ssh-management",
)


def _looks_like_sonicwall(text: str) -> bool:
    if not text or not text.strip():
        return False
    sample = text[:60_000]
    score = sum(1 for marker in _SW_HARD_MARKERS if marker in sample)
    return score >= 2


# Backwards-compat alias
looks_like_sonicwall = _looks_like_sonicwall


# ---------------------------------------------------------------------------
# Block AST
# ---------------------------------------------------------------------------
#
# Header tokens that open a new block. A block stays open until a matching
# `exit` (or end-of-file). Anything else at top level is treated as a
# single-line global directive and stashed in `global_lines` for the
# section mappers.

_BLOCK_HEADERS = (
    "interface",
    "access-rule",
    "access-policy",  # rare Gen7 alias; body matches access-rule
    "nat-policy",
    "address-object",
    "address-group",
    "service-object",
    "service-group",
    "user",
    "vpn",  # `vpn policy "NAME"` and `vpn-policy ...`
    "vpn-policy",
    "administration",
    "system",  # `system` ... `hostname` / `domain-name` ...
    "snmp-server",  # may be standalone or block — handled below
    "radius-server",
    "tacacs-server",
    "tacacs+-server",
    "zone",
    "user-group",
)


_L4_PROTOCOLS = frozenset({"tcp", "udp", "icmp", "icmpv6", "ip"})


def _normalize_cli_key(raw_key: str) -> str:
    """Map SonicOS keyword variants to a canonical hyphenated form."""
    return raw_key.replace("_", "-").lower()


def _service_object_identity(block: SWBlock) -> Tuple[str, Optional[str]]:
    """`service-object "HTTPS-Custom"` vs `service-object tcp "HTTPS-Custom"`.

    When the protocol is the first arg, the service *name* is the second arg.
    """
    if not block.args:
        return "", None
    if len(block.args) >= 2 and block.args[0].lower() in _L4_PROTOCOLS:
        return block.args[1], block.args[0].lower()
    return block.args[0], None


_SONICOS_VER_RE = re.compile(
    r"(?:SonicOS|Firmware|Software|Version)[^\d]*(\d+(?:\.\d+){1,4}(?:[-_][\w]+)?)",
    re.IGNORECASE,
)

# Nested-block whitelist by parent header. SonicOS lets you nest *only* a
# small set of references, e.g. `address-object` and `address-group` may
# appear *inside* an `address-group`. Inside `interface`, `access-rule`,
# `nat-policy`, `user`, `vpn`, etc., every body line is a setting — even
# if the keyword (`zone`, `service`, `network`, ...) collides with a
# top-level block-opener name. Without this whitelist, e.g. the line
# `zone WAN` inside `interface X1` would (wrongly) open a nested zone
# block and swallow the rest of the interface body.
_ALLOWED_NESTED_BY_PARENT: Dict[str, set[str]] = {
    "address-group": {"address-object", "address-group"},
    "service-group": {"service-object", "service-group"},
}


@dataclass
class SWLine:
    """A single key + values line within a block (or at the top level)."""

    key: str
    values: List[str] = field(default_factory=list)
    raw: str = ""
    negated: bool = False  # `no <key>` form

    @property
    def first(self) -> str:
        return self.values[0] if self.values else ""


@dataclass
class SWBlock:
    """One CLI block: header + header args + body lines + nested blocks."""

    header: str  # "interface" / "access-rule" / "address-object" / ...
    args: List[str] = field(default_factory=list)
    lines: List[SWLine] = field(default_factory=list)
    children: List["SWBlock"] = field(default_factory=list)
    raw: str = ""

    def get_line(self, key: str) -> Optional[SWLine]:
        for line in self.lines:
            if line.key == key:
                return line
        return None

    def get_value(self, key: str, default: str = "") -> str:
        line = self.get_line(key)
        return line.first if line else default

    def has_flag(self, key: str) -> bool:
        """Return True if a bare `<key>` line is present and not negated."""
        for line in self.lines:
            if line.key == key:
                return not line.negated
        return False


def _split_tokens(line: str) -> List[str]:
    """shlex-split that tolerates unbalanced quotes (real-world configs sometimes
    have stray characters)."""
    try:
        # POSIX mode keeps double-quoted tokens intact and unwraps them.
        return shlex.split(line, posix=True)
    except ValueError:
        # Fall back to a plain split when quotes don't balance.
        return line.split()


def _is_block_header(token: str) -> bool:
    return token in _BLOCK_HEADERS


def parse_sonicwall_blocks(text: str) -> Tuple[List[SWBlock], List[SWLine]]:
    """Tokenize SonicOS CLI text into (blocks, top-level directives).

    `exit` closes the deepest open block. Lines starting with `#` or `!` are
    treated as comments. `no <key> <args...>` is preserved with `negated=True`
    so the caller can distinguish "not configured" from "explicitly disabled".
    """
    blocks: List[SWBlock] = []
    globals_: List[SWLine] = []
    stack: List[SWBlock] = []

    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("!"):
            continue

        if stripped == "exit":
            if stack:
                stack.pop()
            continue

        tokens = _split_tokens(stripped)
        if not tokens:
            continue

        negated = False
        if tokens[0].lower() == "no" and len(tokens) > 1:
            negated = True
            tokens = tokens[1:]

        # CLI keywords are case-insensitive; object names stay quoted / as shlex tokens.
        head = tokens[0].lower()
        rest = tokens[1:]

        # Special case: `snmp-server enable`, `snmp-server community ...` are
        # one-liners and should NOT open a block. Only `snmp-server` alone or
        # `snmp-server v3` style nested forms open a block. Same with
        # `radius-server` host. Simplify: only open blocks when the line is
        # one of the known headers AND we're at top level AND the line ends
        # without trailing arguments that look like values.
        if not stack and _is_block_header(head):
            # Decide if this is a block-opener vs a one-liner. Heuristic:
            # one-liners typically have 3+ tokens AND a final atomic value
            # (e.g. `ip route 0/0 0/0 GW IF`, `snmp-server community NAME RO`).
            # Block-openers have a header and a small argument list
            # (`interface X1`, `access-rule from WAN to LAN`,
            # `address-object ipv4 "NAME"`, `nat-policy`).
            opens_block = _looks_like_block_header(head, rest)
            if opens_block:
                block = SWBlock(header=head, args=rest, raw=raw)
                blocks.append(block)
                stack.append(block)
                continue

        if stack:
            current = stack[-1]
            # Only open a nested block if the parent context explicitly allows
            # it (e.g. `address-object` may appear inside `address-group`).
            # Otherwise the line — even if its keyword happens to also be a
            # top-level block-opener (`zone`, `service`, `network`, ...) — is
            # treated as a setting on the current block.
            allowed_nested = _ALLOWED_NESTED_BY_PARENT.get(current.header, set())
            if (
                head in allowed_nested
                and _looks_like_block_header(head, rest)
            ):
                child = SWBlock(header=head, args=rest, raw=raw)
                current.children.append(child)
                stack.append(child)
                continue
            current.lines.append(
                SWLine(key=_normalize_cli_key(head), values=rest, raw=raw, negated=negated)
            )
        else:
            globals_.append(
                SWLine(key=_normalize_cli_key(head), values=rest, raw=raw, negated=negated)
            )

    return blocks, globals_


def _looks_like_block_header(head: str, rest: List[str]) -> bool:
    """Heuristic: should `<head> <rest>` open a multi-line block?

    `interface X1`               → yes (just header + iface name).
    `access-rule from WAN to LAN`→ yes.
    `address-object ipv4 "NAME"` → yes.
    `service-object "NAME"`      → yes.
    `nat-policy`                 → yes (zero-arg openers exist).
    `vpn policy "NAME"`          → yes.
    `administration`             → yes (zero-arg block).
    `snmp-server enable`         → no (one-liner).
    `snmp-server community X RO` → no (one-liner).
    `snmp-server` (alone)        → yes (block — rare).
    `radius-server host 1.2.3.4 ...` → debatable; treat as one-liner since
       in real configs RADIUS server defs are `radius-server host ... key ...`
       on one line in older firmware.
    """
    if head == "snmp-server":
        # Only open a block if it's literally `snmp-server` with no args.
        return not rest
    if head == "radius-server" or head == "tacacs-server" or head == "tacacs+-server":
        # Only open a block if first token is `host` followed by nothing else
        # configured inline. To keep it simple: open when there's exactly one
        # following token that looks like a name (not an IP).
        return len(rest) == 1 and not _is_ipv4(rest[0])
    if head == "user-group":
        # `user-group "Group Name"` — block.
        return True
    if head == "zone":
        # `zone WAN` — single-token block.
        return len(rest) == 1
    if head == "vpn":
        # `vpn policy "NAME"` opens a block; bare `vpn` with no args also.
        return True
    if head == "vpn-policy":
        return True
    if head == "interface":
        # `interface X1` / `interface X1:V10` etc.
        return len(rest) >= 1
    if head == "access-rule" or head == "access-policy":
        # `access-policy` is occasionally seen on Gen 7 exports — same body keys.
        return True
    if head == "system":
        # `system` ... `hostname` / `domain-name` ... `exit`
        return len(rest) == 0
    if head == "nat-policy":
        return True
    if head == "address-object":
        # `address-object ipv4 "NAME"` — args = ["ipv4", "NAME"].
        return len(rest) >= 2
    if head == "address-group":
        return len(rest) >= 2
    if head == "service-object":
        return len(rest) >= 1
    if head == "service-group":
        return len(rest) >= 1
    if head == "user":
        return len(rest) >= 1
    if head == "administration":
        return True
    return False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _is_ipv4(value: str) -> bool:
    return bool(_IPV4_RE.match(value))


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
    """0/0 → 'any', /32 → bare IP, else CIDR, else 'IP MASK'."""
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


_BUILTIN_ADDRESSES: Dict[str, str] = {
    "Any": "any",
    "any": "any",
    "All": "any",
    "Default Gateway": "default-gateway",
    "WAN Interface IP": "wan-interface-ip",
    "WAN-IP": "wan-interface-ip",
}


def _build_address_table(blocks: List[SWBlock]) -> Dict[str, str]:
    """Return {name: resolved} for `address-object ipv4 NAME` and
    `address-group ipv4 NAME`. Single hosts → bare IP; networks → CIDR;
    ranges → "X - Y"; FQDNs → "fqdn:NAME"; `Any` and other built-ins
    pre-populated."""
    table: Dict[str, str] = dict(_BUILTIN_ADDRESSES)

    for block in blocks:
        if block.header != "address-object" or len(block.args) < 2:
            continue
        # args: ["ipv4", "NAME"] (NAME may have been quoted; shlex unwraps it)
        name = block.args[1]
        host = block.get_line("host")
        network = block.get_line("network")
        range_ = block.get_line("range")
        fqdn = block.get_line("fqdn")
        subnet = block.get_line("subnet")
        if host and host.values:
            table[name] = host.first
        elif network and len(network.values) >= 2:
            table[name] = _format_subnet(network.values[0], network.values[1])
        elif subnet and len(subnet.values) >= 2:
            table[name] = _format_subnet(subnet.values[0], subnet.values[1])
        elif range_ and len(range_.values) >= 2:
            table[name] = f"{range_.values[0]} - {range_.values[1]}"
        elif fqdn and fqdn.values:
            table[name] = f"fqdn:{fqdn.first}"
        else:
            table[name] = name  # placeholder so rules don't lose the reference

    for block in blocks:
        if block.header != "address-group" or len(block.args) < 2:
            continue
        name = block.args[1]
        members: List[str] = []
        for line in block.lines:
            if line.key == "address-object" and len(line.values) >= 2:
                members.append(table.get(line.values[1], line.values[1]))
            elif line.key == "address-group" and len(line.values) >= 2:
                members.append(table.get(line.values[1], line.values[1]))
        for child in block.children:
            if child.header in ("address-object", "address-group") and len(child.args) >= 2:
                members.append(table.get(child.args[1], child.args[1]))
        table[name] = ",".join(members) if members else name

    return table


_BUILTIN_SERVICES: Dict[str, Tuple[str, str]] = {
    "Any": ("ip", "any"),
    "ANY": ("ip", "any"),
    "All": ("ip", "any"),
    "HTTPS": ("tcp", "443"),
    "HTTP": ("tcp", "80"),
    "SSH": ("tcp", "22"),
    "SSHv2": ("tcp", "22"),
    "Telnet": ("tcp", "23"),
    "TELNET": ("tcp", "23"),
    "FTP": ("tcp", "21"),
    "SMTP": ("tcp", "25"),
    "SMTPS": ("tcp", "465"),
    "POP3": ("tcp", "110"),
    "POP3S": ("tcp", "995"),
    "IMAP": ("tcp", "143"),
    "IMAPS": ("tcp", "993"),
    "DNS": ("udp", "53"),
    "DNS (Name Service) TCP": ("tcp", "53"),
    "DNS (Name Service) UDP": ("udp", "53"),
    "NTP": ("udp", "123"),
    "SNMP": ("udp", "161"),
    "TFTP": ("udp", "69"),
    "RDP": ("tcp", "3389"),
    "Terminal Services": ("tcp", "3389"),
    "MS Terminal Services": ("tcp", "3389"),
    "VNC": ("tcp", "5900"),
    "MySQL": ("tcp", "3306"),
    "MS SQL": ("tcp", "1433"),
    "PostgreSQL": ("tcp", "5432"),
    "LDAP": ("tcp", "389"),
    "LDAPS": ("tcp", "636"),
    "Kerberos": ("tcp", "88"),
    "SMB": ("tcp", "445"),
    "Microsoft-DS": ("tcp", "445"),
    "NetBIOS NS (UDP)": ("udp", "137"),
    "NetBIOS DGM (UDP)": ("udp", "138"),
    "NetBIOS SS (TCP)": ("tcp", "139"),
    "Ping": ("icmp", "any"),
    "Ping of Death": ("icmp", "any"),
    "ICMP": ("icmp", "any"),
}


def _build_service_table(blocks: List[SWBlock]) -> Dict[str, Tuple[str, str]]:
    """Return {service_name: (protocol, port)} for built-ins + service-object
    definitions."""
    table: Dict[str, Tuple[str, str]] = dict(_BUILTIN_SERVICES)
    for block in blocks:
        if block.header != "service-object" or not block.args:
            continue
        name, implicit_proto = _service_object_identity(block)
        if not name:
            continue
        proto = (block.get_value("protocol") or implicit_proto or "tcp").lower()
        port_begin = block.get_value("port-begin") or block.get_value("port")
        port_end = block.get_value("port-end")
        if proto in ("tcp", "udp"):
            if port_begin and port_end and port_begin != port_end:
                table[name] = (proto, f"{port_begin}-{port_end}")
            else:
                table[name] = (proto, port_begin or "any")
        elif proto == "icmp":
            table[name] = ("icmp", "any")
        else:
            table[name] = (proto or "ip", port_begin or "any")
    # Service-groups resolve to their first member's (proto, port). For risk
    # purposes this is conservative — diff sees the group's NAME, the first
    # member's port; it's enough to detect new exposure.
    for block in blocks:
        if block.header != "service-group" or not block.args:
            continue
        name = block.args[0]
        first_member = None
        for line in block.lines:
            if line.key == "service-object" and line.values:
                if len(line.values) >= 2 and line.values[0].lower() in _L4_PROTOCOLS:
                    first_member = line.values[1]
                else:
                    first_member = line.first
                break
        if first_member and first_member in table:
            table[name] = table[first_member]
        else:
            table[name] = ("ip", f"service:{name}")
    return table


# ---------------------------------------------------------------------------
# Section mappers
# ---------------------------------------------------------------------------


def _parse_globals(blocks: List[SWBlock], globals_: List[SWLine], backup: BackupConfig) -> None:
    for line in globals_:
        if line.key == "hostname" and line.values:
            backup.hostname = line.first
        elif line.key == "domain-name" and line.values:
            backup.domain_name = line.first

    for block in blocks:
        if block.header != "system":
            continue
        for line in block.lines:
            if line.key == "hostname" and line.values:
                backup.hostname = line.first
            elif line.key == "domain-name" and line.values:
                backup.domain_name = line.first


def _extract_firmware_version_hint(text: str) -> Optional[str]:
    """Parse `! SonicOS Enhanced 6.5.x` / `# Firmware Version 7.0` style banners."""
    for raw in text.splitlines()[:120]:
        stripped = raw.strip()
        if not stripped.startswith("#") and not stripped.startswith("!"):
            continue
        m = _SONICOS_VER_RE.search(stripped)
        if m:
            return m.group(1).strip()
    return None


def _parse_interfaces(blocks: List[SWBlock], backup: BackupConfig) -> None:
    for block in blocks:
        if block.header != "interface" or not block.args:
            continue
        name = block.args[0]
        zone = block.get_value("zone")
        ip_line = block.get_line("ip")
        ip = mask = cidr = None
        if ip_line and len(ip_line.values) >= 2:
            if ip_line.values[0] == "address" and len(ip_line.values) >= 3:
                ip, mask = ip_line.values[1], ip_line.values[2]
            else:
                ip, mask = ip_line.values[0], ip_line.values[1]
            prefix = _mask_to_prefix(mask)
            if prefix is not None:
                cidr = f"{ip}/{prefix}"
        comment = block.get_value("comment") or block.get_value("description")
        # `no shutdown` => up; `shutdown` => down. Default up.
        shutdown = False
        for line in block.lines:
            if line.key == "shutdown":
                shutdown = not line.negated
        # `management https ssh ping` is a multi-flag line — capture for
        # service_flags later. Stash on extras for cross-check.
        management = block.get_line("management")
        if management and management.values:
            backup.extras.setdefault("interface_management", {})[name] = list(management.values)
        iface = InterfaceConfig(
            name=name,
            description=comment,
            ip_address=ip,
            subnet_mask=mask,
            cidr=cidr,
            nameif=zone or None,
            shutdown=shutdown,
            is_public=is_public_ipv4(ip or ""),
            raw=block.raw,
        )
        backup.interfaces.append(iface)


def _parse_address_objects(blocks: List[SWBlock], backup: BackupConfig) -> None:
    for block in blocks:
        if block.header != "address-object" or len(block.args) < 2:
            continue
        name = block.args[1]
        members: List[str] = []
        host = block.get_line("host")
        network = block.get_line("network")
        range_ = block.get_line("range")
        fqdn = block.get_line("fqdn")
        subnet = block.get_line("subnet")
        if host and host.values:
            members.append(host.first)
        elif network and len(network.values) >= 2:
            members.append(_format_subnet(network.values[0], network.values[1]))
        elif subnet and len(subnet.values) >= 2:
            members.append(_format_subnet(subnet.values[0], subnet.values[1]))
        elif range_ and len(range_.values) >= 2:
            members.append(f"{range_.values[0]} - {range_.values[1]}")
        elif fqdn and fqdn.values:
            members.append(f"fqdn:{fqdn.first}")
        backup.object_groups.append(
            ObjectGroup(
                name=name,
                group_type="network",
                members=members or ["(empty)"],
                raw=block.raw,
            )
        )

    for block in blocks:
        if block.header != "address-group" or len(block.args) < 2:
            continue
        name = block.args[1]
        members: List[str] = []
        for line in block.lines:
            if line.key in ("address-object", "address-group") and len(line.values) >= 2:
                members.append(line.values[1])
        for child in block.children:
            if child.header in ("address-object", "address-group") and len(child.args) >= 2:
                members.append(child.args[1])
        backup.object_groups.append(
            ObjectGroup(
                name=name,
                group_type="network",
                members=members,
                raw=block.raw,
            )
        )

    for block in blocks:
        if block.header != "service-object" or not block.args:
            continue
        name, implicit_proto = _service_object_identity(block)
        if not name:
            continue
        members: List[str] = []
        proto = (block.get_value("protocol") or implicit_proto or "tcp").lower()
        port_begin = block.get_value("port-begin") or block.get_value("port")
        port_end = block.get_value("port-end")
        if port_begin and port_end and port_begin != port_end:
            members.append(f"{proto.lower()}/{port_begin}-{port_end}")
        elif port_begin:
            members.append(f"{proto.lower()}/{port_begin}")
        else:
            members.append(f"proto:{proto}")
        backup.object_groups.append(
            ObjectGroup(
                name=name,
                group_type="service",
                members=members,
                raw=block.raw,
            )
        )


def _parse_access_rules(
    blocks: List[SWBlock],
    backup: BackupConfig,
    address_table: Dict[str, str],
    service_table: Dict[str, Tuple[str, str]],
) -> None:
    for block in blocks:
        if block.header not in ("access-rule", "access-policy"):
            continue
        # args: typically ["from", "WAN", "to", "LAN"]
        src_zone = dst_zone = ""
        if len(block.args) >= 4 and block.args[0] == "from" and block.args[2] == "to":
            src_zone = block.args[1]
            dst_zone = block.args[3]
        else:
            src_zone = (
                block.get_value("from-zone")
                or block.get_value("source-zone")
                or block.get_value("src-zone")
            )
            dst_zone = (
                block.get_value("to-zone")
                or block.get_value("destination-zone")
                or block.get_value("dst-zone")
            )

        name = block.get_value("name") or f"rule-{src_zone}-to-{dst_zone}"
        action_raw = block.get_value("action").lower()
        canonical_action = "allow" if action_raw in ("allow", "permit", "accept") else "deny"
        sources = (
            _multi_value(block, "source-address")
            or _multi_value(block, "source")
            or _multi_value(block, "src")
            or _multi_value(block, "src-addr")
            or ["Any"]
        )
        destinations = (
            _multi_value(block, "destination-address")
            or _multi_value(block, "destination")
            or _multi_value(block, "dest")
            or _multi_value(block, "dst")
            or _multi_value(block, "dst-addr")
            or ["Any"]
        )
        services = _multi_value(block, "service") or ["Any"]
        # `enable` (flag) ⇒ active; `no enable` or `disable` ⇒ disabled.
        disabled = block.has_flag("disable") or _is_negated(block, "enable")

        single_expansion = (
            len(sources) == 1 and len(destinations) == 1 and len(services) == 1
        )
        for source in sources:
            for destination in destinations:
                for service in services:
                    src_resolved = address_table.get(source, source)
                    dst_resolved = address_table.get(destination, destination)
                    proto, port = service_table.get(
                        service, service_table.get(service.upper(), ("ip", f"service:{service}"))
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
                        "destination": (
                            dst_resolved.lower() if dst_resolved == "any" else dst_resolved
                        ),
                        "port": port,
                        "source_port": "any",
                        "protocol": proto,
                        "has_explicit_id": True,
                        "format_type": "sonicwall",
                        "raw": block.raw,
                        "src_zone": src_zone,
                        "dst_zone": dst_zone,
                        "service_label": service,
                        "disabled": disabled,
                    }
                    if isinstance(port, str) and port.startswith("service:"):
                        canonical["unresolved_service"] = service
                    backup.acls.append(canonical)


def _multi_value(block: SWBlock, key: str) -> List[str]:
    """Collect values for one or more lines with the same key.

    SonicOS sometimes repeats `service "HTTPS"` and `service "HTTP"` for a
    single rule with two services; sometimes lists them on a single line.
    Both forms produce a flat list of names.
    """
    out: List[str] = []
    for line in block.lines:
        if line.key == key:
            out.extend(line.values)
    return out


def _is_negated(block: SWBlock, key: str) -> bool:
    for line in block.lines:
        if line.key == key and line.negated:
            return True
    return False


def _parse_nat_policies(
    blocks: List[SWBlock],
    backup: BackupConfig,
    address_table: Dict[str, str],
    service_table: Dict[str, Tuple[str, str]],
) -> None:
    for idx, block in enumerate(b for b in blocks if b.header == "nat-policy"):
        name = block.get_value("name") or f"nat-{idx + 1}"
        nat_kind = block.get_value("type").lower()  # "inbound" / "outbound" / "" 
        original_source = block.get_value("original-source")
        translated_source = block.get_value("translated-source")
        original_dest = block.get_value("original-destination")
        translated_dest = block.get_value("translated-destination")
        original_service = block.get_value("original-service")
        translated_service = block.get_value("translated-service")
        inbound_iface = block.get_value("inbound-interface")
        outbound_iface = block.get_value("outbound-interface")

        # Decide direction. Explicit `type` wins; otherwise infer from the
        # presence of translated-destination (DNAT/inbound) vs translated-source
        # (SNAT/outbound).
        if nat_kind in ("inbound", "outbound"):
            direction = nat_kind
        elif translated_dest and translated_dest.lower() != "original":
            direction = "inbound"
        elif translated_source and translated_source.lower() != "original":
            direction = "outbound"
        else:
            direction = "outbound"

        # Resolve service → original_port = "443" for HTTPS etc., so the risk
        # engine's port-22/3389/445 finding fires automatically.
        original_port: Optional[str] = None
        if original_service and original_service.lower() not in ("any", "original"):
            proto, port = service_table.get(
                original_service,
                service_table.get(
                    original_service.upper(), ("ip", f"service:{original_service}")
                ),
            )
            original_port = port
            protocol = proto
        else:
            protocol = "ip"

        nat_type = "static" if (translated_dest and translated_dest.lower() != "original") else (
            "dynamic" if translated_source else "static"
        )
        backup.nat_rules.append(
            NATRule(
                rule_id=f"nat-{name}",
                nat_type=nat_type,
                direction=direction,
                original_source=address_table.get(original_source, original_source) or None,
                translated_source=address_table.get(translated_source, translated_source) or None,
                original_destination=address_table.get(original_dest, original_dest) or None,
                translated_destination=address_table.get(translated_dest, translated_dest) or None,
                original_port=original_port,
                translated_port=translated_service or None,
                protocol=protocol if protocol in ("tcp", "udp") else "ip",
                interface_in=inbound_iface or None,
                interface_out=outbound_iface or None,
                raw=block.raw,
            )
        )


def _parse_static_routes(globals_: List[SWLine], backup: BackupConfig) -> None:
    for line in globals_:
        if line.key != "ip" or not line.values:
            continue
        if line.first != "route":
            continue
        # `ip route DEST MASK GW [IFACE] [METRIC]`
        if len(line.values) < 4:
            continue
        dest = line.values[1]
        mask = line.values[2]
        gateway = line.values[3]
        iface = line.values[4] if len(line.values) >= 5 else None
        metric_token = line.values[5] if len(line.values) >= 6 else None
        try:
            metric = int(metric_token) if metric_token else None
        except (TypeError, ValueError):
            metric = None
        dest_str = _format_subnet(dest, mask)
        if dest_str == "any":
            dest_str = "0.0.0.0/0"
        backup.static_routes.append(
            StaticRoute(
                destination=dest_str,
                next_hop=gateway,
                interface=iface,
                metric=metric,
                raw=line.raw,
            )
        )


def _parse_users(blocks: List[SWBlock], backup: BackupConfig) -> None:
    for block in blocks:
        if block.header != "user" or not block.args:
            continue
        username = block.args[0]
        role = block.get_value("role")
        privilege = (
            15 if role.lower() in ("administrator", "admin", "full admin")
            else None
        )
        # SonicOS user-group memberships indicate admin too:
        # `user-group "SonicWALL Administrators"`
        for line in block.lines:
            if line.key == "user-group" and line.values:
                gname = line.first.lower()
                if "administrator" in gname or gname.endswith(" admin"):
                    privilege = 15
                    if not role:
                        role = line.first
        password_value = block.get_value("password") or block.get_value("password-hash")
        secret_type: Optional[str] = None
        if password_value:
            # SonicOS exports passwords as opaque hashes by default.
            secret_type = "encrypted"
        backup.users.append(
            LocalUser(
                username=username,
                privilege=privilege,
                secret_type=secret_type,
                role=role or None,
                raw=block.raw,
            )
        )


def _parse_snmp(blocks: List[SWBlock], globals_: List[SWLine], backup: BackupConfig) -> None:
    """SonicOS SNMP appears in two shapes:

    1. `snmp-server community NAME RO|RW [VIEW xxx]` (single line, top-level)
    2. `snmp-server` (block)
         `community NAME RO`
         ...
       `exit`
    """
    seen: set[str] = set()

    def _add(community: str, access: str, acl: Optional[str], raw: str) -> None:
        if not community or community in seen:
            return
        seen.add(community)
        access_norm = "RW" if access.upper() in ("RW", "READ-WRITE", "READWRITE") else "RO"
        backup.snmp_communities.append(
            SNMPCommunity(
                community=community,
                access=access_norm,
                acl=acl,
                version="v2c",
                raw=raw,
            )
        )

    for line in globals_:
        if line.key != "snmp-server" or not line.values:
            continue
        if line.values[0] == "community" and len(line.values) >= 2:
            community = line.values[1]
            access = line.values[2] if len(line.values) >= 3 else "RO"
            acl = None
            if "view" in line.values:
                idx = line.values.index("view")
                if idx + 1 < len(line.values):
                    acl = line.values[idx + 1]
            _add(community, access, acl, line.raw)

    for block in blocks:
        if block.header != "snmp-server":
            continue
        for line in block.lines:
            if line.key == "community" and line.values:
                community = line.first
                access = line.values[1] if len(line.values) >= 2 else "RO"
                _add(community, access, None, line.raw)


def _parse_aaa(blocks: List[SWBlock], globals_: List[SWLine], backup: BackupConfig) -> None:
    """RADIUS / TACACS servers appear in two shapes:

    1. `radius-server host A.B.C.D key SECRET` (single line)
    2. `radius-server "name"` block with body lines
         `host A.B.C.D`
         `key SECRET`
       `exit`
    """
    for line in globals_:
        if line.key in ("radius-server", "tacacs-server", "tacacs+-server") and line.values:
            server_type = "radius" if line.key == "radius-server" else "tacacs+"
            if line.values[0] == "host" and len(line.values) >= 2:
                address = line.values[1]
                key_present = "key" in line.values
                backup.aaa_servers.append(
                    AAAServer(
                        server_type=server_type,
                        address=address,
                        key_present=key_present,
                        raw=line.raw,
                    )
                )

    for block in blocks:
        if block.header in ("radius-server", "tacacs-server", "tacacs+-server"):
            server_type = "radius" if block.header == "radius-server" else "tacacs+"
            address = block.get_value("host") or block.get_value("server") or block.get_value("ip")
            key_present = bool(block.get_value("key") or block.get_value("shared-secret"))
            backup.aaa_servers.append(
                AAAServer(
                    server_type=server_type,
                    address=address or None,
                    key_present=key_present,
                    raw=block.raw,
                )
            )


def _normalize_crypto(token: str) -> str:
    """`aes-256` → `aes256`, `sha-256` → `sha256`, `3des` stays."""
    t = token.lower().strip()
    return t.replace("aes-", "aes").replace("sha-", "sha")


def _parse_vpn(blocks: List[SWBlock], backup: BackupConfig) -> None:
    for block in blocks:
        # SonicOS uses both `vpn` (with `policy` as first arg) and `vpn-policy`.
        if block.header == "vpn" and block.args and block.args[0] == "policy":
            name = block.args[1] if len(block.args) >= 2 else "ipsec"
        elif block.header == "vpn-policy" and block.args:
            name = block.args[0]
        else:
            continue

        peer = block.get_value("peer")
        ike_version_raw = block.get_value("ike-version") or "v1"
        ike_version = "2" if "2" in ike_version_raw else "1"
        ike_enc = _normalize_crypto(block.get_value("ike-encryption"))
        ipsec_enc = _normalize_crypto(block.get_value("ipsec-encryption"))
        ike_auth = _normalize_crypto(block.get_value("ike-authentication"))
        ipsec_auth = _normalize_crypto(block.get_value("ipsec-authentication"))
        dh_group = block.get_value("ike-dh-group") or block.get_value("dh-group")
        psk_present = bool(
            block.get_value("pre-shared-key")
            or block.get_value("psk")
            or block.get_value("shared-secret")
            or block.has_flag("authentication-method")
        )

        # Pick the WEAKEST primitive seen (across IKE and IPsec proposals)
        # so a weak alternate isn't masked by a strong primary.
        encryption: Optional[str] = None
        for token in (ike_enc, ipsec_enc):
            if not token:
                continue
            if token in ("des", "3des"):
                encryption = token
                break
            if token.startswith("aes") and not encryption:
                encryption = token
        hashing: Optional[str] = None
        for token in (ike_auth, ipsec_auth):
            if not token:
                continue
            if token == "md5":
                hashing = "md5"
                break
            if token.startswith("sha") and not hashing:
                hashing = token

        backup.vpn_peers.append(
            VPNPeer(
                peer_id=name,
                peer_address=peer or None,
                ike_version=ike_version,
                encryption=encryption or None,
                hashing=hashing or None,
                dh_group=dh_group or None,
                psk_present=psk_present,
                raw=block.raw,
            )
        )


def _parse_service_flags(blocks: List[SWBlock], backup: BackupConfig) -> None:
    flags = backup.service_flags
    admin_block = next((b for b in blocks if b.header == "administration"), None)
    if admin_block is not None:
        flags.https_server_enabled = _flag_state(admin_block, "https-management", default=None)
        flags.http_server_enabled = _flag_state(admin_block, "http-management", default=None)
        flags.telnet_enabled = _flag_state(admin_block, "telnet-management", default=None)
        flags.ssh_enabled = _flag_state(admin_block, "ssh-management", default=None)

    # Also infer from interface `management` lists if admin block didn't set them.
    iface_mgmt = backup.extras.get("interface_management", {}) or {}
    has_telnet = any("telnet" in [t.lower() for t in tokens] for tokens in iface_mgmt.values())
    has_http = any("http" in [t.lower() for t in tokens] for tokens in iface_mgmt.values())
    has_ssh = any("ssh" in [t.lower() for t in tokens] for tokens in iface_mgmt.values())
    if has_telnet and flags.telnet_enabled is None:
        flags.telnet_enabled = True
    if has_http and flags.http_server_enabled is None:
        flags.http_server_enabled = True
    if has_ssh and flags.ssh_enabled is None:
        flags.ssh_enabled = True


def _flag_state(block: SWBlock, key: str, default: Optional[bool] = None) -> Optional[bool]:
    """Return True if `<key>` line is present and not negated, False if `no <key>`,
    or `default` if neither appears. SonicOS uses bare-flag enable/disable semantics."""
    seen = False
    for line in block.lines:
        if line.key == key:
            seen = True
            if line.negated:
                return False
            return True
    return default if not seen else True


# ---------------------------------------------------------------------------
# Top-level entry
# ---------------------------------------------------------------------------


def parse_sonicwall_backup(text: str) -> BackupConfig:
    """Parse a SonicOS CLI backup into a canonical BackupConfig."""
    backup = BackupConfig(vendor="sonicwall", parser_confidence="High")
    if not text or not text.strip():
        backup.parser_confidence = "Low"
        backup.parse_warnings.append("Empty configuration text.")
        return backup

    blocks, globals_ = parse_sonicwall_blocks(text)
    address_table = _build_address_table(blocks)
    service_table = _build_service_table(blocks)

    _parse_globals(blocks, globals_, backup)
    fw_hint = _extract_firmware_version_hint(text)
    if fw_hint and not backup.version:
        backup.version = f"SonicOS {fw_hint}"
    _parse_interfaces(blocks, backup)
    _parse_address_objects(blocks, backup)
    _parse_access_rules(blocks, backup, address_table, service_table)
    _parse_nat_policies(blocks, backup, address_table, service_table)
    _parse_static_routes(globals_, backup)
    _parse_users(blocks, backup)
    _parse_snmp(blocks, globals_, backup)
    _parse_aaa(blocks, globals_, backup)
    _parse_vpn(blocks, backup)
    _parse_service_flags(blocks, backup)

    if backup.section_counts["interfaces"] == 0 and backup.section_counts["acls"] == 0:
        backup.parser_confidence = "Low"
        backup.parse_warnings.append(
            "No interfaces or access-rules detected. Confirm this is a SonicOS CLI export."
        )

    return backup


__all__ = [
    "SWBlock",
    "SWLine",
    "_build_address_table",
    "_build_service_table",
    "_looks_like_sonicwall",
    "looks_like_sonicwall",
    "parse_sonicwall_backup",
    "parse_sonicwall_blocks",
]
