"""MikroTik RouterOS full backup parser (v0.3.0e).

Targets the **text export** produced by `export` / `export compact` in Winbox,
the WebFig *Files → Backup* shell dump, or a manual paste of `print` output —
newline-delimited CLI with slash-prefixed paths like:

    # jul/02/2025 09:30:00 by RouterOS 7.18
    /system identity
    set name=edge-mik

    /interface ethernet
    set [ find default-name=ether1 ] name=WAN
    set [ find default-name=ether2 ] name=LAN

    /ip address
    add address=203.0.113.10/30 interface=WAN network=203.0.113.8
    add address=192.168.88.1/24 interface=LAN network=192.168.88.0

    /ip firewall filter
    add chain=input action=accept protocol=tcp dst-port=22 comment=SSH
    add chain=forward action=accept connection-state=established,related

    /ip firewall nat
    add chain=dstnat action=dst-nat to-addresses=192.168.88.50 \\
        to-ports=443 protocol=tcp dst-address=203.0.113.10 in-interface=WAN

    /ip route
    add dst-address=0.0.0.0/0 gateway=203.0.113.9

Properties are `key=value` pairs. Values may be double-quoted; unquoted values
may contain commas (`connection-state=established,related`) so we cannot
`split()` naively on spaces only.

Sections mapped (v0.3.0e):

- `/system identity`           → hostname
- `# … by RouterOS X.Y`        → version (banner comment)
- `/interface` (+ ethernet…)   → interface name / disabled (merged with addresses)
- `/ip address`                → InterfaceConfig (cidr, public flag)
- `/ip firewall filter`        → ACL-like rules (format_type=mikrotik)
- `/ip firewall nat`           → NATRule (dstnat → inbound static PAT)
- `/ip route`                  → StaticRoute
- `/user`                      → LocalUser (group=full → priv 15)
- `/snmp community`            → SNMPCommunity
- `/radius`                    → AAAServer
- `/ip ipsec peer`             → VPNPeer (basic; secret / address)
- `/ip service`                → ServiceFlags (ftp/telnet/www/www-ssl)

Out of scope (deferred): IPv6, bridge VLAN tables, hotspot, detailed IPsec
proposal/crypto, scripts, scheduler.
"""

from __future__ import annotations

import re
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
# Detection helper (also used from tests / tooling)
# ---------------------------------------------------------------------------

_MT_BANNER_RE = re.compile(r"by\s+RouterOS\s+([\d.]+)", re.IGNORECASE)
_NEXT_KV = re.compile(r" (?=[a-zA-Z][a-zA-Z0-9-]*=)")


def _looks_like_mikrotik(text: str) -> bool:
    if not text or not text.strip():
        return False
    sample = text[:80_000]
    low = sample.lower()
    if "routeros" in low and "/ip firewall" in sample:
        return True
    if "/system identity" in sample and "/ip address" in sample and "/" in sample[:200]:
        return True
    if _MT_BANNER_RE.search(sample) and ("/interface" in sample or "/ip " in sample):
        return True
    # Short paste: firewall section only + RouterOS-style paths
    if sample.strip().startswith("/ip firewall") or "\n/ip firewall" in sample:
        if "/add " in sample or "\nadd " in sample or sample.lstrip().startswith("/"):
            return sample.count("/") >= 2
    return False


looks_like_mikrotik = _looks_like_mikrotik


# ---------------------------------------------------------------------------
# key=value parsing (RouterOS export)
# ---------------------------------------------------------------------------


def parse_routeros_props(segment: str) -> Dict[str, str]:
    """Parse a sequence of ``key=value`` tokens from a RouterOS property line.

    Unquoted values run until the next `` wordkey=`` boundary (space + key + ``=``).
    Quoted values use standard ``"`` delimiters with ``\\`` escapes.
    """
    out: Dict[str, str] = {}
    seg = segment.strip()
    pos = 0
    while pos < len(seg):
        while pos < len(seg) and seg[pos].isspace():
            pos += 1
        if pos >= len(seg):
            break
        eq = seg.find("=", pos)
        if eq == -1:
            break
        key = seg[pos:eq].strip()
        if not key or not re.match(r"^[a-zA-Z0-9-]+$", key):
            break
        pos = eq + 1
        if pos >= len(seg):
            out[key] = ""
            break
        if seg[pos] == '"':
            pos += 1
            buf: List[str] = []
            while pos < len(seg):
                ch = seg[pos]
                if ch == "\\" and pos + 1 < len(seg):
                    buf.append(seg[pos + 1])
                    pos += 2
                    continue
                if ch == '"':
                    pos += 1
                    break
                buf.append(ch)
                pos += 1
            out[key] = "".join(buf)
        else:
            m = _NEXT_KV.search(seg, pos)
            if m:
                out[key] = seg[pos : m.start()].strip()
                pos = m.start() + 1
            else:
                out[key] = seg[pos:].strip()
                pos = len(seg)
    return out


def _strip_set_clause(cmd: str) -> str:
    """Drop ``set [ find … ]`` so only trailing properties remain."""
    cmd = cmd.strip()
    if cmd.startswith("set ") and "[" in cmd:
        rb = cmd.rfind("]")
        if rb != -1:
            cmd = cmd[rb + 1 :].strip()
    elif cmd.startswith("set "):
        cmd = cmd[4:].strip()
    elif cmd.startswith("add "):
        cmd = cmd[4:].strip()
    return cmd


def _parse_command_props(line: str) -> Tuple[str, Dict[str, str]]:
    """Return (verb, props) for ``add`` / ``set`` / other."""
    stripped = line.strip()
    if stripped.startswith("add "):
        return "add", parse_routeros_props(stripped[4:])
    if stripped.startswith("set "):
        return "set", parse_routeros_props(_strip_set_clause(stripped))
    if stripped.startswith("remove "):
        return "remove", {}
    return "other", {}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _host_from_cidr(cidr: str) -> Optional[str]:
    if "/" in cidr:
        return cidr.split("/", 1)[0].strip()
    return cidr.strip() or None


def _action_to_canonical(action: str) -> str:
    a = (action or "").lower()
    if not a:
        return "allow"
    if "fasttrack" in a or a in ("accept", "passthrough"):
        return "allow"
    if a in ("drop", "reject", "tarpit"):
        return "deny"
    if a in ("jump", "log", "return"):
        return "allow"
    return "deny"


def _normalize_proto(proto: str) -> str:
    p = (proto or "tcp").lower()
    mapping = {"icmp": "icmp", "tcp": "tcp", "udp": "udp", "ipv6-icmp": "icmp"}
    return mapping.get(p, "ip")


def _is_ipv4(s: str) -> bool:
    return bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", s or ""))


# ---------------------------------------------------------------------------
# Main parser
# ---------------------------------------------------------------------------


def parse_mikrotik_backup(text: str) -> BackupConfig:
    backup = BackupConfig(vendor="mikrotik", parser_confidence="High")
    if not text or not text.strip():
        backup.parser_confidence = "Low"
        backup.parse_warnings.append("Empty configuration text.")
        return backup

    section = ""
    filter_idx = 0
    nat_idx = 0

    iface_meta: Dict[str, Dict[str, Any]] = {}  # name -> {disabled, default-name}
    addresses: List[Tuple[str, str, str]] = []  # interface, cidr, raw line

    ip_services: Dict[str, Dict[str, str]] = {}  # ftp -> {disabled: yes}

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue

        if line.startswith("#"):
            mver = _MT_BANNER_RE.search(line)
            if mver and not backup.version:
                backup.version = f"RouterOS {mver.group(1)}"
            continue

        if line.startswith("/") and not line.startswith("//"):
            section = line[1:].strip()
            continue

        # ----------------------------------------------------------------
        # /system identity
        # ----------------------------------------------------------------
        if section == "system identity":
            verb, props = _parse_command_props(line)
            if props.get("name"):
                backup.hostname = props["name"]

        # ----------------------------------------------------------------
        # /interface (+ ethernet, bridge, …)
        # ----------------------------------------------------------------
        if section.startswith("interface"):
            verb, props = _parse_command_props(line)
            if not props:
                continue
            if "name" in props:
                nm = props["name"]
                iface_meta.setdefault(nm, {})
                iface_meta[nm].update(props)
            if "default-name" in props and "name" in props:
                iface_meta.setdefault(props["name"], {})
                iface_meta[props["name"]]["default-name"] = props.get("default-name", "")

        # ----------------------------------------------------------------
        # /ip address
        # ----------------------------------------------------------------
        if section == "ip address":
            verb, props = _parse_command_props(line)
            if verb != "add" or not props:
                continue
            addr = props.get("address", "")
            iface = props.get("interface", "")
            if addr and iface:
                addresses.append((iface, addr, raw))

        # ----------------------------------------------------------------
        # /ip firewall filter
        # ----------------------------------------------------------------
        if section == "ip firewall filter":
            verb, props = _parse_command_props(line)
            if verb != "add" or not props:
                continue
            filter_idx += 1
            action = props.get("action", "accept")
            chain = props.get("chain", "")
            canonical = _action_to_canonical(action)

            src = props.get("src-address") or props.get("src-address-list") or "any"
            dst = props.get("dst-address") or props.get("dst-address-list") or "any"

            proto = _normalize_proto(props.get("protocol", "tcp"))
            dport = props.get("dst-port") or props.get("dport") or "any"
            sport = props.get("src-port") or "any"

            comment = props.get("comment", "")
            rid = f"filter-{filter_idx}"
            if comment:
                rid = f"filter-{filter_idx}-{comment[:24]}"

            rule: Dict[str, Any] = {
                "rule_id": rid,
                "policy_name": comment or f"{chain}-{filter_idx}",
                "action": canonical,
                "source": src,
                "destination": dst,
                "port": dport,
                "source_port": sport,
                "protocol": proto,
                "has_explicit_id": True,
                "format_type": "mikrotik",
                "raw": raw,
                "chain": chain,
                "in_interface": props.get("in-interface", ""),
                "out_interface": props.get("out-interface", ""),
                "connection_state": props.get("connection-state", ""),
                "disabled": props.get("disabled", "no").lower() in ("yes", "true"),
            }
            if dport == "any" and proto == "ip":
                rule["protocol"] = "ip"
            backup.acls.append(rule)

        # ----------------------------------------------------------------
        # /ip firewall nat
        # ----------------------------------------------------------------
        if section == "ip firewall nat":
            verb, props = _parse_command_props(line)
            if verb != "add" or not props:
                continue
            chain = props.get("chain", "")
            act = (props.get("action") or "").lower()
            is_dnat = chain == "dstnat" or act == "dst-nat"

            if not is_dnat:
                if act in ("masquerade", "src-nat", "netmap"):
                    nat_idx += 1
                    backup.nat_rules.append(
                        NATRule(
                            rule_id=f"nat-{nat_idx}",
                            nat_type="dynamic",
                            direction="outbound",
                            translated_source=props.get("to-addresses")
                            or props.get("src-nat")
                            or None,
                            protocol=_normalize_proto(props.get("protocol", "ip")),
                            interface_out=props.get("out-interface") or None,
                            interface_in=props.get("in-interface") or None,
                            raw=raw,
                        )
                    )
                continue

            nat_idx += 1
            to_addr = props.get("to-addresses", "")
            to_ports = props.get("to-ports") or props.get("to-port")
            dst_addr = props.get("dst-address", "")
            proto = _normalize_proto(props.get("protocol", "tcp"))

            backup.nat_rules.append(
                NATRule(
                    rule_id=f"nat-{nat_idx}",
                    nat_type="static",
                    direction="inbound",
                    original_destination=dst_addr or None,
                    translated_destination=to_addr or None,
                    original_port=str(to_ports) if to_ports else None,
                    translated_port=str(to_ports) if to_ports else None,
                    protocol=proto if proto in ("tcp", "udp") else "ip",
                    interface_in=props.get("in-interface") or None,
                    interface_out=props.get("out-interface") or None,
                    raw=raw,
                )
            )

        # ----------------------------------------------------------------
        # /ip route
        # ----------------------------------------------------------------
        if section == "ip route":
            verb, props = _parse_command_props(line)
            if verb != "add" or not props:
                continue
            dst = props.get("dst-address", "0.0.0.0/0")
            gw = props.get("gateway", "") or props.get("gateway-status", "")
            dist = props.get("distance", "1")
            try:
                metric = int(dist) if dist else None
            except ValueError:
                metric = None
            nh: Optional[str] = None
            iface: Optional[str] = None
            if gw:
                if _is_ipv4(gw):
                    nh = gw
                else:
                    iface = gw
            backup.static_routes.append(
                StaticRoute(
                    destination=dst,
                    next_hop=nh,
                    interface=iface,
                    metric=metric,
                    raw=raw,
                )
            )

        # ----------------------------------------------------------------
        # /user
        # ----------------------------------------------------------------
        if section == "user":
            verb, props = _parse_command_props(line)
            if verb != "add" or not props:
                continue
            uname = props.get("name", "")
            if not uname:
                continue
            group = (props.get("group") or "").lower()
            priv: Optional[int] = 15 if group == "full" else None
            pw = props.get("password", "")
            backup.users.append(
                LocalUser(
                    username=uname,
                    privilege=priv,
                    secret_type="encrypted" if pw else None,
                    role=props.get("group") or None,
                    raw=raw,
                )
            )

        # ----------------------------------------------------------------
        # /snmp community
        # ----------------------------------------------------------------
        if section == "snmp community":
            verb, props = _parse_command_props(line)
            if verb != "add" or not props:
                continue
            comm = props.get("name", "")
            if not comm:
                continue
            rw = (props.get("write-access", "no") or "").lower() in ("yes", "true")
            access = "RW" if rw else "RO"
            acl = props.get("addresses", "")
            backup.snmp_communities.append(
                SNMPCommunity(
                    community=comm,
                    access=access,
                    acl=acl or None,
                    version="v2c",
                    raw=raw,
                )
            )

        # ----------------------------------------------------------------
        # /radius
        # ----------------------------------------------------------------
        if section == "radius":
            verb, props = _parse_command_props(line)
            if verb != "add" or not props:
                continue
            addr = props.get("address", "")
            secret = props.get("secret", "")
            if addr:
                backup.aaa_servers.append(
                    AAAServer(
                        server_type="radius",
                        address=addr,
                        key_present=bool(secret),
                        raw=raw,
                    )
                )

        # ----------------------------------------------------------------
        # /ip ipsec peer
        # ----------------------------------------------------------------
        if section == "ip ipsec peer":
            verb, props = _parse_command_props(line)
            if verb != "add" or not props:
                continue
            peer_addr = props.get("address", "")
            nm = props.get("name", peer_addr or f"peer-{len(backup.vpn_peers)}")
            secret = props.get("secret", "") or props.get("auth-key", "")
            backup.vpn_peers.append(
                VPNPeer(
                    peer_id=nm,
                    peer_address=peer_addr or None,
                    ike_version="2" if "2" in (props.get("exchange-mode", "")) else "1",
                    encryption=None,
                    hashing=None,
                    dh_group=None,
                    psk_present=bool(secret),
                    raw=raw,
                )
            )

        # ----------------------------------------------------------------
        # /ip service — management daemons
        # ----------------------------------------------------------------
        if section == "ip service":
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "set" and "=" not in parts[1]:
                svc = parts[1]
                rest = " ".join(parts[2:])
                ip_services[svc] = parse_routeros_props(rest)

    # ---- merge interfaces + addresses ---------------------------------
    by_iface: Dict[str, InterfaceConfig] = {}
    for iface, cidr, rawl in addresses:
        host = _host_from_cidr(cidr) or ""

        meta = iface_meta.get(iface, {})
        disabled = str(meta.get("disabled", "no")).lower() in ("yes", "true")
        desc = meta.get("comment", "") or meta.get("default-name", "")

        ic = InterfaceConfig(
            name=iface,
            description=str(desc) if desc else "",
            ip_address=host or None,
            subnet_mask=None,
            cidr=cidr if "/" in cidr else (host or None),
            shutdown=disabled,
            nameif=iface,
            is_public=is_public_ipv4(host),
            raw=rawl,
        )
        by_iface[iface] = ic

    for name, meta in iface_meta.items():
        if name not in by_iface:
            disabled = str(meta.get("disabled", "no")).lower() in ("yes", "true")
            by_iface[name] = InterfaceConfig(
                name=name,
                description=str(meta.get("comment", "")),
                shutdown=disabled,
                nameif=name,
                raw="",
            )
    backup.interfaces.extend(by_iface.values())

    # ---- /ip service → ServiceFlags -------------------------------------
    flags = backup.service_flags
    svc_ftp = ip_services.get("ftp", {})
    svc_telnet = ip_services.get("telnet", {})
    svc_www = ip_services.get("www", {})
    svc_ssl = ip_services.get("www-ssl", {}) or ip_services.get("ssl", {})

    def _svc_enabled(svc_props: Dict[str, str]) -> bool:
        return svc_props.get("disabled", "no").lower() not in ("yes", "true")

    flags.telnet_enabled = _svc_enabled(svc_telnet) if svc_telnet else flags.telnet_enabled
    flags.http_server_enabled = _svc_enabled(svc_www) if svc_www else flags.http_server_enabled
    flags.https_server_enabled = _svc_enabled(svc_ssl) if svc_ssl else flags.https_server_enabled

    # ---- object_groups: none required for rule resolution in MVP --------
    if backup.section_counts["interfaces"] == 0 and backup.section_counts["acls"] == 0:
        backup.parser_confidence = "Low"
        backup.parse_warnings.append(
            "No interfaces or firewall filter rules detected. "
            "Confirm this is a RouterOS text export (`/export`)."
        )

    return backup


__all__ = [
    "looks_like_mikrotik",
    "parse_mikrotik_backup",
    "parse_routeros_props",
]
