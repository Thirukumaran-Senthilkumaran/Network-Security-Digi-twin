"""Cisco ASA / ASA-X full backup parser (v0.3.0).

Reuses the Cisco IOS backup parser for sections that share syntax:
- interfaces (nameif + security-level already modeled)
- users (`username NAME password TYPE STR`)
- AAA-server (legacy + modern)
- ISAKMP / crypto map basics
- service flags (subset)

ASA-specific overrides handled here:
- ACLs: ASA uses `access-list NAME extended permit tcp src dst eq port` —
  the existing parsers.cisco_ios.parse_cisco_ios_acls already handles this
  shape via its named-ACL branch (treating `access-list NAME extended`
  similar to `ip access-list extended NAME`). For full coverage we add a
  dedicated ASA ACL parser that handles the inline `access-list NAME
  extended ...` line shape that IOS does not have.
- NAT: ASA 8.3+ uses `object network NAME / nat (...) static ...` blocks
  and twice-NAT lines `nat (inside,outside) source static ...`.
- `enable password TYPE STR` → treated as a synthetic `enable` user.
"""

from __future__ import annotations

import re
from typing import List

from parsers.backup_model import (
    BackupConfig,
    LocalUser,
    NATRule,
    is_public_ipv4,
)
from parsers.cisco_ios_backup import (
    _iter_blocks,
    _parse_aaa,
    _parse_globals,
    _parse_interfaces,
    _parse_object_groups,
    _parse_snmp,
    _parse_static_routes,
    _parse_service_flags,
    _parse_users,
    _parse_vpn,
)


# ---------------------------------------------------------------------------
# ASA ACLs
# ---------------------------------------------------------------------------


_ASA_ACL_LINE_RE = re.compile(
    r"^access-list\s+(\S+)\s+extended\s+(.*)",
    re.IGNORECASE,
)


def _parse_asa_acls(text: str, backup: BackupConfig) -> None:
    """Parse ASA-style flat ACLs.

    Each line: `access-list NAME extended permit tcp HOST/NET HOST/NET eq PORT`
    We translate them into the same canonical rule dict shape used by Cisco IOS.
    """
    from parsers.cisco_ios import _parse_extended_ace

    sequence_by_name = {}
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("!"):
            continue
        m = _ASA_ACL_LINE_RE.match(stripped)
        if not m:
            continue
        name = m.group(1)
        body = m.group(2).strip()
        tokens = body.split()
        sequence_by_name[name] = sequence_by_name.get(name, 0) + 1
        rule_id = f"acl-{name}-{sequence_by_name[name]}"
        rule = _parse_extended_ace(tokens, rule_id, raw_line)
        if rule is None:
            continue
        rule["format_type"] = "cisco_asa"
        backup.acls.append(rule)


# ---------------------------------------------------------------------------
# ASA NAT (object-based + twice-NAT)
# ---------------------------------------------------------------------------


_OBJECT_NETWORK_HEADER_RE = re.compile(r"^object\s+network\s+(\S+)", re.IGNORECASE)
_TWICE_NAT_RE = re.compile(
    r"^nat\s+\((\S+),(\S+)\)\s+source\s+(static|dynamic)\s+(\S+)\s+(\S+)"
    r"(?:\s+destination\s+static\s+(\S+)\s+(\S+))?"
    r"(?:\s+service\s+(\S+)\s+(\S+))?",
    re.IGNORECASE,
)
_OBJECT_NAT_LINE_RE = re.compile(
    r"^nat\s+\((\S+),(\S+)\)\s+(static|dynamic)\s+(\S+)"
    r"(?:\s+service\s+(tcp|udp)\s+(\S+)\s+(\S+))?",
    re.IGNORECASE,
)


def _parse_asa_nat(text: str, backup: BackupConfig) -> None:
    counter = 0

    # Object-based NAT (8.3+ block form)
    for header, body in _iter_blocks(text):
        m = _OBJECT_NETWORK_HEADER_RE.match(header.strip())
        if not m:
            continue
        object_name = m.group(1)
        host_or_subnet: str | None = None
        for line in body:
            low = line.lower()
            if low.startswith("host "):
                host_or_subnet = line.split()[1]
            elif low.startswith("subnet "):
                host_or_subnet = line.split(None, 1)[1]
            elif low.startswith("nat "):
                nat_match = _OBJECT_NAT_LINE_RE.match(line)
                if not nat_match:
                    continue
                counter += 1
                rule = NATRule(
                    rule_id=f"nat-{object_name}-{counter}",
                    nat_type="static" if nat_match.group(3).lower() == "static" else "dynamic",
                    direction="inbound",
                    interface_in=nat_match.group(1),
                    interface_out=nat_match.group(2),
                    original_destination=host_or_subnet,
                    translated_destination=nat_match.group(4),
                    protocol=(nat_match.group(5) or "ip").lower(),
                    original_port=nat_match.group(6),
                    translated_port=nat_match.group(7),
                    raw=f"object network {object_name} :: {line}",
                )
                backup.nat_rules.append(rule)

    # Twice-NAT (line form, outside any object)
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped.lower().startswith("nat ("):
            continue
        m = _TWICE_NAT_RE.match(stripped)
        if not m:
            continue
        counter += 1
        backup.nat_rules.append(
            NATRule(
                rule_id=f"nat-twice-{counter}",
                nat_type="static" if m.group(3).lower() == "static" else "dynamic",
                direction="inbound",
                interface_in=m.group(1),
                interface_out=m.group(2),
                original_source=m.group(4),
                translated_source=m.group(5),
                original_destination=m.group(6),
                translated_destination=m.group(7),
                protocol=(m.group(8) or "ip").lower(),
                original_port=m.group(9) if m.group(9) else None,
                translated_port=m.group(9) if m.group(9) else None,
                raw=stripped,
            )
        )


# ---------------------------------------------------------------------------
# ASA enable password as synthetic user
# ---------------------------------------------------------------------------


_ENABLE_PWD_RE = re.compile(
    r"^enable\s+password\s+(?:(\d+)\s+)?\S+",
    re.IGNORECASE,
)


def _parse_asa_enable(text: str, backup: BackupConfig) -> None:
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        m = _ENABLE_PWD_RE.match(stripped)
        if not m:
            continue
        backup.users.append(
            LocalUser(
                username="<enable>",
                privilege=15,
                secret_type=m.group(1),
                role="enable_secret",
                raw=stripped,
            )
        )


# ---------------------------------------------------------------------------
# Top-level entry
# ---------------------------------------------------------------------------


def parse_cisco_asa_backup(text: str) -> BackupConfig:
    """Parse a Cisco ASA / ASA-X running-config into a BackupConfig."""
    backup = BackupConfig(vendor="cisco_asa", parser_confidence="High")

    if not text or not text.strip():
        backup.parser_confidence = "Low"
        backup.parse_warnings.append("Empty configuration text.")
        return backup

    _parse_globals(text, backup)
    _parse_interfaces(text, backup)
    _parse_asa_acls(text, backup)
    _parse_asa_nat(text, backup)
    _parse_static_routes(text, backup)
    _parse_users(text, backup)
    _parse_asa_enable(text, backup)
    _parse_snmp(text, backup)
    _parse_aaa(text, backup)
    _parse_vpn(text, backup)
    _parse_service_flags(text, backup)
    _parse_object_groups(text, backup)

    # Mark public interfaces (nameif outside / public IP)
    for iface in backup.interfaces:
        if iface.nameif and iface.nameif.lower() == "outside":
            iface.is_public = iface.is_public or is_public_ipv4(iface.ip_address)

    if backup.section_counts["interfaces"] == 0 and backup.section_counts["acls"] == 0:
        backup.parser_confidence = "Low"
        backup.parse_warnings.append(
            "No interfaces or ACLs detected. Confirm this is a Cisco ASA config."
        )

    return backup


__all__ = ["parse_cisco_asa_backup"]
