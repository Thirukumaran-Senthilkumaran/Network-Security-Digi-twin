"""Cisco IOS configuration parser.

Produces canonical rule dicts (the same shape consumed by `diff_engine.py` and
`risk_engine.py`) from real-world Cisco IOS / IOS XE running-configs.

Supported surface (v0.3.0):

- Numbered standard ACLs (1-99, 1300-1999):
    access-list 10 permit 10.0.0.0 0.0.0.255
    access-list 10 deny any

- Numbered extended ACLs (100-199, 2000-2699):
    access-list 100 permit tcp any host 192.168.1.10 eq 443
    access-list 100 deny ip 10.10.0.0 0.0.255.255 any

- Named ACLs (standard or extended):
    ip access-list extended WEB-INBOUND
     permit tcp any host 192.168.1.10 eq 443
     deny ip any any log

- Port operators: eq, gt, lt, neq, range
- Wildcard mask -> CIDR conversion (0.0.0.255 -> /24, host -> /32, any -> any)
- Protocols: tcp, udp, ip, icmp (others passed through)
- Trailing keywords like `log`, `established`, `time-range NAME` are ignored
  (not action-altering for diff/risk).

Out of scope (deferred):
- object-group expansion (rules referencing groups are flagged with
  `unresolved_object_group=True` in extras so the risk engine can call them out)
- crypto map / class-map / policy-map
- IPv6
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from parsers.base import BaseParser

CISCO_MARKERS = (
    "access-list ",
    "ip access-list ",
    "permit ",
    "deny ",
    "interface ",
    "ip route ",
    "hostname ",
    "version ",
    "crypto map ",
    "class-map ",
    "policy-map ",
    "object-group ",
    "router ospf",
    "router bgp",
    "router eigrp",
    "vlan ",
)


def _looks_like_cisco_ios(text: str) -> bool:
    """Heuristic: count Cisco markers in the first ~200 lines."""
    score = 0
    for line in text.splitlines()[:200]:
        stripped = line.strip().lower()
        if not stripped:
            continue
        for marker in CISCO_MARKERS:
            if stripped.startswith(marker):
                score += 1
                break
    return score >= 2


# ---------------------------------------------------------------------------
# Wildcard mask helpers
# ---------------------------------------------------------------------------


def _wildcard_to_cidr_prefix(mask: str) -> Optional[int]:
    """Convert a Cisco wildcard mask (e.g. '0.0.0.255') to a CIDR prefix length.

    Returns None if the mask is non-contiguous (which Cisco allows but we don't
    try to express in CIDR — those rules keep the raw mask in extras instead).
    """
    octets = mask.split(".")
    if len(octets) != 4:
        return None

    try:
        bits = "".join(format(255 - int(octet), "08b") for octet in octets)
    except ValueError:
        return None

    if "01" in bits:
        return None
    return bits.count("1")


def _format_address_with_mask(address: str, mask: str) -> str:
    """Combine an address + wildcard mask into a CIDR or raw fallback."""
    if mask == "0.0.0.0":
        return address
    prefix = _wildcard_to_cidr_prefix(mask)
    if prefix is None:
        return f"{address} {mask}"
    if prefix == 32:
        return address
    return f"{address}/{prefix}"


# ---------------------------------------------------------------------------
# Token consumers
# ---------------------------------------------------------------------------


def _consume_address(tokens: List[str], index: int) -> Tuple[str, int]:
    """Read the next address token group.

    Cisco extended ACL address forms:
      any
      host A.B.C.D
      A.B.C.D W.W.W.W       (network + wildcard mask)
      object-group NAME     (placeholder; flagged for risk engine)
    Returns (canonical_address_string, new_index).
    """
    if index >= len(tokens):
        return "", index

    token = tokens[index].lower()

    if token == "any":
        return "any", index + 1
    if token == "host" and index + 1 < len(tokens):
        return tokens[index + 1], index + 2
    if token == "object-group" and index + 1 < len(tokens):
        return f"object-group:{tokens[index + 1]}", index + 2
    if index + 1 < len(tokens) and _looks_like_ipv4(tokens[index + 1]):
        return _format_address_with_mask(tokens[index], tokens[index + 1]), index + 2
    return tokens[index], index + 1


def _looks_like_ipv4(token: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", token))


def _consume_port(tokens: List[str], index: int) -> Tuple[str, int]:
    """Read an optional Cisco port operator and value(s)."""
    if index >= len(tokens):
        return "any", index

    operator = tokens[index].lower()

    if operator == "eq" and index + 1 < len(tokens):
        return tokens[index + 1], index + 2
    if operator == "gt" and index + 1 < len(tokens):
        return f">{tokens[index + 1]}", index + 2
    if operator == "lt" and index + 1 < len(tokens):
        return f"<{tokens[index + 1]}", index + 2
    if operator == "neq" and index + 1 < len(tokens):
        return f"!={tokens[index + 1]}", index + 2
    if operator == "range" and index + 2 < len(tokens):
        return f"{tokens[index + 1]}-{tokens[index + 2]}", index + 3
    return "any", index


# ---------------------------------------------------------------------------
# ACE (access-control entry) parser
# ---------------------------------------------------------------------------


def _parse_extended_ace(
    tokens: List[str],
    rule_id: str,
    raw_line: str,
) -> Optional[Dict]:
    """Parse one extended ACL ACE: 'permit tcp any host 1.1.1.1 eq 443 [log]'."""
    if len(tokens) < 4:
        return None

    action_word = tokens[0].lower()
    if action_word not in ("permit", "deny"):
        return None

    protocol = tokens[1].lower()
    index = 2

    source, index = _consume_address(tokens, index)

    source_port = "any"
    if index < len(tokens) and tokens[index].lower() in ("eq", "gt", "lt", "neq", "range"):
        source_port, index = _consume_port(tokens, index)

    destination, index = _consume_address(tokens, index)

    destination_port = "any"
    if index < len(tokens) and tokens[index].lower() in ("eq", "gt", "lt", "neq", "range"):
        destination_port, index = _consume_port(tokens, index)

    if not source or not destination:
        return None

    rule = {
        "rule_id": rule_id,
        "action": "allow" if action_word == "permit" else "deny",
        "source": source.lower(),
        "destination": destination.lower(),
        "port": destination_port,
        "source_port": source_port,
        "protocol": protocol,
        "has_explicit_id": False,
        "format_type": "cisco_ios",
        "raw": raw_line.strip(),
    }

    if source.startswith("object-group:") or destination.startswith("object-group:"):
        rule["unresolved_object_group"] = True
    return rule


def _parse_standard_ace(
    tokens: List[str],
    rule_id: str,
    raw_line: str,
) -> Optional[Dict]:
    """Parse a standard ACL ACE: 'permit 10.0.0.0 0.0.0.255' or 'deny any'."""
    if len(tokens) < 2:
        return None

    action_word = tokens[0].lower()
    if action_word not in ("permit", "deny"):
        return None

    source, _ = _consume_address(tokens, 1)
    if not source:
        return None

    return {
        "rule_id": rule_id,
        "action": "allow" if action_word == "permit" else "deny",
        "source": source.lower(),
        "destination": "any",
        "port": "any",
        "protocol": "ip",
        "has_explicit_id": False,
        "format_type": "cisco_ios",
        "raw": raw_line.strip(),
    }


# ---------------------------------------------------------------------------
# Top-level parsing loop
# ---------------------------------------------------------------------------


_NAMED_ACL_HEADER = re.compile(
    r"^ip\s+access-list\s+(standard|extended)\s+(\S+)",
    re.IGNORECASE,
)
_NUMBERED_ACL_LINE = re.compile(
    r"^access-list\s+(\d+)\s+(.*)",
    re.IGNORECASE,
)


def _is_extended_acl_number(acl_id: str) -> bool:
    try:
        number = int(acl_id)
    except ValueError:
        return False
    return 100 <= number <= 199 or 2000 <= number <= 2699


def parse_cisco_ios_acls(text: str) -> List[Dict]:
    """Return canonical rule dicts for every ACE found in the given config."""
    rules: List[Dict] = []
    sequence_by_acl: Dict[str, int] = {}

    current_named_acl: Optional[Tuple[str, str]] = None  # (kind, name)

    for raw_line in text.splitlines():
        stripped = raw_line.strip()

        if not stripped or stripped.startswith("!"):
            current_named_acl = None
            continue

        named_match = _NAMED_ACL_HEADER.match(stripped)
        if named_match:
            current_named_acl = (named_match.group(1).lower(), named_match.group(2))
            continue

        numbered_match = _NUMBERED_ACL_LINE.match(stripped)
        if numbered_match:
            current_named_acl = None
            acl_id = numbered_match.group(1)
            body = numbered_match.group(2).strip()
            tokens = body.split()
            sequence_by_acl[acl_id] = sequence_by_acl.get(acl_id, 0) + 1
            rule_id = f"acl-{acl_id}-{sequence_by_acl[acl_id]}"

            if _is_extended_acl_number(acl_id):
                rule = _parse_extended_ace(tokens, rule_id, raw_line)
            else:
                rule = _parse_standard_ace(tokens, rule_id, raw_line)

            if rule is not None:
                rules.append(rule)
            continue

        if current_named_acl is not None:
            kind, name = current_named_acl
            tokens = stripped.split()
            if not tokens or tokens[0].lower() not in ("permit", "deny"):
                continue
            sequence_by_acl[name] = sequence_by_acl.get(name, 0) + 1
            rule_id = f"acl-{name}-{sequence_by_acl[name]}"
            rule = (
                _parse_extended_ace(tokens, rule_id, raw_line)
                if kind == "extended"
                else _parse_standard_ace(tokens, rule_id, raw_line)
            )
            if rule is not None:
                rules.append(rule)

    return rules


# ---------------------------------------------------------------------------
# Public class
# ---------------------------------------------------------------------------


class CiscoIOSParser(BaseParser):
    vendor_name = "cisco_ios"
    confidence_floor = "High"

    def can_parse(self, text: str) -> bool:
        return _looks_like_cisco_ios(text)

    def parse(self, text: str) -> List[Dict]:
        return parse_cisco_ios_acls(text)
