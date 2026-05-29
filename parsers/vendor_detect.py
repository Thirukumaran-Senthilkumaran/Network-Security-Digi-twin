"""Auto-detect the vendor of a configuration backup blob (v0.3.0).

Heuristics-first; when a backup has 100s of lines we want to pick the right
parser without asking the user. Returns one of:

    "cisco_asa", "cisco_ios", "fortigate", "sophos", "sonicwall",
    "mikrotik", "paloalto", "unknown"

`sophos`    — XML rooted at `<Configuration>` (capital C) with SFOS-specific
              tags such as `<FirewallRule>`, `<IPHost>`, `<SystemServices>`.
`sonicwall` — SonicOS CLI export (text) with markers such as `access-rule from`,
              `nat-policy`, `address-object ipv4`, `vpn policy`, `ike-encryption`.
`mikrotik`  — RouterOS text export: slash-section headers (`/ip firewall filter`),
              `key=value` property lines, `# … by RouterOS X.Y` banner.
`paloalto`  — XML rooted at lowercase `<config>` (PanOS export) or
              `<response><result>` (API output).
"""

from __future__ import annotations

import re
from typing import Tuple

from parsers.mikrotik_backup import looks_like_mikrotik

ASA_MARKERS = (
    "ASA Version",
    "names\n",
    "interface management",
    "nameif",
    "security-level",
    "object network",
    "object-group network",
    "access-group",
    "no asdm history enable",
    "fragment ",
    "boot system disk0",
    "ftp mode passive",
)

IOS_MARKERS = (
    "Cisco IOS Software",
    "Configuration last modified",
    "service password-encryption",
    "service timestamps",
    "boot-start-marker",
    "boot-end-marker",
    "ip cef",
    "no ip domain lookup",
    "line vty",
    "line con 0",
    "ip access-list",
    "router ospf",
    "router bgp",
    "router eigrp",
    "spanning-tree mode",
)

FORTIGATE_MARKERS = (
    "config system global",
    "config firewall policy",
    "config firewall address",
    "config router static",
    "config system interface",
    "edit \"",
    "set hostname",
    "next\nend",
)

SOPHOS_MARKERS = (
    "<Configuration",
    "<FirewallRule>",
    "<IPHost>",
    "<SystemServices>",
    "<NetworkPolicy>",
    "<IPSecConnection>",
    "<Login>",
    "<APIVersion>",
    "<SFOSVersion>",
    "<DeviceName>",
    "Sophos Firewall",
)

# SonicOS CLI export markers (CLI text, not XML).
SONICWALL_MARKERS = (
    "address-object ipv4",
    "address-group ipv4",
    "service-object",
    "access-rule from",
    "nat-policy",
    "vpn policy",
    "ike-encryption",
    "ipsec-encryption",
    "ike-dh-group",
    "https-management",
    "telnet-management",
    "ssh-management",
    "snmp-server community",
    "SonicOS",
    "SonicWall",
    "SonicWALL",
)

# Sophos and Palo Alto are both XML; we differentiate by root tag case.
# Sophos: `<Configuration>` (capital C). Palo Alto: `<config>` (lowercase).
SOPHOS_XML_ROOT = re.compile(r"<\s*Configuration\b")
PALOALTO_XML_HINT = re.compile(r"<\s*(config|response)\b")  # lowercase only


def _count_markers(text: str, markers: Tuple[str, ...]) -> int:
    score = 0
    sample = text[:60_000]  # cap for very large configs
    lower = sample.lower()
    for marker in markers:
        if marker.lower() in lower:
            score += 1
    return score


def _count_markers_case_sensitive(text: str, markers: Tuple[str, ...]) -> int:
    """Sophos XML element names are case-sensitive (`<Configuration>` vs `<config>`),
    so we don't lowercase before matching."""
    score = 0
    sample = text[:60_000]
    for marker in markers:
        if marker in sample:
            score += 1
    return score


def detect_vendor(text: str) -> str:
    """Return one of cisco_asa / cisco_ios / fortigate / sophos / sonicwall /
    mikrotik / paloalto / unknown."""
    if not text or not text.strip():
        return "unknown"

    stripped = text.lstrip()
    if stripped.startswith("<"):
        sample = stripped[:4000]
        # Sophos check first (capital `<Configuration`) so PAN's lowercase
        # `<config>` does not steal Sophos exports.
        if SOPHOS_XML_ROOT.search(sample) or _count_markers_case_sensitive(text, SOPHOS_MARKERS) >= 2:
            return "sophos"
        if PALOALTO_XML_HINT.search(sample):
            return "paloalto"

    if looks_like_mikrotik(text):
        return "mikrotik"

    asa_score = _count_markers(text, ASA_MARKERS)
    ios_score = _count_markers(text, IOS_MARKERS)
    forti_score = _count_markers(text, FORTIGATE_MARKERS)
    sonic_score = _count_markers(text, SONICWALL_MARKERS)

    # SonicOS shares some keywords with Cisco IOS (e.g. `interface`, `ip route`)
    # so we require a strong SonicWall-specific lead before claiming sonicwall.
    sonic_hard_signal = (
        "address-object ipv4" in text
        or "access-rule from" in text
        or "nat-policy" in text
        or "ike-encryption" in text
    )
    if sonic_hard_signal and sonic_score >= 3 and sonic_score >= max(
        asa_score, ios_score, forti_score
    ):
        return "sonicwall"

    if forti_score >= 2 and forti_score >= max(asa_score, ios_score):
        return "fortigate"

    # ASA and IOS share many lines (interfaces, ACLs). The strongest tell-tale
    # for ASA is "ASA Version" / nameif / security-level.
    asa_hard_signal = ("ASA Version" in text) or ("security-level" in text and "nameif" in text)
    if asa_hard_signal and asa_score >= 2:
        return "cisco_asa"

    if ios_score >= 2 and ios_score >= asa_score:
        return "cisco_ios"
    if asa_score >= 2:
        return "cisco_asa"

    return "unknown"


def vendor_display_name(vendor_key: str) -> str:
    return {
        "cisco_ios": "Cisco IOS / IOS-XE",
        "cisco_asa": "Cisco ASA",
        "fortigate": "Fortinet FortiGate",
        "sophos": "Sophos Firewall (SFOS)",
        "sonicwall": "SonicWall (SonicOS)",
        "mikrotik": "MikroTik RouterOS",
        "paloalto": "Palo Alto Networks (PAN-OS)",
        "unknown": "Unknown / Generic",
    }.get(vendor_key, vendor_key)
