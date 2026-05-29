"""Section-aware diff engine for full firewall backups (v0.3.0).

Takes two `BackupConfig` instances (typically baseline + changed) and produces
a structured diff *per section*. For ACLs we delegate to the existing
`diff_engine.compare_rules` so the same risk/blast-radius pipeline keeps
working unchanged.

Returned shape:

    {
        "vendor_baseline": "cisco_ios",
        "vendor_changed": "cisco_ios",
        "vendor_changed_to": False,           # True if vendors differ (data quality alarm)
        "summary": {
            "added": {section: count, ...},
            "removed": {section: count, ...},
            "modified": {section: count, ...},
        },
        "sections": {
            "interfaces":      {"added": [...], "removed": [...], "modified": [...]},
            "acls":            {"added": [...], "removed": [...], "modified": [...]},
            "nat_rules":       {"added": [...], "removed": [...], "modified": [...]},
            "static_routes":   {...},
            "users":           {...},
            "snmp_communities":{...},
            "aaa_servers":     {...},
            "vpn_peers":       {...},
            "object_groups":   {...},
            "service_flags":   {"changed": [{"flag": "telnet_enabled", "before": False, "after": True}, ...]},
            "metadata":        {"hostname_changed": False, "domain_changed": False, "version_changed": False},
        },
    }
"""

from __future__ import annotations

from dataclasses import is_dataclass, asdict
from typing import Any, Callable, Dict, Hashable, List, Tuple

from diff_engine import compare_rules
from parsers.backup_model import BackupConfig


# ---------------------------------------------------------------------------
# Generic section diff helper
# ---------------------------------------------------------------------------


def _to_dict(item: Any) -> Dict[str, Any]:
    if hasattr(item, "to_dict") and callable(item.to_dict):
        return item.to_dict()
    if is_dataclass(item):
        return asdict(item)
    if isinstance(item, dict):
        return dict(item)
    return {"value": item}


def _diff_section(
    baseline_items: List[Any],
    changed_items: List[Any],
    identity: Callable[[Any], Hashable],
    fingerprint: Callable[[Any], Hashable] = None,
) -> Dict[str, List[Dict[str, Any]]]:
    """Diff two lists by an identity function.

    `identity` returns the stable key (e.g. interface name).
    `fingerprint` returns a comparable representation of the *content* — if
    two items share an identity but differ on fingerprint, that's a modification.
    Defaults to comparing the full dict.
    """
    if fingerprint is None:
        fingerprint = lambda x: tuple(sorted(_to_dict(x).items()))

    baseline_map = {identity(i): i for i in baseline_items}
    changed_map = {identity(i): i for i in changed_items}

    added: List[Dict[str, Any]] = []
    removed: List[Dict[str, Any]] = []
    modified: List[Dict[str, Any]] = []

    for key, ch in changed_map.items():
        if key not in baseline_map:
            added.append(_to_dict(ch))
            continue
        bl = baseline_map[key]
        if fingerprint(bl) != fingerprint(ch):
            modified.append(
                {
                    "key": key,
                    "before": _to_dict(bl),
                    "after": _to_dict(ch),
                }
            )

    for key, bl in baseline_map.items():
        if key not in changed_map:
            removed.append(_to_dict(bl))

    return {"added": added, "removed": removed, "modified": modified}


# ---------------------------------------------------------------------------
# Identity / fingerprint per section
# ---------------------------------------------------------------------------


def _interface_id(i) -> Hashable:
    return i.name.lower()


def _interface_fp(i) -> Hashable:
    return (
        (i.description or "").strip(),
        (i.cidr or i.ip_address or ""),
        (i.vlan or ""),
        i.shutdown,
        (i.nameif or ""),
        i.security_level if i.security_level is not None else -1,
        (i.acl_in or ""),
        (i.acl_out or ""),
    )


def _route_id(r) -> Hashable:
    return (r.destination, r.next_hop or r.interface or "")


def _route_fp(r) -> Hashable:
    return (r.destination, r.next_hop or "", r.interface or "", r.metric or 0)


def _user_id(u) -> Hashable:
    return u.username.lower()


def _user_fp(u) -> Hashable:
    return (u.username.lower(), u.privilege or 0, u.secret_type or "", u.role or "")


def _snmp_id(s) -> Hashable:
    return s.community


def _snmp_fp(s) -> Hashable:
    return (s.community, s.access, s.acl or "", s.version)


def _aaa_id(a) -> Hashable:
    return (a.server_type, a.address or "")


def _aaa_fp(a) -> Hashable:
    return (a.server_type, a.address or "", a.key_present)


def _vpn_id(v) -> Hashable:
    return v.peer_id


def _vpn_fp(v) -> Hashable:
    return (v.peer_id, v.peer_address or "", v.encryption or "", v.hashing or "", v.dh_group or "")


def _object_group_id(g) -> Hashable:
    return (g.group_type, g.name)


def _object_group_fp(g) -> Hashable:
    return (g.group_type, g.name, tuple(g.members))


def _nat_id(n) -> Hashable:
    """NAT rules don't usually have stable IDs, so we use their semantic fingerprint."""
    return (
        n.nat_type,
        n.protocol,
        n.original_source or "",
        n.translated_source or "",
        n.original_destination or "",
        n.translated_destination or "",
        n.original_port or "",
        n.translated_port or "",
    )


def _nat_fp(n) -> Hashable:
    return _nat_id(n)


# ---------------------------------------------------------------------------
# Service flags + metadata
# ---------------------------------------------------------------------------


_SERVICE_FLAG_FIELDS = (
    "password_encryption",
    "http_server_enabled",
    "https_server_enabled",
    "telnet_enabled",
    "ssh_enabled",
    "ssh_version",
    "cdp_enabled",
    "finger_enabled",
    "ip_source_route",
)


def _diff_service_flags(baseline: BackupConfig, changed: BackupConfig) -> List[Dict[str, Any]]:
    changes: List[Dict[str, Any]] = []
    bl = baseline.service_flags
    ch = changed.service_flags
    for field_name in _SERVICE_FLAG_FIELDS:
        bv = getattr(bl, field_name)
        cv = getattr(ch, field_name)
        if bv != cv:
            changes.append({"flag": field_name, "before": bv, "after": cv})
    if sorted(bl.logging_destinations) != sorted(ch.logging_destinations):
        changes.append(
            {
                "flag": "logging_destinations",
                "before": list(bl.logging_destinations),
                "after": list(ch.logging_destinations),
            }
        )
    return changes


def _diff_metadata(baseline: BackupConfig, changed: BackupConfig) -> Dict[str, Any]:
    return {
        "hostname_changed": baseline.hostname != changed.hostname,
        "hostname_before": baseline.hostname,
        "hostname_after": changed.hostname,
        "domain_changed": baseline.domain_name != changed.domain_name,
        "domain_before": baseline.domain_name,
        "domain_after": changed.domain_name,
        "version_changed": baseline.version != changed.version,
        "version_before": baseline.version,
        "version_after": changed.version,
    }


# ---------------------------------------------------------------------------
# Public entry
# ---------------------------------------------------------------------------


def diff_backups(baseline: BackupConfig, changed: BackupConfig) -> Dict[str, Any]:
    """Produce a section-by-section diff between two BackupConfigs."""
    sections: Dict[str, Any] = {}

    sections["interfaces"] = _diff_section(
        baseline.interfaces, changed.interfaces, _interface_id, _interface_fp
    )

    acl_diff = compare_rules(baseline.acls, changed.acls)
    sections["acls"] = {
        "added": list(acl_diff.get("added", [])),
        "removed": list(acl_diff.get("removed", [])),
        "modified": list(acl_diff.get("modified", [])),
    }

    sections["nat_rules"] = _diff_section(
        baseline.nat_rules, changed.nat_rules, _nat_id, _nat_fp
    )
    sections["static_routes"] = _diff_section(
        baseline.static_routes, changed.static_routes, _route_id, _route_fp
    )
    sections["users"] = _diff_section(
        baseline.users, changed.users, _user_id, _user_fp
    )
    sections["snmp_communities"] = _diff_section(
        baseline.snmp_communities, changed.snmp_communities, _snmp_id, _snmp_fp
    )
    sections["aaa_servers"] = _diff_section(
        baseline.aaa_servers, changed.aaa_servers, _aaa_id, _aaa_fp
    )
    sections["vpn_peers"] = _diff_section(
        baseline.vpn_peers, changed.vpn_peers, _vpn_id, _vpn_fp
    )
    sections["object_groups"] = _diff_section(
        baseline.object_groups, changed.object_groups, _object_group_id, _object_group_fp
    )

    sections["service_flags"] = {"changed": _diff_service_flags(baseline, changed)}
    sections["metadata"] = _diff_metadata(baseline, changed)

    summary = {
        "added": {},
        "removed": {},
        "modified": {},
    }
    for section_name, payload in sections.items():
        if section_name in ("service_flags", "metadata"):
            continue
        summary["added"][section_name] = len(payload.get("added", []))
        summary["removed"][section_name] = len(payload.get("removed", []))
        summary["modified"][section_name] = len(payload.get("modified", []))

    summary["service_flag_changes"] = len(sections["service_flags"]["changed"])
    summary["metadata_changes"] = sum(
        1 for k in ("hostname_changed", "domain_changed", "version_changed") if sections["metadata"][k]
    )

    return {
        "vendor_baseline": baseline.vendor,
        "vendor_changed": changed.vendor,
        "vendor_changed_to": baseline.vendor != changed.vendor,
        "summary": summary,
        "sections": sections,
    }
