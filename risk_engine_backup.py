"""Section-aware risk engine for full firewall backups (v0.3.0).

Consumes the output of `diff_engine_backup.diff_backups` and produces a list
of risk findings that span *all* sections, not just ACLs. Findings are emitted
in the same shape as the existing `risk_engine.py` so the dashboard / report
renderers and the rollout decision engine keep working unchanged.

Finding shape:

    {
        "title":        "New admin user",
        "severity":     "High" | "Medium" | "Low" | "Info",
        "category":     "users" | "interfaces" | "nat" | "routing" | "snmp" |
                        "vpn" | "services" | "aaa" | "acls" | "metadata",
        "details":      "Free-form explanation",
        "evidence":     {...},   # the raw diff entry that triggered this
        "recommendation": "...",
    }
"""

from __future__ import annotations

from typing import Any, Dict, List

from parsers.backup_model import is_public_ipv4


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _finding(
    title: str,
    severity: str,
    category: str,
    details: str,
    evidence: Dict[str, Any],
    recommendation: str,
) -> Dict[str, Any]:
    return {
        "title": title,
        "severity": severity,
        "category": category,
        "details": details,
        "evidence": evidence,
        "recommendation": recommendation,
    }


# ---------------------------------------------------------------------------
# Section analyzers
# ---------------------------------------------------------------------------


def _analyze_users(section: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    for added in section.get("added", []):
        priv = added.get("privilege") or 0
        secret_type = added.get("secret_type") or ""
        if priv >= 15:
            findings.append(
                _finding(
                    title=f"New privilege-15 user added: {added.get('username')}",
                    severity="High",
                    category="users",
                    details="A new user with full administrative privileges was added.",
                    evidence=added,
                    recommendation=(
                        "Verify this account was approved through change management. "
                        "Confirm MFA / TACACS auth is enforced before deploying."
                    ),
                )
            )
        else:
            findings.append(
                _finding(
                    title=f"New local user added: {added.get('username')}",
                    severity="Medium",
                    category="users",
                    details="A new local user account appeared in the changed config.",
                    evidence=added,
                    recommendation="Confirm intent and ensure secret type is 8 or 9 (PBKDF2/scrypt).",
                )
            )

        if secret_type == "0":
            findings.append(
                _finding(
                    title=f"Cleartext password for user {added.get('username')}",
                    severity="High",
                    category="users",
                    details="Password is stored in cleartext (Cisco type 0).",
                    evidence=added,
                    recommendation="Use `secret` (type 9 / scrypt) instead of `password 0`.",
                )
            )

    for removed in section.get("removed", []):
        if (removed.get("privilege") or 0) >= 15:
            findings.append(
                _finding(
                    title=f"Privilege-15 user removed: {removed.get('username')}",
                    severity="Medium",
                    category="users",
                    details="A privileged admin user was deleted. Confirm this is intentional.",
                    evidence=removed,
                    recommendation="Cross-check against ticket / approval before rollout.",
                )
            )

    for modified in section.get("modified", []):
        before = modified.get("before", {})
        after = modified.get("after", {})
        if (before.get("privilege") or 0) < 15 and (after.get("privilege") or 0) >= 15:
            findings.append(
                _finding(
                    title=f"User {after.get('username')} promoted to privilege 15",
                    severity="High",
                    category="users",
                    details="A non-admin user is being promoted to full admin.",
                    evidence=modified,
                    recommendation="Block deployment without explicit security approval.",
                )
            )

    return findings


def _analyze_snmp(section: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for added in section.get("added", []):
        community = (added.get("community") or "").lower()
        access = (added.get("access") or "RO").upper()
        is_default = community in ("public", "private", "community", "cisco")
        if is_default:
            findings.append(
                _finding(
                    title=f"Default SNMP community added: '{community}'",
                    severity="High",
                    category="snmp",
                    details="Default communities are well-known to attackers and trivially enumerated.",
                    evidence=added,
                    recommendation="Use a unique community per device, or migrate to SNMPv3.",
                )
            )
        if access == "RW":
            findings.append(
                _finding(
                    title=f"SNMP read-write community added: '{community}'",
                    severity="High",
                    category="snmp",
                    details="Read-write SNMP allows configuration modification over the network.",
                    evidence=added,
                    recommendation="Restrict to read-only or migrate to SNMPv3 with authPriv.",
                )
            )
        if not added.get("acl"):
            findings.append(
                _finding(
                    title=f"SNMP community '{community}' has no ACL filter",
                    severity="Medium",
                    category="snmp",
                    details="Without an ACL, the community is reachable from any source.",
                    evidence=added,
                    recommendation="Add an `access-list` to limit SNMP polling sources.",
                )
            )
    return findings


def _analyze_routes(section: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for added in section.get("added", []):
        destination = added.get("destination") or ""
        next_hop = added.get("next_hop") or ""
        if destination in ("0.0.0.0/0", "0.0.0.0 0.0.0.0"):
            findings.append(
                _finding(
                    title="New default route added",
                    severity="High",
                    category="routing",
                    details=f"A default route via {next_hop or added.get('interface')} was added.",
                    evidence=added,
                    recommendation="Verify next-hop trust and impact on existing internet egress.",
                )
            )
            continue
        if next_hop and is_public_ipv4(next_hop):
            findings.append(
                _finding(
                    title=f"Static route via public next-hop {next_hop}",
                    severity="Medium",
                    category="routing",
                    details=f"Route to {destination} via public IP {next_hop}.",
                    evidence=added,
                    recommendation="Confirm the next-hop is a sanctioned upstream peer.",
                )
            )
    for removed in section.get("removed", []):
        if removed.get("destination") in ("0.0.0.0/0", "0.0.0.0 0.0.0.0"):
            findings.append(
                _finding(
                    title="Default route removed",
                    severity="High",
                    category="routing",
                    details="The device-wide default route was removed; this can break egress.",
                    evidence=removed,
                    recommendation="Verify a replacement default route exists or this device is not an edge.",
                )
            )
    return findings


def _analyze_nat(section: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for added in section.get("added", []):
        nat_type = added.get("nat_type") or ""
        if nat_type == "static" and added.get("translated_destination"):
            translated = added.get("translated_destination") or ""
            findings.append(
                _finding(
                    title=f"New static NAT (port-forward) on {added.get('original_port') or 'any'} → {translated}",
                    severity="High" if added.get("original_port") in ("22", "23", "3389", "445") else "Medium",
                    category="nat",
                    details=(
                        f"A new inbound static NAT exposes {translated} on port "
                        f"{added.get('original_port') or 'any'} ({added.get('protocol', 'ip').upper()})."
                    ),
                    evidence=added,
                    recommendation="Confirm there's an ACL restricting source IPs and the service is hardened.",
                )
            )
    for removed in section.get("removed", []):
        if removed.get("nat_type") == "static":
            findings.append(
                _finding(
                    title=f"Static NAT removed",
                    severity="Low",
                    category="nat",
                    details="A previous port-forward / 1:1 NAT entry was removed.",
                    evidence=removed,
                    recommendation="Confirm the dependent service is no longer needed externally.",
                )
            )
    return findings


def _analyze_interfaces(section: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for added in section.get("added", []):
        ip = added.get("ip_address") or ""
        if added.get("is_public") or is_public_ipv4(ip):
            findings.append(
                _finding(
                    title=f"New interface with public IP: {added.get('name')} ({ip})",
                    severity="High",
                    category="interfaces",
                    details="A new interface was brought up on a public IP address.",
                    evidence=added,
                    recommendation=(
                        "Confirm an inbound ACL is applied (`ip access-group ... in`) "
                        "and management services (HTTPS/SSH) are restricted."
                    ),
                )
            )
        elif ip:
            findings.append(
                _finding(
                    title=f"New interface added: {added.get('name')} ({added.get('cidr') or ip})",
                    severity="Low",
                    category="interfaces",
                    details="A new internal interface was added.",
                    evidence=added,
                    recommendation="Confirm VLAN / segmentation matches the network design.",
                )
            )

    for modified in section.get("modified", []):
        before = modified.get("before", {})
        after = modified.get("after", {})
        if before.get("shutdown") and not after.get("shutdown"):
            findings.append(
                _finding(
                    title=f"Interface {after.get('name')} brought up (no shutdown)",
                    severity="Medium",
                    category="interfaces",
                    details="An interface that was administratively down is now up.",
                    evidence=modified,
                    recommendation="Verify intentional and review applied ACLs.",
                )
            )
        if before.get("acl_in") and not after.get("acl_in"):
            findings.append(
                _finding(
                    title=f"Inbound ACL removed from {after.get('name')}",
                    severity="High",
                    category="interfaces",
                    details=f"Inbound ACL '{before.get('acl_in')}' was removed; interface is now unfiltered.",
                    evidence=modified,
                    recommendation="Re-attach the ACL or confirm intentional and document.",
                )
            )
    return findings


def _analyze_vpn(section: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    weak_enc = {"des", "3des"}
    weak_hash = {"md5"}
    weak_dh = {"1", "2", "5"}

    for added in section.get("added", []):
        encryption = (added.get("encryption") or "").lower()
        hashing = (added.get("hashing") or "").lower()
        dh_group = added.get("dh_group") or ""
        flags = []
        if encryption in weak_enc:
            flags.append(f"weak encryption '{encryption}'")
        if hashing in weak_hash:
            flags.append(f"weak hash '{hashing}'")
        if dh_group in weak_dh:
            flags.append(f"deprecated DH group '{dh_group}'")
        if flags:
            findings.append(
                _finding(
                    title=f"New VPN peer {added.get('peer_id')} uses {', '.join(flags)}",
                    severity="High",
                    category="vpn",
                    details="The VPN proposal includes deprecated cryptography.",
                    evidence=added,
                    recommendation="Use AES-256, SHA-256+, DH group 14+ (or 19/20 ECDH).",
                )
            )

    return findings


def _analyze_service_flags(section: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for change in section.get("changed", []):
        flag = change.get("flag")
        before = change.get("before")
        after = change.get("after")

        if flag == "telnet_enabled" and after is True:
            findings.append(
                _finding(
                    title="Telnet enabled on management lines",
                    severity="High",
                    category="services",
                    details="Telnet sends credentials in cleartext.",
                    evidence=change,
                    recommendation="Use `transport input ssh` only; remove telnet.",
                )
            )
        elif flag == "ssh_version" and after == 1:
            findings.append(
                _finding(
                    title="SSH version 1 enabled",
                    severity="High",
                    category="services",
                    details="SSHv1 is cryptographically broken.",
                    evidence=change,
                    recommendation="`ip ssh version 2`.",
                )
            )
        elif flag == "password_encryption" and before in (True, None) and after is False:
            findings.append(
                _finding(
                    title="Password encryption disabled (`no service password-encryption`)",
                    severity="Medium",
                    category="services",
                    details="Local credentials are now stored in cleartext.",
                    evidence=change,
                    recommendation="Re-enable `service password-encryption`.",
                )
            )
        elif flag == "http_server_enabled" and before in (False, None) and after is True:
            findings.append(
                _finding(
                    title="Plain HTTP management server enabled",
                    severity="High",
                    category="services",
                    details="`ip http server` exposes management over HTTP.",
                    evidence=change,
                    recommendation="`no ip http server`; use HTTPS only.",
                )
            )
        elif flag == "ip_source_route" and after is True:
            findings.append(
                _finding(
                    title="IP source-routing enabled",
                    severity="Medium",
                    category="services",
                    details="IP source-route is a known attack vector and should be disabled.",
                    evidence=change,
                    recommendation="`no ip source-route`.",
                )
            )

    return findings


def _analyze_aaa(section: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for added in section.get("added", []):
        if not added.get("key_present"):
            findings.append(
                _finding(
                    title=f"AAA server {added.get('address')} configured without a shared key",
                    severity="Medium",
                    category="aaa",
                    details=f"{added.get('server_type','aaa').upper()} server has no key configured.",
                    evidence=added,
                    recommendation="Configure a strong shared key.",
                )
            )
    for removed in section.get("removed", []):
        findings.append(
            _finding(
                title=f"AAA server removed: {removed.get('address')}",
                severity="Medium",
                category="aaa",
                details="An authentication server was removed.",
                evidence=removed,
                recommendation="Confirm there is at least one remaining AAA server before deployment.",
            )
        )
    return findings


def _analyze_metadata(section: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if section.get("hostname_changed"):
        findings.append(
            _finding(
                title="Hostname changed",
                severity="Info",
                category="metadata",
                details=f"{section.get('hostname_before')} → {section.get('hostname_after')}",
                evidence=section,
                recommendation="Verify monitoring / DNS systems are updated.",
            )
        )
    if section.get("version_changed"):
        findings.append(
            _finding(
                title="Software version changed",
                severity="Info",
                category="metadata",
                details=f"{section.get('version_before')} → {section.get('version_after')}",
                evidence=section,
                recommendation="Check release notes and security advisories for the new version.",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Public entry
# ---------------------------------------------------------------------------


_SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}


def assess_backup_diff(diff: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Run every section analyzer and return a sorted list of findings."""
    sections = diff.get("sections", {})
    findings: List[Dict[str, Any]] = []

    findings += _analyze_users(sections.get("users", {}))
    findings += _analyze_snmp(sections.get("snmp_communities", {}))
    findings += _analyze_routes(sections.get("static_routes", {}))
    findings += _analyze_nat(sections.get("nat_rules", {}))
    findings += _analyze_interfaces(sections.get("interfaces", {}))
    findings += _analyze_vpn(sections.get("vpn_peers", {}))
    findings += _analyze_service_flags(sections.get("service_flags", {}))
    findings += _analyze_aaa(sections.get("aaa_servers", {}))
    findings += _analyze_metadata(sections.get("metadata", {}))

    findings.sort(key=lambda f: _SEVERITY_ORDER.get(f["severity"], 99))
    return findings


def summarize_severity(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for finding in findings:
        sev = finding.get("severity", "Info")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def overall_decision(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Roll up section findings into a deploy decision (block/review/allow)."""
    counts = summarize_severity(findings)
    if counts["High"] > 0:
        return {
            "decision": "Block",
            "level": "High",
            "summary": f"{counts['High']} high-severity finding(s) require approval before deploy.",
        }
    if counts["Medium"] > 0:
        return {
            "decision": "Review",
            "level": "Medium",
            "summary": f"{counts['Medium']} medium-severity finding(s) — review before deploy.",
        }
    if counts["Low"] > 0:
        return {
            "decision": "Allow",
            "level": "Low",
            "summary": f"{counts['Low']} low-severity finding(s) — informational.",
        }
    return {
        "decision": "Allow",
        "level": "None",
        "summary": "No risk findings detected in this backup compare.",
    }
