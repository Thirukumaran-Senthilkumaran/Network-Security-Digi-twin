"""End-to-end pipeline for full firewall backup compare (v0.3.0).

Detect vendor → parse both backups → diff sections → assess risk → roll up
into a deploy decision and a flat finding list compatible with the existing
dashboard / risk-findings / reports renderers.
"""

from __future__ import annotations

from typing import Any, Dict

from diff_engine_backup import diff_backups
from parsers.backup_model import BackupConfig
from parsers.cisco_asa_backup import parse_cisco_asa_backup
from parsers.cisco_ios_backup import parse_cisco_ios_backup
from parsers.fortigate_backup import parse_fortigate_backup
from parsers.mikrotik_backup import parse_mikrotik_backup, looks_like_mikrotik
from parsers.sonicwall_backup import parse_sonicwall_backup
from parsers.sophos_backup import parse_sophos_backup
from parsers.vendor_detect import detect_vendor, vendor_display_name
from risk_engine_backup import (
    assess_backup_diff,
    overall_decision,
    summarize_severity,
)


SUPPORTED_BACKUP_VENDORS = (
    "cisco_ios",
    "cisco_asa",
    "fortigate",
    "sophos",
    "sonicwall",
    "mikrotik",
)


def looks_like_backup(text: str, threshold_lines: int = 25) -> bool:
    """Heuristic: pasted blob is a *backup* (vs a few rules) when it has many
    non-comment, non-rule lines and at least one block-style structure."""
    if not text:
        return False

    # XML backups (Sophos / Palo Alto) are detected on root tags, not per-line.
    head = text.lstrip()[:8000]
    if head.startswith("<") and (
        "<Configuration" in head
        or "<config>" in head
        or "<response" in head.lower()
    ):
        return True

    if looks_like_mikrotik(text):
        return True

    nontrivial = 0
    has_block_marker = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("!") or stripped.startswith("#"):
            continue
        nontrivial += 1
        lower = stripped.lower()
        if (
            lower.startswith("interface ")
            or lower.startswith("hostname ")
            or lower.startswith("ip route ")
            or lower.startswith("snmp-server ")
            or lower.startswith("username ")
            or lower.startswith("config ")
            or lower.startswith("object network ")
            or lower.startswith("object-group ")
            or lower.startswith("crypto ")
            or lower.startswith("address-object ")  # SonicOS
            or lower.startswith("access-rule ")  # SonicOS
            or lower.startswith("nat-policy")  # SonicOS
            or lower.startswith("/ip ")
            or lower.startswith("/interface")
            or lower.startswith("/system ")
            or "by routeros" in lower
            or "running-config" in lower
        ):
            has_block_marker = True
    return nontrivial >= threshold_lines and has_block_marker


def parse_backup_text(text: str, vendor_hint: str = "") -> BackupConfig:
    """Parse a backup blob with the right vendor parser."""
    vendor = vendor_hint or detect_vendor(text)
    if vendor == "cisco_asa":
        backup = parse_cisco_asa_backup(text)
    elif vendor == "cisco_ios":
        backup = parse_cisco_ios_backup(text)
    elif vendor == "fortigate":
        backup = parse_fortigate_backup(text)
    elif vendor == "sophos":
        backup = parse_sophos_backup(text)
    elif vendor == "sonicwall":
        backup = parse_sonicwall_backup(text)
    elif vendor == "mikrotik":
        backup = parse_mikrotik_backup(text)
    elif vendor == "paloalto":
        backup = BackupConfig(vendor=vendor, parser_confidence="Low")
        backup.parse_warnings.append(
            f"{vendor_display_name(vendor)} parser is not yet implemented "
            "(deprioritized — Palo Alto PAN-OS is enterprise-focused; "
            "the SMB/MSP wedge is now FortiGate, Sophos, SonicWall, MikroTik). "
            "Showing minimal structure."
        )
    else:
        backup = parse_cisco_ios_backup(text)
        if backup.parser_confidence == "Low":
            backup.parse_warnings.append(
                "Vendor not auto-detected; falling back to Cisco IOS heuristics."
            )
    return backup


def run_backup_pipeline(baseline_text: str, changed_text: str) -> Dict[str, Any]:
    """Full pipeline: parse both backups, diff, score risk, decide."""
    baseline_vendor = detect_vendor(baseline_text)
    changed_vendor = detect_vendor(changed_text)

    baseline_backup = parse_backup_text(baseline_text, baseline_vendor)
    changed_backup = parse_backup_text(changed_text, changed_vendor)

    errors = []
    warnings = []
    if baseline_backup.parser_confidence == "Low":
        warnings.append(
            f"Baseline parser confidence is low for vendor "
            f"'{vendor_display_name(baseline_backup.vendor)}'."
        )
    if changed_backup.parser_confidence == "Low":
        warnings.append(
            f"Changed parser confidence is low for vendor "
            f"'{vendor_display_name(changed_backup.vendor)}'."
        )
    warnings.extend(baseline_backup.parse_warnings)
    warnings.extend(changed_backup.parse_warnings)

    # Block analysis if both sides parsed nothing meaningful.
    bcounts = baseline_backup.section_counts
    ccounts = changed_backup.section_counts
    has_any = (
        sum(bcounts.values()) + sum(ccounts.values()) > 0
        or (baseline_backup.hostname or changed_backup.hostname)
    )
    if not has_any:
        errors.append(
            "No recognizable configuration sections were detected in either backup. "
            "Confirm the file is a Cisco IOS, Cisco ASA, Fortinet FortiGate, "
            "Sophos SFOS / XG, SonicWall (SonicOS) export, or MikroTik RouterOS "
            "text export (`/export`)."
        )
        return {
            "baseline_backup": baseline_backup,
            "changed_backup": changed_backup,
            "diff": None,
            "findings": [],
            "decision": None,
            "summary": {},
            "errors": errors,
            "warnings": warnings,
        }

    diff = diff_backups(baseline_backup, changed_backup)
    findings = assess_backup_diff(diff)
    decision = overall_decision(findings)
    severity_counts = summarize_severity(findings)

    return {
        "baseline_backup": baseline_backup,
        "changed_backup": changed_backup,
        "diff": diff,
        "findings": findings,
        "decision": decision,
        "severity_counts": severity_counts,
        "errors": errors,
        "warnings": warnings,
    }
