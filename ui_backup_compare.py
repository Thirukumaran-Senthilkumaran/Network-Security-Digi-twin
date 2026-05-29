"""Streamlit UI for Backup Compare (v0.3.0).

Renders a section-by-section comparison of two firewall backups inside the
Config Compare page. Shipped as a separate module to keep `app.py` tidy.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List

import pandas as pd
import streamlit as st

from backup_pipeline import run_backup_pipeline
from parsers.vendor_detect import vendor_display_name
from ui_helpers import render_metric_card, style_severity_dark
from ai.insights import summarize_backup_compare
from ai.ui import render_ai_insights_panel


_SECTION_LABELS = {
    "interfaces": "Interfaces",
    "acls": "ACLs",
    "nat_rules": "NAT",
    "static_routes": "Static Routes",
    "users": "Local Users",
    "snmp_communities": "SNMP",
    "aaa_servers": "AAA Servers",
    "vpn_peers": "VPN Peers",
    "object_groups": "Object Groups",
}


def _decision_badge_color(level: str) -> str:
    return {"High": "#dc2626", "Medium": "#f59e0b", "Low": "#10b981", "None": "#10b981"}.get(level, "#94a3b8")


def _render_executive_summary(result: Dict[str, Any]) -> None:
    diff = result["diff"]
    summary = diff["summary"]
    decision = result["decision"]
    severity_counts = result.get("severity_counts", {})
    baseline = result["baseline_backup"]
    changed = result["changed_backup"]

    # Header card with vendor + decision
    st.markdown("### Executive Summary")
    col_left, col_right = st.columns([3, 2])
    with col_left:
        st.markdown(
            f"""
            <div style="border:1px solid #334155;background:#0f172a;border-radius:14px;padding:18px;">
              <div style="font-size:0.85rem;color:#94a3b8;text-transform:uppercase;letter-spacing:1px;">Detected Vendor</div>
              <div style="font-size:1.4rem;font-weight:700;color:#f8fafc;margin-top:4px;">
                {vendor_display_name(baseline.vendor)}
              </div>
              <div style="color:#cbd5e1;margin-top:6px;">
                Baseline hostname: <code>{baseline.hostname or 'unknown'}</code> &nbsp;·&nbsp;
                Changed hostname: <code>{changed.hostname or 'unknown'}</code>
              </div>
              <div style="color:#94a3b8;margin-top:4px;font-size:0.9rem;">
                Baseline OS / firmware: <code>{baseline.version or '—'}</code>
                &nbsp;·&nbsp; Changed: <code>{changed.version or '—'}</code>
              </div>
              <div style="color:#cbd5e1;margin-top:4px;">
                Parser confidence: <b>{baseline.parser_confidence}</b> / <b>{changed.parser_confidence}</b>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col_right:
        color = _decision_badge_color(decision.get("level", "None"))
        st.markdown(
            f"""
            <div style="border:1px solid {color};background:#0f172a;border-radius:14px;padding:18px;text-align:center;">
              <div style="font-size:0.85rem;color:#94a3b8;text-transform:uppercase;letter-spacing:1px;">Deploy Decision</div>
              <div style="font-size:1.8rem;font-weight:800;color:{color};margin-top:6px;">
                {decision.get('decision', 'Allow').upper()}
              </div>
              <div style="color:#cbd5e1;margin-top:4px;">{decision.get('summary', '')}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    if diff.get("vendor_changed_to"):
        st.warning(
            f"Vendor mismatch detected: baseline is {vendor_display_name(baseline.vendor)} "
            f"but changed is {vendor_display_name(changed.vendor)}. Compare may be unreliable."
        )

    st.markdown('<div style="height:8px;"></div>', unsafe_allow_html=True)

    # Severity counts
    sev_cols = st.columns(4)
    for col, label in zip(sev_cols, ["High", "Medium", "Low", "Info"]):
        with col:
            render_metric_card(label, severity_counts.get(label, 0), f"{label}-severity findings")

    st.markdown('<div style="height:6px;"></div>', unsafe_allow_html=True)

    # Section-level counts
    st.markdown("#### Changes by section")
    rows: List[Dict[str, Any]] = []
    for section_key, label in _SECTION_LABELS.items():
        rows.append(
            {
                "Section": label,
                "Added": summary["added"].get(section_key, 0),
                "Removed": summary["removed"].get(section_key, 0),
                "Modified": summary["modified"].get(section_key, 0),
                "Total": (
                    summary["added"].get(section_key, 0)
                    + summary["removed"].get(section_key, 0)
                    + summary["modified"].get(section_key, 0)
                ),
            }
        )
    rows.append(
        {
            "Section": "Service Hardening Flags",
            "Added": 0,
            "Removed": 0,
            "Modified": summary.get("service_flag_changes", 0),
            "Total": summary.get("service_flag_changes", 0),
        }
    )
    rows.append(
        {
            "Section": "Metadata (hostname/version)",
            "Added": 0,
            "Removed": 0,
            "Modified": summary.get("metadata_changes", 0),
            "Total": summary.get("metadata_changes", 0),
        }
    )
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


def _df_or_empty(items: List[Dict[str, Any]], empty_text: str) -> None:
    if not items:
        st.caption(empty_text)
        return
    st.dataframe(pd.DataFrame(items), use_container_width=True, hide_index=True)


def _render_section_changes(label: str, section: Dict[str, Any]) -> None:
    added = section.get("added", []) or []
    removed = section.get("removed", []) or []
    modified = section.get("modified", []) or []
    total = len(added) + len(removed) + len(modified)
    if total == 0:
        st.caption(f"No {label.lower()} changes.")
        return

    a_col, r_col, m_col = st.columns(3)
    with a_col:
        st.markdown(f"**Added ({len(added)})**")
        _df_or_empty(added, "None.")
    with r_col:
        st.markdown(f"**Removed ({len(removed)})**")
        _df_or_empty(removed, "None.")
    with m_col:
        st.markdown(f"**Modified ({len(modified)})**")
        if modified:
            flat: List[Dict[str, Any]] = []
            for item in modified:
                before = item.get("before", {})
                after = item.get("after", {})
                row: Dict[str, Any] = {"key": item.get("key", "")}
                for k in set(list(before.keys()) + list(after.keys())):
                    row[f"before_{k}"] = before.get(k, "")
                    row[f"after_{k}"] = after.get(k, "")
                flat.append(row)
            st.dataframe(pd.DataFrame(flat), use_container_width=True, hide_index=True)
        else:
            st.caption("None.")


def _render_findings(findings: List[Dict[str, Any]]) -> None:
    if not findings:
        st.success("No risk findings detected.")
        return
    rows = [
        {
            "Severity": f.get("severity"),
            "Category": f.get("category"),
            "Title": f.get("title"),
            "Details": f.get("details"),
            "Recommendation": f.get("recommendation"),
        }
        for f in findings
    ]
    df = pd.DataFrame(rows)
    _order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    df["_k"] = df["Severity"].map(lambda s: _order.get(str(s), 99))
    df = df.sort_values("_k").drop(columns=["_k"])
    styled = df.style.map(style_severity_dark, subset=["Severity"])
    st.dataframe(
        styled,
        use_container_width=True,
        hide_index=True,
        column_config={
            "Severity": st.column_config.TextColumn("Severity", width="small"),
            "Category": st.column_config.TextColumn("Category", width="small"),
            "Title": st.column_config.TextColumn("Title", width="medium"),
            "Details": st.column_config.TextColumn("Details", width="large"),
            "Recommendation": st.column_config.TextColumn("Recommendation", width="large"),
        },
    )


def _ai_cache_key_for_backup(result: Dict[str, Any]) -> str:
    """Per-run cache key so two different compares get their own cached insight."""
    baseline = result.get("baseline_backup")
    changed = result.get("changed_backup")
    vendor = getattr(baseline, "vendor", "unknown")
    bl = getattr(baseline, "hostname", "") or ""
    ch = getattr(changed, "hostname", "") or ""
    severity_counts = result.get("severity_counts", {}) or {}
    sev_sig = "-".join(
        f"{k}{severity_counts.get(k, 0)}" for k in ("High", "Medium", "Low", "Info")
    )
    return f"ai_insights__backup__{vendor}__{bl}__{ch}__{sev_sig}"


def _render_backup_compare_ai_panel(result: Dict[str, Any]) -> None:
    payload = summarize_backup_compare(result)
    render_ai_insights_panel(
        kind="backup_compare",
        payload=payload,
        cache_key=_ai_cache_key_for_backup(result),
        heading="AI Insights — what changed and what to verify",
        intro=(
            "OpenAI-powered narrative on top of VisiNet's deterministic findings. "
            "Only the structured change summary above is sent to the model."
        ),
    )


def render_backup_compare(baseline_text: str, changed_text: str) -> None:
    """Run the backup pipeline and render the full result."""
    if not (baseline_text and changed_text):
        st.info("Upload or paste both backup files to begin comparison.")
        return

    with st.spinner("Parsing backups and diffing all sections…"):
        result = run_backup_pipeline(baseline_text, changed_text)

    if result.get("warnings"):
        for warning in result["warnings"]:
            st.warning(warning)
    if result.get("errors"):
        for error in result["errors"]:
            st.error(error)
        return

    _render_executive_summary(result)
    _render_top_export_row(result)

    st.markdown("### Risk Findings (across all sections)")
    _render_findings(result["findings"])

    _render_backup_compare_ai_panel(result)

    st.markdown("### Section drill-down")
    st.caption("Added, removed, and modified rows per section. ACL rows include vendor-specific columns in raw snapshots where applicable.")

    diff_sections = result["diff"]["sections"]
    tab_labels = list(_SECTION_LABELS.values()) + ["Service Hardening", "Metadata"]
    tabs = st.tabs(tab_labels)

    for tab, (section_key, label) in zip(tabs[:-2], _SECTION_LABELS.items()):
        with tab:
            _render_section_changes(label, diff_sections.get(section_key, {}))

    with tabs[-2]:
        flag_changes = diff_sections.get("service_flags", {}).get("changed", [])
        if flag_changes:
            st.dataframe(pd.DataFrame(flag_changes), use_container_width=True, hide_index=True)
        else:
            st.caption("No service-policy flag changes.")

    with tabs[-1]:
        meta = diff_sections.get("metadata", {})
        rows = [
            {"Field": "Hostname", "Before": meta.get("hostname_before"), "After": meta.get("hostname_after"), "Changed": meta.get("hostname_changed")},
            {"Field": "Domain", "Before": meta.get("domain_before"), "After": meta.get("domain_after"), "Changed": meta.get("domain_changed")},
            {"Field": "Version", "Before": meta.get("version_before"), "After": meta.get("version_after"), "Changed": meta.get("version_changed")},
        ]
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    _render_backup_export(result)


def _build_backup_text_report(result: Dict[str, Any]) -> str:
    baseline = result["baseline_backup"]
    changed = result["changed_backup"]
    decision = result["decision"]
    findings = result["findings"]
    severity_counts = result.get("severity_counts", {})
    diff = result["diff"]

    lines: List[str] = []
    lines.append("=" * 70)
    lines.append("VisiNet Backup Compare Report")
    lines.append("=" * 70)
    lines.append(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC")
    lines.append(f"Vendor: {vendor_display_name(baseline.vendor)}")
    lines.append(f"Baseline hostname: {baseline.hostname or 'unknown'}")
    lines.append(f"Changed hostname:  {changed.hostname or 'unknown'}")
    lines.append("")
    lines.append("DEPLOY DECISION")
    lines.append("-" * 70)
    lines.append(f"  {decision.get('decision', 'Allow').upper()} ({decision.get('level', 'None')})")
    lines.append(f"  {decision.get('summary', '')}")
    lines.append("")
    lines.append("SEVERITY COUNTS")
    lines.append("-" * 70)
    for sev in ("High", "Medium", "Low", "Info"):
        lines.append(f"  {sev:<8}: {severity_counts.get(sev, 0)}")
    lines.append("")
    lines.append("CHANGES BY SECTION")
    lines.append("-" * 70)
    summary = diff["summary"]
    for section_key, label in _SECTION_LABELS.items():
        a = summary["added"].get(section_key, 0)
        r = summary["removed"].get(section_key, 0)
        m = summary["modified"].get(section_key, 0)
        if a + r + m == 0:
            continue
        lines.append(f"  {label:<22} added={a}  removed={r}  modified={m}")
    if summary.get("service_flag_changes", 0):
        lines.append(f"  {'Service Hardening':<22} changed={summary['service_flag_changes']}")
    if summary.get("metadata_changes", 0):
        lines.append(f"  {'Metadata':<22} changed={summary['metadata_changes']}")
    lines.append("")
    lines.append("RISK FINDINGS")
    lines.append("-" * 70)
    if not findings:
        lines.append("  None.")
    for finding in findings:
        lines.append(f"  [{finding['severity']}] {finding['title']}")
        lines.append(f"      Category: {finding['category']}")
        lines.append(f"      Details: {finding['details']}")
        lines.append(f"      Action:  {finding['recommendation']}")
        lines.append("")
    return "\n".join(lines)


def _build_backup_html_report(result: Dict[str, Any]) -> str:
    text = _build_backup_text_report(result)
    safe = (
        text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    )
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<title>VisiNet Backup Compare Report</title>"
        "<style>body{background:#0f172a;color:#e2e8f0;font-family:Menlo,Consolas,monospace;padding:24px;}"
        "pre{white-space:pre-wrap;word-wrap:break-word;}</style></head><body><pre>"
        f"{safe}</pre></body></html>"
    )


def _build_backup_export_payloads(result: Dict[str, Any]) -> Dict[str, Any]:
    """Build all three export blobs once — reused for top + bottom buttons."""
    return {
        "text": _build_backup_text_report(result),
        "html": _build_backup_html_report(result),
        "json": json.dumps(
            {
                "vendor": result["baseline_backup"].vendor,
                "decision": result.get("decision"),
                "severity_counts": result.get("severity_counts", {}),
                "findings": result.get("findings", []),
                "summary": result.get("diff", {}).get("summary", {}),
            },
            indent=2,
            default=str,
        ),
    }


def _render_top_export_row(result: Dict[str, Any]) -> None:
    """Prominent download buttons placed directly under the executive summary."""
    payloads = _build_backup_export_payloads(result)
    st.markdown('<div style="height:6px;"></div>', unsafe_allow_html=True)
    col_a, col_b, col_c = st.columns(3)
    with col_a:
        st.download_button(
            "Download report (TXT)",
            data=payloads["text"],
            file_name="visinet_backup_report.txt",
            mime="text/plain",
            use_container_width=True,
            key="bc_dl_txt_top",
        )
    with col_b:
        st.download_button(
            "Download report (HTML)",
            data=payloads["html"],
            file_name="visinet_backup_report.html",
            mime="text/html",
            use_container_width=True,
            key="bc_dl_html_top",
        )
    with col_c:
        st.download_button(
            "Download JSON (CI/automation)",
            data=payloads["json"],
            file_name="visinet_backup_report.json",
            mime="application/json",
            use_container_width=True,
            key="bc_dl_json_top",
        )


def _render_backup_export(result: Dict[str, Any]) -> None:
    payloads = _build_backup_export_payloads(result)
    with st.expander("Download again (TXT · HTML · JSON)", expanded=False):
        col_a, col_b, col_c = st.columns(3)
        with col_a:
            st.download_button(
                "TXT report",
                data=payloads["text"],
                file_name="visinet_backup_report.txt",
                mime="text/plain",
                use_container_width=True,
                key="bc_dl_txt_bottom",
            )
        with col_b:
            st.download_button(
                "HTML report",
                data=payloads["html"],
                file_name="visinet_backup_report.html",
                mime="text/html",
                use_container_width=True,
                key="bc_dl_html_bottom",
            )
        with col_c:
            st.download_button(
                "JSON export",
                data=payloads["json"],
                file_name="visinet_backup_report.json",
                mime="application/json",
                use_container_width=True,
                key="bc_dl_json_bottom",
            )


def render_supported_vendors_panel() -> None:
    """Small status panel showing which vendors are deeply supported in this build."""
    st.markdown("**Backup support status**")
    rows = [
        {"Vendor": "Cisco IOS / IOS-XE", "Status": "Full backup compare (interfaces, ACLs, NAT, routing, users, SNMP, VPN, services)"},
        {"Vendor": "Cisco ASA", "Status": "Full backup compare (object NAT, twice-NAT, named ACLs, nameif/security-level)"},
        {"Vendor": "Fortinet FortiGate", "Status": "Full backup compare (firewall policy w/ named addresses & services, VIPs, admins, SNMP, IPsec)"},
        {"Vendor": "Sophos Firewall (SFOS)", "Status": "Full backup compare (FirewallRule + IPHost / Services resolution, NAT, IPsec, SystemServices flags)"},
        {"Vendor": "SonicWall (SonicOS)", "Status": "Full backup compare (access-rule + address-object / service-object resolution, NAT policies, IPsec VPN, administration flags)"},
        {"Vendor": "MikroTik RouterOS", "Status": "Full backup compare (`/export` text: firewall filter, NAT, routes, interfaces, users, SNMP, RADIUS, IPsec peers, /ip service flags)"},
        {"Vendor": "Palo Alto PAN-OS", "Status": "Deprioritized — enterprise vendor, not SMB-relevant"},
    ]
    st.dataframe(
        pd.DataFrame(rows),
        use_container_width=True,
        hide_index=True,
        column_config={
            "Vendor": st.column_config.TextColumn("Vendor", width="medium"),
            "Status": st.column_config.TextColumn("Status", width="large"),
        },
    )
