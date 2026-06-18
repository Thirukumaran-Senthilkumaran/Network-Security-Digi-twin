import streamlit as st
import pandas as pd

from demo_scenarios import load_demo_pair
from ui_helpers import (
    inject_global_styles,
    inject_config_compare_styles,
    show_rollout_banner,
    render_metric_card,
    render_decision_drivers,
    render_empty_or_df,
)
from report_utils import build_text_report, build_html_report
from analysis_pipeline import run_analysis_pipeline
from backup_pipeline import looks_like_backup
from ui_backup_compare import render_backup_compare, render_supported_vendors_panel
from twin.ui import render_digital_twin
from ticket_metrics.ui import render_ticket_metrics
from auth.streamlit_gate import require_login, render_user_badge
from twin.storage import load_all_settings
from ai.insights import summarize_quick_check
from ai.ui import render_ai_insights_panel


def initialize_session_state():
    defaults = {
        "baseline_text_area": "",
        "changed_text_area": "",
        "analysis_ready": False,
        "backup_compare_ready": False,
        "backup_compare_baseline": "",
        "backup_compare_changed": "",
        "quick_last_baseline": "",
        "quick_last_changed": "",
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def apply_demo(level: str):
    baseline, changed = load_demo_pair(level)
    st.session_state["baseline_text_area"] = baseline
    st.session_state["changed_text_area"] = changed
    st.session_state["analysis_ready"] = False
    st.session_state["backup_compare_ready"] = False


def _file_identity(uploaded_file):
    if uploaded_file is None:
        return None
    file_id = getattr(uploaded_file, "file_id", None)
    if file_id is not None:
        return file_id
    return (uploaded_file.name, uploaded_file.size)


def parse_uploaded_files(baseline_file, changed_file):
    baseline_identity = _file_identity(baseline_file)
    if baseline_file is not None and st.session_state.get("_baseline_file_id") != baseline_identity:
        st.session_state["baseline_text_area"] = baseline_file.getvalue().decode("utf-8", errors="ignore")
        st.session_state["_baseline_file_id"] = baseline_identity
        st.session_state["analysis_ready"] = False
        st.session_state["backup_compare_ready"] = False

    changed_identity = _file_identity(changed_file)
    if changed_file is not None and st.session_state.get("_changed_file_id") != changed_identity:
        st.session_state["changed_text_area"] = changed_file.getvalue().decode("utf-8", errors="ignore")
        st.session_state["_changed_file_id"] = changed_identity
        st.session_state["analysis_ready"] = False
        st.session_state["backup_compare_ready"] = False


def persist_analysis(analysis: dict, baseline_text: str = "", changed_text: str = ""):
    for key, value in analysis.items():
        st.session_state[key] = value
    st.session_state["analysis_ready"] = True
    st.session_state["quick_last_baseline"] = baseline_text
    st.session_state["quick_last_changed"] = changed_text


def _invalidate_quick_results_if_stale(baseline_text: str, changed_text: str) -> None:
    if not st.session_state.get("analysis_ready"):
        return
    if baseline_text != st.session_state.get("quick_last_baseline", "") or changed_text != st.session_state.get(
        "quick_last_changed", ""
    ):
        st.session_state["analysis_ready"] = False


def _invalidate_backup_compare_if_stale(baseline_text: str, changed_text: str) -> None:
    if not st.session_state.get("backup_compare_ready"):
        return
    if baseline_text != st.session_state.get("backup_compare_baseline", "") or changed_text != st.session_state.get(
        "backup_compare_changed", ""
    ):
        st.session_state["backup_compare_ready"] = False


def render_config_compare():
    inject_config_compare_styles()

    st.header("Config Compare")
    st.markdown(
        '<p class="visinet-cc-hero">Compare two firewall or router configurations. '
        "Use <strong>Backup compare</strong> for full configs (multi-vendor running-configs and exports). "
        "Use <strong>Quick rule check</strong> for a fast policy-line diff (original MVP flow).</p>",
        unsafe_allow_html=True,
    )

    with st.container(border=True):
        st.markdown('<div class="visinet-cc-step"><h3>1 · Load configs</h3></div>', unsafe_allow_html=True)
        up_a, up_b = st.columns(2)
        with up_a:
            st.caption("Baseline (before change)")
            baseline_file = st.file_uploader(
                "Baseline file", type=["txt", "cfg", "conf", "bak", "log"], key="baseline", label_visibility="collapsed"
            )
        with up_b:
            st.caption("Changed (after change)")
            changed_file = st.file_uploader(
                "Changed file", type=["txt", "cfg", "conf", "bak", "log"], key="changed", label_visibility="collapsed"
            )

        parse_uploaded_files(baseline_file, changed_file)

        c1, c2 = st.columns(2)
        with c1:
            st.caption("Baseline contents")
            baseline_text = st.text_area("Baseline Content", height=280, key="baseline_text_area", label_visibility="collapsed")
        with c2:
            st.caption("Changed contents")
            changed_text = st.text_area("Changed Content", height=280, key="changed_text_area", label_visibility="collapsed")

    bl_lines = len([ln for ln in baseline_text.splitlines() if ln.strip()])
    ch_lines = len([ln for ln in changed_text.splitlines() if ln.strip()])
    hint_bl = "full backup–style blob detected" if looks_like_backup(baseline_text) else "compact paste (quick mode works well)"
    hint_ch = "full backup–style blob detected" if looks_like_backup(changed_text) else "compact paste (quick mode works well)"
    st.caption(f"Baseline: {bl_lines} non-empty lines · {hint_bl} · Changed: {ch_lines} non-empty lines · {hint_ch}")

    st.markdown('<div class="visinet-cc-step"><h3>2 · Comparison mode</h3></div>', unsafe_allow_html=True)
    auto_is_backup = looks_like_backup(baseline_text) or looks_like_backup(changed_text)
    default_mode_index = 0 if auto_is_backup else 1
    mode = st.radio(
        "Comparison mode",
        ["Backup compare (full config)", "Quick rule check (paste rules)"],
        index=default_mode_index,
        horizontal=True,
        help=(
            "Backup compare parses the entire file: interfaces, ACLs / firewall policy, NAT, routes, users, SNMP, VPN, "
            "and more—then diffs and scores risk. Quick rule check compares parsed rule lines only."
        ),
    )

    if auto_is_backup and mode.startswith("Quick"):
        st.info(
            "These pastes look like **full backups**. **Backup compare** will parse all major sections and score risk "
            "across them. Quick mode only diffs parsed rule lines—switch modes if you want the full analysis."
        )

    with st.expander("What does each mode include?", expanded=False):
        st.markdown(
            """
**Backup compare** — paste or upload a complete **Cisco IOS / IOS-XE**, **ASA**, **FortiGate**, **Sophos SFOS**,
**SonicWall (SonicOS)**, or **MikroTik RouterOS** (`/export`) text blob. VisiNet parses modeled sections,
runs a section diff, applies cross-section risk rules, and recommends **Block / Review / Allow**.

**Quick rule check** — original v0.1.x flow. Paste a handful of lines such as
`rule 1 allow 10.0.0.0/24 192.168.1.10 443` or `access-list 100 permit tcp any host 10.0.0.1 eq 22`.
"""
        )
        render_supported_vendors_panel()

    if mode == "Quick rule check (paste rules)":
        _invalidate_quick_results_if_stale(baseline_text, changed_text)
        _render_quick_rule_mode_helpers()
        _run_quick_rule_check(baseline_text, changed_text)
        return

    _invalidate_backup_compare_if_stale(baseline_text, changed_text)
    _run_backup_compare_mode(baseline_text, changed_text)


def _render_quick_rule_mode_helpers() -> None:
    st.markdown('<div class="visinet-cc-step"><h3>3 · Quick mode</h3></div>', unsafe_allow_html=True)
    d1, d2, d3 = st.columns(3)
    with d1:
        st.button(
            "Load High-Risk Demo",
            use_container_width=True,
            on_click=apply_demo,
            args=("high",),
        )
    with d2:
        st.button(
            "Load Medium-Risk Demo",
            use_container_width=True,
            on_click=apply_demo,
            args=("medium",),
        )
    with d3:
        st.button(
            "Load Low-Risk Demo",
            use_container_width=True,
            on_click=apply_demo,
            args=("low",),
        )

    st.markdown(
        """
**Supported rule formats (examples):**
- `rule 1 allow 10.0.0.0/24 192.168.1.10 443`
- `allow 10.0.0.0/24 192.168.1.10 443`
- `rule 10 allow src=10.0.0.0/24 dst=192.168.1.10 port=443`
- `access-list 100 permit tcp any host 192.168.1.30 eq 3389`
"""
    )


def _run_quick_rule_check(baseline_text: str, changed_text: str) -> None:
    if not baseline_text.strip() and not changed_text.strip():
        st.info("Paste baseline and changed rules, or upload `.txt` / `.cfg` files to begin.")
        st.session_state["analysis_ready"] = False
        return

    if not baseline_text.strip():
        st.warning("Baseline is empty. Paste or upload the **before** configuration.")
        st.session_state["analysis_ready"] = False
        return
    if not changed_text.strip():
        st.warning("Changed config is empty. Paste or upload the **after** configuration.")
        st.session_state["analysis_ready"] = False
        return

    analyze_clicked = st.button("Analyze changes", type="primary")
    if analyze_clicked:
        pipeline_result = run_analysis_pipeline(baseline_text, changed_text)
        errors = pipeline_result["errors"]

        if errors:
            st.session_state["analysis_ready"] = False
            for error in errors:
                st.warning(error)
            return

        persist_analysis(pipeline_result["analysis"], baseline_text, changed_text)
        st.session_state["last_baseline_result"] = pipeline_result["baseline_result"]
        st.session_state["last_changed_result"] = pipeline_result["changed_result"]

    if not st.session_state.get("analysis_ready"):
        st.caption("Click **Analyze changes** when both sides are ready.")
        return

    _render_config_compare_results()


def _run_backup_compare_mode(baseline_text: str, changed_text: str) -> None:
    st.markdown('<div class="visinet-cc-step"><h3>3 · Run backup compare</h3></div>', unsafe_allow_html=True)
    if not baseline_text.strip() and not changed_text.strip():
        st.info("Paste both backups or upload two files, then click **Run Backup Compare**.")
        return
    if not baseline_text.strip():
        st.warning("Baseline is empty. Add the **before** running-config or export.")
        return
    if not changed_text.strip():
        st.warning("Changed config is empty. Add the **after** running-config or export.")
        return

    backup_clicked = st.button("Run Backup Compare", type="primary")
    if backup_clicked:
        st.session_state["backup_compare_ready"] = True
        st.session_state["backup_compare_baseline"] = baseline_text
        st.session_state["backup_compare_changed"] = changed_text

    if not st.session_state.get("backup_compare_ready"):
        st.caption("Click **Run Backup Compare** when both sides are ready.")
        return

    render_backup_compare(
        st.session_state.get("backup_compare_baseline", ""),
        st.session_state.get("backup_compare_changed", ""),
    )


def _quick_check_ai_cache_key() -> str:
    """Cache the AI insight per (baseline, changed) pair so reruns don't re-bill."""
    baseline = st.session_state.get("quick_last_baseline", "")
    changed = st.session_state.get("quick_last_changed", "")
    sig = f"{len(baseline)}-{hash(baseline) & 0xffff:04x}-{len(changed)}-{hash(changed) & 0xffff:04x}"
    return f"ai_insights__quick__{sig}"


def _render_quick_check_ai_panel() -> None:
    payload = summarize_quick_check(dict(st.session_state))
    render_ai_insights_panel(
        kind="quick_check",
        payload=payload,
        cache_key=_quick_check_ai_cache_key(),
        heading="AI Insights — narrative on this rule change",
        intro=(
            "OpenAI-powered briefing built from the rule diff, findings, and rollout decision above. "
            "No raw rule text is sent to the model — only the structured summary."
        ),
    )


def _render_config_compare_results():
    diff_result = st.session_state.get("diff_result", {})
    risk_findings = st.session_state.get("risk_findings", [])
    acl_sequence_warnings = st.session_state.get("acl_sequence_warnings", [])
    recommendations = st.session_state.get("recommendations", [])
    rollout_decision = st.session_state.get("rollout_decision", {})
    summary = st.session_state.get("dashboard_summary", {})
    detected_format = st.session_state.get("detected_format", "Unknown")
    protocol_summary = st.session_state.get("protocol_summary", "Unknown")
    parser_confidence = st.session_state.get("parser_confidence", "Unknown")
    highest_concern = st.session_state.get("highest_concern", "")
    decision_drivers = st.session_state.get("decision_drivers", [])

    st.success("Configs parsed and compared.")
    st.caption(
        f"Detected format: {detected_format} · "
        f"Protocols affected: {protocol_summary} · "
        f"Parser confidence: {parser_confidence}"
    )
    if highest_concern:
        st.info(f"Highest Concern: {highest_concern}")

    blast_radius_findings = st.session_state.get("blast_radius_findings", [])
    report_text = build_text_report(
        summary,
        risk_findings,
        blast_radius_findings,
        recommendations,
        acl_sequence_warnings,
        rollout_decision,
        detected_format,
        protocol_summary,
        highest_concern,
        parser_confidence,
        decision_drivers,
    )
    report_html = build_html_report(
        summary,
        risk_findings,
        blast_radius_findings,
        recommendations,
        acl_sequence_warnings,
        rollout_decision,
        detected_format,
        protocol_summary,
        highest_concern,
        parser_confidence,
        decision_drivers,
    )

    decision_col, dl_txt_col, dl_html_col = st.columns([3, 1, 1])
    with decision_col:
        if rollout_decision:
            show_rollout_banner(rollout_decision)
    with dl_txt_col:
        st.download_button(
            "Download report (TXT)",
            data=report_text,
            file_name="visinet_report.txt",
            mime="text/plain",
            use_container_width=True,
            key="cc_dl_txt_top",
        )
    with dl_html_col:
        st.download_button(
            "Download report (HTML)",
            data=report_html,
            file_name="visinet_report.html",
            mime="text/html",
            use_container_width=True,
            key="cc_dl_html_top",
        )

    if summary:
        st.subheader("Change Summary")
        m1, m2, m3, m4 = st.columns(4)
        with m1:
            render_metric_card("Overall Risk", summary.get("overall_risk", "Unknown"), "Combined assessment")
        with m2:
            render_metric_card("Risk Score", summary.get("score", 0), "Composite severity score")
        with m3:
            render_metric_card("High Findings", summary.get("high_count", 0), "Critical change issues")
        with m4:
            render_metric_card("Affected Assets", summary.get("affected_assets", 0), "Distinct impacted targets")

        st.markdown('<div class="metric-row-gap"></div>', unsafe_allow_html=True)
        m5, m6, m7 = st.columns(3)
        with m5:
            render_metric_card("Added Rules", summary.get("added_count", 0), "New policy entries")
        with m6:
            render_metric_card("Modified Rules", summary.get("modified_count", 0), "Changed existing entries")
        with m7:
            render_metric_card("Removed Rules", summary.get("removed_count", 0), "Deleted rules")

    render_decision_drivers(decision_drivers)

    added_rules = diff_result.get("added", [])
    removed_rules = diff_result.get("removed", [])
    modified_rules = diff_result.get("modified", [])

    if added_rules:
        st.subheader("Added Rules")
        st.dataframe(pd.DataFrame(added_rules), use_container_width=True)

    if removed_rules:
        st.subheader("Removed Rules")
        st.dataframe(pd.DataFrame(removed_rules), use_container_width=True)

    if modified_rules:
        st.subheader("Modified Rules")
        modified_rows = []
        for item in modified_rules:
            modified_rows.append(
                {
                    "rule_id": item["rule_id"],
                    "before_action": item["before"]["action"],
                    "after_action": item["after"]["action"],
                    "before_source": item["before"]["source"],
                    "after_source": item["after"]["source"],
                    "before_destination": item["before"]["destination"],
                    "after_destination": item["after"]["destination"],
                    "before_port": item["before"]["port"],
                    "after_port": item["after"]["port"],
                    "before_protocol": item["before"].get("protocol", "tcp"),
                    "after_protocol": item["after"].get("protocol", "tcp"),
                    "change_reason": item.get("change_reason", "Rule changed"),
                    "change_category": item.get("change_category", "modified"),
                }
            )
        st.dataframe(pd.DataFrame(modified_rows), use_container_width=True)

    render_empty_or_df(
        "ACL Sequence Warnings",
        acl_sequence_warnings,
        "No ACL sequence warnings.",
        severity_column="severity",
    )
    render_empty_or_df(
        "Risk Findings",
        risk_findings,
        "No significant risks detected.",
        severity_column="severity",
    )
    render_empty_or_df(
        "Recommendations",
        recommendations,
        "No recommendations available.",
        severity_column="priority",
    )

    st.caption(
        "Quick rule check includes **blast-radius** findings in the tables below. "
        "**Digital Twin → Impact** shows **topology-based** impact from the live discovery graph."
    )

    _render_quick_check_ai_panel()

    st.markdown("---")
    st.subheader("Export this analysis")
    col_a, col_b = st.columns(2)
    with col_a:
        st.download_button(
            "Download report (TXT)",
            data=report_text,
            file_name="visinet_report.txt",
            mime="text/plain",
            use_container_width=True,
            key="cc_dl_txt_bottom",
        )
    with col_b:
        st.download_button(
            "Download report (HTML)",
            data=report_html,
            file_name="visinet_report.html",
            mime="text/html",
            use_container_width=True,
            key="cc_dl_html_bottom",
        )


def render_license_and_account():
    """Render the 'About' page.

    Product overview for VisiNet — a cybersecurity project focused on
    configuration risk and network visibility for SMB IT teams and MSPs.
    The function name is preserved so existing tests
    (``test_app_module_imports_cleanly``) and cross-references in
    ``twin/ui.py`` continue to resolve.
    """
    st.header("About VisiNet")
    st.caption(
        "A cybersecurity project exploring practical solutions for network "
        "change risk, drift detection, and operational visibility — built "
        "for small and medium businesses that lack enterprise-grade tooling."
    )

    settings_map = load_all_settings()
    tenants_in_use = len(settings_map)

    st.subheader("Project")
    st.write("**Author:** Thirukumaran Senthilkumaran")
    st.markdown(
        "**Repository:** "
        "[github.com/Thirukumaran-Senthilkumaran/Network-Security-Digi-twin]"
        "(https://github.com/Thirukumaran-Senthilkumaran/Network-Security-Digi-twin)"
    )

    st.markdown("---")
    st.subheader("The problem SMBs face")
    st.markdown(
        """
Small and medium businesses run on firewalls, routers, and switches from
Cisco, Fortinet, MikroTik, and others — often managed by one or two IT
people (or an external MSP) with no dedicated security team. When something
breaks or gets breached, the post-mortem usually reveals the same gaps:

- **Changes ship without a safety check.** A firewall rule tweak, NAT
  change, or ACL edit goes live based on gut feel — not on evidence.
- **Nobody knows what "normal" looks like.** There is no approved baseline
  to compare against, so unauthorised drift goes unnoticed for weeks.
- **Tools are built for enterprises.** SIEMs, GRC platforms, and NCM suites
  cost too much, take too long to deploy, and assume a SOC team SMBs do not have.
- **Incidents are hard to explain.** When a ticket lands on someone's desk,
  there is no plain-English summary of what changed, why it is risky, and
  what to do next.

VisiNet is a working prototype that tackles these problems head-on: **check
every change before it ships, track drift after it lands, and give operators
evidence they can act on** — without requiring a six-figure security budget.
        """.strip()
    )

    st.markdown("---")
    st.subheader("What VisiNet does")
    u1, u2, u3 = st.columns(3)
    with u1:
        render_metric_card(
            "Config Compare",
            "Pre-change risk check",
            "Upload two firewall or router configs; get Allow / Review / Block with explainable findings before anything goes live.",
        )
    with u2:
        render_metric_card(
            "Digital Twin",
            f"{tenants_in_use} client env(s) modelled",
            "Topology map, per-device baselines, drift detection, and an auditable approve / reject workflow.",
        )
    with u3:
        render_metric_card(
            "AI Insights",
            "Plain-English summaries",
            "Optional narrative on top of deterministic findings — only structured summaries are sent to the model, never raw config.",
        )

    st.markdown("---")
    st.subheader("Core capabilities")
    st.caption(
        "Three integrated modules, each with its own test suite, designed "
        "to work together in a single operational workflow."
    )

    pillars = [
        {
            "name": "Config Compare",
            "tagline": "Catch risky firewall and router changes before rollout.",
            "highlight": "Allow / Review / Block",
            "meta": "Cisco IOS · ASA · Fortinet · Sophos · SonicWall · MikroTik",
            "features": [
                "Multi-vendor config parser — interfaces, ACLs, NAT, routes, VPN, SNMP, admin access",
                "Rule-based risk finder with severity, evidence, and decision drivers",
                "Exportable TXT + HTML reports for change tickets and audit trails",
                "Quick rule check for fast spot-checks without a full backup",
            ],
        },
        {
            "name": "Digital Twin",
            "tagline": "See your network, track drift, approve what is safe.",
            "highlight": "Topology + Drift",
            "meta": "Baselines · Approvals · Decision history · Impact view",
            "features": [
                "Interactive topology graph built from discovery and collector data",
                "Per-device state baselines with structured drift diff and risk findings",
                "Promote / reject / flag workflow with timestamped decision log",
                "Impact tab — blast radius from topology before a change ships",
            ],
        },
        {
            "name": "AI Insights",
            "tagline": "Turn technical findings into ticket-ready language.",
            "highlight": "Evidence-first AI",
            "meta": "Streamed · Cached · Token-tracked · Copy to ticket",
            "features": [
                "Only structured change summaries leave the host — raw config never does",
                "Live streaming narrative with token usage surfaced to the operator",
                "Session cache so reruns do not re-bill the API",
                "One-click markdown export for Jira, ServiceNow, or email",
            ],
        },
    ]

    pillar_columns = st.columns(len(pillars))
    for column, pillar in zip(pillar_columns, pillars):
        with column:
            st.markdown(
                f"""
                <div style="
                    border: 1px solid #334155;
                    background: #0f172a;
                    border-radius: 14px;
                    padding: 18px 16px;
                    height: 100%;
                ">
                    <div style="font-size: 0.85rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 1px;">{pillar['highlight']}</div>
                    <div style="font-size: 1.6rem; font-weight: 700; color: #f8fafc; margin-top: 4px;">{pillar['name']}</div>
                    <div style="color: #94a3b8; margin-top: 4px;">{pillar['tagline']}</div>
                    <div style="color: #cbd5e1; margin-top: 10px; font-size: 0.85rem;">
                        {pillar['meta']}
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            for feature in pillar["features"]:
                st.write(f"- {feature}")

    st.markdown("---")
    st.subheader("Who this is for")
    st.markdown(
        """
| Audience | How VisiNet helps |
|----------|-------------------|
| **SMB IT admins** | Validate firewall changes before they break production; spot drift without a SIEM |
| **MSPs / IT consultancies** | Manage multiple client environments from one dashboard; export evidence for change tickets |
| **Security analysts (junior / generalist)** | Get structured risk findings and plain-English narratives without reading raw IOS configs |
| **Change managers** | Block / Review / Allow decisions with auditable history per device |
        """.strip()
    )

    st.subheader("Problems VisiNet is designed to solve")
    st.markdown(
        """
1. **"We changed the firewall and took down email."**
   Config Compare diffs the before/after configs and flags high-risk changes
   (new public SSH, weak SNMP community, dangerous NAT port-forwards) before
   rollout.

2. **"Something changed but we don't know when or who approved it."**
   The Digital Twin stores signed baselines, compares live state to the
   approved baseline, and logs every promote / reject / flag decision.

3. **"Our tools don't talk to each other."**
   VisiNet combines parsing, risk scoring, topology, drift, and optional
   AI narrative in one place — no separate NCM + SIEM + ticketing glue.

4. **"We can't afford enterprise NCM or GRC."**
   Built as an open, deployable prototype: Streamlit UI, FastAPI backend,
   on-prem collector for real network discovery, multi-tenant from day one.

5. **"Incidents take too long to triage."**
   Ticket Metrics rolls up change activity per tenant; AI Insights turns
   structured findings into copy-paste markdown for incident tickets.
        """.strip()
    )

    st.subheader("Technical stack")
    st.markdown(
        """
- **Python** — config parsers, risk engine, digital twin logic, collector agent
- **Streamlit** — operational UI (Config Compare, Digital Twin, Ticket Metrics)
- **FastAPI** — REST API for auth, tenants, collector ingest, cloud connectors
- **Supabase** — Auth + Postgres with row-level security (multi-tenant ready)
- **Docker** — on-prem collector for SNMP / SSH / VMware discovery at client sites
- **OpenAI** (optional) — grounded narrative layer on top of deterministic output
        """.strip()
    )

    st.markdown("---")
    st.subheader("Roadmap")
    st.markdown(
        """
- **Now:** Config Compare (6 vendors), Digital Twin with baselines and drift,
  AI Insights beta, multi-tenant demo data
- **Next:** Production Supabase auth, cloud API connectors (Meraki, UniFi),
  on-prem collector pilot with real SNMP discovery
- **Later:** Public Next.js landing page, scheduled drift alerts, SSO for MSPs,
  audit export (CSV / JSON) for compliance reviews
        """.strip()
    )

    st.markdown("---")
    st.subheader("Contact")
    st.write(
        "Source code and documentation are on the linked GitHub repository. "
        "Use the sidebar to explore **Config Compare**, **Digital Twin**, "
        "and **Ticket Metrics** with the built-in demo data."
    )


def main():
    st.set_page_config(page_title="VisiNet", layout="wide")
    inject_global_styles()
    initialize_session_state()

    user = require_login()
    st.session_state["_visinet_current_user"] = user

    st.title("VisiNet")
    st.subheader("Configuration Change Risk Analyzer + Digital Twin + Ticket Metrics")

    st.sidebar.title("Navigation")
    page = st.sidebar.radio(
        "Go to",
        [
            "Config Compare",
            "Digital Twin",
            "Ticket Metrics",
            "About",
        ],
        index=0,
    )

    st.sidebar.markdown("---")
    st.sidebar.caption(
        "Tip: Risk findings live inside Config Compare results. "
        "Ticket Metrics rolls up per-tenant change tickets. Digital Twin → Impact: topology blast from discovery."
    )

    render_user_badge()

    if page == "Config Compare":
        render_config_compare()
    elif page == "Digital Twin":
        render_digital_twin()
    elif page == "Ticket Metrics":
        render_ticket_metrics()
    elif page == "About":
        render_license_and_account()


if __name__ == "__main__":
    main()
