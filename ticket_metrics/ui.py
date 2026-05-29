"""Streamlit UI — Ticket Metrics (multi-tenant, linked to Config Compare + Digital Twin)."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from licensing import PILOT_PLAN_KEY, get_plan
from ticket_metrics.metrics import build_ticket_metrics, summarize_all_tenants
from twin.storage import bootstrap_seed_data, load_all_settings
from ui_helpers import render_metric_card, style_severity_dark


def _session_context() -> dict:
    return {
        "analysis_ready": st.session_state.get("analysis_ready"),
        "severity_counts": st.session_state.get("severity_counts"),
        "rollout_decision": st.session_state.get("rollout_decision"),
    }


def render_ticket_metrics():
    st.header("Ticket Metrics")
    st.caption(
        "Per-client change and ops ticket rollups. Metrics tie to **Config Compare** runs "
        "and **Digital Twin** approvals, alerts, and topology decisions."
    )

    if not st.session_state.get("_twin_seeded"):
        bootstrap_seed_data()
        st.session_state["_twin_seeded"] = True

    settings_map = load_all_settings()
    if not settings_map:
        st.warning("No tenants yet. Add a client under **Digital Twin** first.")
        return

    plan = get_plan(st.session_state.get("_visinet_org_plan", PILOT_PLAN_KEY))
    session = _session_context()
    portfolio = summarize_all_tenants(settings_map, session=session)

    st.markdown("### Portfolio (all tenants)")
    p1, p2, p3, p4 = st.columns(4)
    with p1:
        render_metric_card("Tenants", portfolio["tenant_count"], f"{plan.name} plan")
    with p2:
        render_metric_card("Open tickets", portfolio["open_tickets"], "Across all clients")
    with p3:
        render_metric_card("Pending approval", portfolio["pending_approval"], "Change + baseline gates")
    with p4:
        render_metric_card("SLA at risk", portfolio["sla_at_risk"], "Needs attention this week")

    st.markdown('<div class="metric-row-gap"></div>', unsafe_allow_html=True)
    st.caption(f'Portfolio avg resolution: **{portfolio["avg_resolution_hrs"]} h**')

    st.markdown("---")
    st.markdown("### Selected tenant")

    tenant_options = list(settings_map.keys())
    current_tenant_id = st.selectbox(
        "Select Tenant",
        tenant_options,
        format_func=lambda tenant_id: settings_map[tenant_id].tenant_name,
        key="digital_twin_tenant",
    )
    settings = settings_map[current_tenant_id]
    metrics = build_ticket_metrics(
        current_tenant_id,
        settings.tenant_name,
        session=session,
    )

    if metrics["config_hint"].get("linked"):
        high = metrics["config_hint"].get("high_count", 0)
        decision = metrics["config_hint"].get("decision", "")
        extra = f" · Deploy decision: **{decision}**" if decision else ""
        st.info(
            f"Active **Config Compare** session for this browser: **{high}** high finding(s){extra}. "
            "Linked change tickets are highlighted below."
        )

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        render_metric_card("Open", metrics["open_tickets"], "This client")
    with m2:
        render_metric_card("Pending approval", metrics["pending_approval"], "Includes twin baselines")
    with m3:
        render_metric_card("Resolved (7d)", metrics["resolved_7d"], "Closed recently")
    with m4:
        render_metric_card("Avg resolution", f'{metrics["avg_resolution_hrs"]} h', "Rolling window")

    st.markdown('<div class="metric-row-gap"></div>', unsafe_allow_html=True)
    l1, l2, l3 = st.columns(3)
    with l1:
        render_metric_card(
            "Config Compare linked",
            metrics["config_compare_linked"],
            "Policy / backup change tickets",
        )
    with l2:
        render_metric_card(
            "Digital Twin linked",
            metrics["digital_twin_linked"],
            f'{metrics["approvals"]} approval(s) · {metrics["decisions"]} decision(s)',
        )
    with l3:
        render_metric_card(
            "Network health",
            f'{metrics["network_health"]:.1f}%',
            f'{metrics["device_count"]} devices · {metrics["alerts_count"]} alert(s)',
        )

    st.markdown("---")
    st.subheader("Recent tickets")
    df = pd.DataFrame(metrics["tickets"])
    if df.empty:
        st.write("No tickets for this tenant.")
    else:
        styled = df.style.map(style_severity_dark, subset=["Priority"])
        st.dataframe(styled, use_container_width=True, hide_index=True)

    st.markdown("---")
    st.markdown("#### How this connects")
    st.markdown(
        """
        - **Config Compare** — firewall backup diffs and deploy decisions surface as **Change** tickets with *Config Compare* as the source.
        - **Digital Twin** — device baseline approvals, topology decisions, and impact alerts roll into *Digital Twin* sources above.
        - **Multi-tenant** — the same tenant list and selector as Digital Twin; portfolio cards aggregate every client on your plan.
        """
    )
