import streamlit as st
import streamlit.components.v1 as components
from streamlit_agraph import agraph
import json
import os
from pathlib import Path
from urllib.parse import quote_plus
from datetime import datetime

from twin.topology_builder import build_graph
from twin.baseline_store import (
    latest_device_baseline,
    previous_device_baseline,
    baseline_count,
    baseline_at_index,
    latest_baseline_index,
    baseline_history_meta,
)
from twin.diff_engine import diff_structured_state
from twin.change_tracker import summarize_state_change
from twin.risk_finder import build_state_risk_findings
from twin.approval_store import load_device_approval, save_device_approval, clear_device_approval
from twin.decision_store import append_device_decision, latest_device_decision
from twin.report_builder import build_device_change_report
from twin.storage import load_all_settings
from twin.config_pull import pull_device_config
from twin.ssh_adapter import execute_readonly_commands
from ai.insights import summarize_drift
from ai.ui import render_ai_insights_panel


def _collector_provenance(tenant_id: str) -> dict:
    heartbeat_file = Path("data") / "api" / "collector_heartbeats.json"
    latest_snapshot_file = Path("data") / "api" / "snapshots" / f"{tenant_id}_latest.json"

    heartbeat = None
    source_coverage = None
    if heartbeat_file.exists():
        try:
            heartbeat_payload = json.loads(heartbeat_file.read_text(encoding="utf-8"))
            heartbeat = heartbeat_payload.get(tenant_id)
        except (json.JSONDecodeError, OSError):
            heartbeat = None

    snapshot_payload = {}
    if latest_snapshot_file.exists():
        try:
            snapshot_payload = json.loads(latest_snapshot_file.read_text(encoding="utf-8"))
            source_coverage = snapshot_payload.get("source_coverage")
        except (json.JSONDecodeError, OSError):
            source_coverage = None

    return {
        "heartbeat_last_seen": (heartbeat or {}).get("last_seen_at"),
        "collector_id": (heartbeat or {}).get("collector_id"),
        "source_coverage": source_coverage,
        "flow_summary": snapshot_payload.get("flow_summary"),
    }


def _find_device(snapshot, device_id):
    for device in snapshot.devices:
        if device.device_id == device_id:
            return device
    return None


def _device_flow_insight(device_ip: str, flow_summary: dict | None) -> dict:
    if not flow_summary or not device_ip:
        return {"ingress_octets": 0, "egress_octets": 0, "top_peers": []}
    ingress = 0
    egress = 0
    peers = {}
    for edge in flow_summary.get("top_edges", []) or []:
        src = str(edge.get("source_ip", ""))
        dst = str(edge.get("target_ip", ""))
        octets = int(edge.get("octets", 0) or 0)
        if src == device_ip:
            egress += octets
            peers[dst] = peers.get(dst, 0) + octets
        if dst == device_ip:
            ingress += octets
            peers[src] = peers.get(src, 0) + octets
    top_peers = sorted(peers.items(), key=lambda item: item[1], reverse=True)[:5]
    return {"ingress_octets": ingress, "egress_octets": egress, "top_peers": top_peers}


def _integration_url(template: str, context: dict) -> str:
    """Format integration URL with raw + URL-encoded context variables."""
    if not template:
        return ""
    enriched = dict(context)
    for key, value in list(context.items()):
        enriched[f"{key}_enc"] = quote_plus(str(value))
    try:
        return template.format(**enriched)
    except Exception:
        return ""


def _guac_base_url() -> str:
    return str(os.getenv("VISINET_GUAC_BASE_URL", "")).strip().rstrip("/")


def _guac_provider_enabled() -> bool:
    provider = str(os.getenv("VISINET_ACCESS_PROVIDER", "guacamole")).strip().lower()
    return provider == "guacamole"


def _extract_interface_stats(labels):
    stats = {
        "interfaces": None,
        "interfaces_up": None,
        "interfaces_down": None,
    }

    for label in labels or []:
        if label.startswith("interfaces:"):
            stats["interfaces"] = label.split(":", 1)[1]
        elif label.startswith("interfaces_up:"):
            stats["interfaces_up"] = label.split(":", 1)[1]
        elif label.startswith("interfaces_down:"):
            stats["interfaces_down"] = label.split(":", 1)[1]

    return stats


def _parse_notes(notes: str):
    lines = [line.strip() for line in str(notes or "").splitlines() if line.strip()]
    parsed = {
        "summary": [],
        "location": None,
        "contact": None,
        "interface_preview": [],
        "ssh_block": [],
    }

    in_ssh_block = False

    for line in lines:
        lower = line.lower()

        if lower == "ssh enrichment:":
            in_ssh_block = True
            parsed["ssh_block"].append(line)
            continue

        if in_ssh_block:
            parsed["ssh_block"].append(line)
            continue

        if lower.startswith("location:"):
            parsed["location"] = line.split(":", 1)[1].strip()
        elif lower.startswith("contact:"):
            parsed["contact"] = line.split(":", 1)[1].strip()
        elif lower.startswith("interface preview:"):
            preview = line.split(":", 1)[1].strip()
            parsed["interface_preview"] = [item.strip() for item in preview.split(",") if item.strip()]
        else:
            parsed["summary"].append(line)

    return parsed


def _render_structured_ssh_block(ssh_lines):
    if not ssh_lines:
        return

    st.markdown("#### SSH Enrichment")

    current_section = None
    buffer = []

    def flush_section(section, items):
        if not section or section == "SSH Enrichment":
            return
        st.write(f"**{section}**")
        for item in items:
            st.code(item, language="text")

    for line in ssh_lines:
        if line.endswith(":") and line != "hostname:":
            flush_section(current_section, buffer)
            current_section = line[:-1]
            buffer = []
        else:
            buffer.append(line)

    flush_section(current_section, buffer)


def _severity_style(severity: str):
    styles = {
        "stable": ("#052e16", "#16a34a", "Stable"),
        "info": ("#0f172a", "#475569", "Info"),
        "low": ("#172554", "#2563eb", "Low"),
        "medium": ("#78350f", "#d97706", "Medium"),
        "high": ("#7c2d12", "#ea580c", "High"),
        "critical": ("#7f1d1d", "#dc2626", "Critical"),
    }
    return styles.get(severity, styles["info"])


def _render_change_summary(change_summary: dict, title="State Change Summary"):
    severity = change_summary.get("severity", "info")
    score = change_summary.get("score", 0)
    summary = change_summary.get("summary", "No summary available.")
    highlights = change_summary.get("highlights", [])

    bg, border, label = _severity_style(severity)

    st.markdown(f"#### {title}")
    st.markdown(
        f"""
        <div style="
            background:{bg};
            border:1px solid {border};
            color:white;
            border-radius:12px;
            padding:12px;
            margin-bottom:10px;
        ">
            <div style="font-weight:700; font-size:1rem;">Severity: {label}</div>
            <div style="margin-top:6px;">Score: {score}</div>
            <div style="margin-top:6px;">{summary}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if highlights:
        st.write("**Highlights:**")
        for item in highlights:
            st.write(f"- {item}")


def _render_state_diff(diff, title="State Diff"):
    st.markdown(f"#### {title}")

    if not diff.get("has_previous"):
        st.write("No comparison baseline available.")
        return

    if diff.get("hostname_changed"):
        st.write(f"**Hostname changed:** {diff.get('previous_hostname')} → {diff.get('current_hostname')}")

    if diff.get("os_changed"):
        st.write("**OS release changed**")

    if diff.get("interfaces_added"):
        st.write("**Interfaces Added:**")
        for item in diff["interfaces_added"]:
            st.write(f"- {item}")

    if diff.get("interfaces_removed"):
        st.write("**Interfaces Removed:**")
        for item in diff["interfaces_removed"]:
            st.write(f"- {item}")

    if diff.get("interfaces_changed"):
        st.write("**Interfaces Changed:**")
        for item in diff["interfaces_changed"]:
            iface = item.get("interface")
            prev_state = item.get("previous", {})
            cur_state = item.get("current", {})
            st.write(f"- {iface}: {prev_state} → {cur_state}")

    if diff.get("routes_added"):
        st.write("**Routes Added:**")
        for item in diff["routes_added"][:10]:
            st.code(item, language="text")

    if diff.get("routes_removed"):
        st.write("**Routes Removed:**")
        for item in diff["routes_removed"][:10]:
            st.code(item, language="text")

    if diff.get("services_added"):
        st.write("**Listening Services Added:**")
        for item in diff["services_added"][:10]:
            st.code(item, language="text")

    if diff.get("services_removed"):
        st.write("**Listening Services Removed:**")
        for item in diff["services_removed"][:10]:
            st.code(item, language="text")

    if not any([
        diff.get("hostname_changed"),
        diff.get("os_changed"),
        diff.get("interfaces_added"),
        diff.get("interfaces_removed"),
        diff.get("interfaces_changed"),
        diff.get("routes_added"),
        diff.get("routes_removed"),
        diff.get("services_added"),
        diff.get("services_removed"),
    ]):
        st.write("No structured state changes detected.")


def _finding_style(severity: str):
    mapping = {
        "stable": ("#052e16", "#16a34a"),
        "info": ("#0f172a", "#475569"),
        "medium": ("#78350f", "#d97706"),
        "high": ("#7c2d12", "#ea580c"),
        "critical": ("#7f1d1d", "#dc2626"),
    }
    return mapping.get(severity, ("#0f172a", "#475569"))


def _render_risk_findings(findings: list[dict], title="State-Aware Risk Findings"):
    st.markdown(f"#### {title}")

    for finding in findings:
        bg, border = _finding_style(finding.get("severity", "info"))
        st.markdown(
            f"""
            <div style="
                background:{bg};
                border:1px solid {border};
                color:white;
                border-radius:12px;
                padding:12px;
                margin-bottom:10px;
            ">
                <div style="font-weight:700; font-size:1rem;">{finding.get('title', 'Untitled finding')}</div>
                <div style="margin-top:6px;"><strong>Severity:</strong> {finding.get('severity', 'info')}</div>
                <div style="margin-top:6px;"><strong>Impact:</strong> {finding.get('impact', '')}</div>
                <div style="margin-top:6px;"><strong>Recommendation:</strong> {finding.get('recommendation', '')}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def _history_option_label(item: dict) -> str:
    sig = item.get("signature", "")[:10]
    ts = item.get("captured_at", "unknown")
    return f"#{item.get('index')} | {ts} | {sig}"


def _render_latest_decision(decision: dict | None):
    st.markdown("#### Latest Change Decision")
    if not decision:
        st.write("No decision recorded yet.")
        return

    st.write(f"**Time:** {decision.get('timestamp', 'unknown')}")
    st.write(f"**Action:** {decision.get('action', 'unknown')}")
    if decision.get("baseline_index") is not None:
        st.write(f"**Baseline Index:** {decision.get('baseline_index')}")
    if decision.get("reason"):
        st.write(f"**Reason:** {decision.get('reason')}")


def _drift_ai_cache_key(tenant_id: str, device_id: str, baseline_kind: str, change_summary: dict) -> str:
    """Cache key scoped per tenant, device, baseline target, and change shape.

    The change_count + severity are folded in so a fresh snapshot with a
    different drift footprint gets its own narrative rather than reusing a
    stale one.
    """
    severity = (change_summary or {}).get("severity") or "none"
    count = (change_summary or {}).get("change_count") or 0
    score = (change_summary or {}).get("score") or 0
    return f"ai_insights__drift__{tenant_id}__{device_id}__{baseline_kind}__{severity}__{count}__{score}"


def _render_drift_ai_panels(
    *,
    tenant_id: str,
    device,
    previous_diff: dict,
    previous_change_summary: dict,
    previous_findings: list,
    approved_diff: dict,
    approved_change_summary: dict,
    approved_findings: list,
    approved_baseline_available: bool,
) -> None:
    """Render two AI drift panels: vs Previous snapshot, and vs Approved baseline."""
    st.markdown("---")
    st.markdown("#### AI Drift Insights")
    st.caption(
        "OpenAI-powered narrative on top of the deterministic drift data above. "
        "No raw configuration text is sent — only the structured drift summary."
    )

    prev_payload = summarize_drift(
        device,
        previous_diff,
        previous_change_summary,
        previous_findings,
        baseline_kind="previous_snapshot",
    )
    render_ai_insights_panel(
        kind="drift",
        payload=prev_payload,
        cache_key=_drift_ai_cache_key(
            tenant_id, device.device_id, "previous_snapshot", previous_change_summary
        ),
        heading="AI Insights — drift vs Previous Snapshot",
        intro="Plain-English narrative of how this device drifted since its last snapshot.",
    )

    if approved_baseline_available:
        approved_payload = summarize_drift(
            device,
            approved_diff,
            approved_change_summary,
            approved_findings,
            baseline_kind="approved_baseline",
        )
        render_ai_insights_panel(
            kind="drift",
            payload=approved_payload,
            cache_key=_drift_ai_cache_key(
                tenant_id, device.device_id, "approved_baseline", approved_change_summary
            ),
            heading="AI Insights — drift vs Approved Baseline",
            intro="Plain-English narrative of how this device drifted since the approved baseline.",
        )
    else:
        st.caption(
            "_Approve a baseline above to enable the **drift vs Approved Baseline** AI panel._"
        )


def render_twin_topology(snapshot):
    st.subheader(snapshot.environment_name)
    provenance = _collector_provenance(snapshot.tenant_id)

    top_a, top_b, top_c, top_d = st.columns(4)
    with top_a:
        st.caption("Last Scan")
        st.write(snapshot.last_scan)
    with top_b:
        st.caption("Devices Found")
        st.write(f"{len(snapshot.devices)} devices")
    with top_c:
        st.caption("Active Connections")
        st.write(f"{len(snapshot.links)} links")
    with top_d:
        st.caption("Network Health")
        st.write(f"{snapshot.network_health:.1f}%")
        if provenance.get("heartbeat_last_seen"):
            st.caption(f"Collector heartbeat: {provenance['heartbeat_last_seen']}")

    st.markdown("---")

    left, right = st.columns([3.5, 1.2])

    nodes, edges, config = build_graph(snapshot)

    with left:
        st.markdown("### Topology Map")
        selected_node_id = agraph(nodes=nodes, edges=edges, config=config)
        if selected_node_id:
            st.session_state["selected_twin_node"] = selected_node_id

    with right:
        selected_id = st.session_state.get(
            "selected_twin_node",
            snapshot.devices[0].device_id if snapshot.devices else None,
        )
        selected_device = _find_device(snapshot, selected_id)

        st.markdown("### Device Details")
        if not selected_device:
            st.info("Select a device in the topology graph.")
            return

        badge_labels = ", ".join(selected_device.labels) if selected_device.labels else selected_device.role
        status_color = "green" if str(selected_device.status).lower() == "active" else "orange"

        st.markdown(
            f"""
            <div style="
                background: linear-gradient(135deg, #052e16 0%, #14532d 100%);
                color: white;
                padding: 16px;
                border-radius: 12px;
                margin-bottom: 12px;
                border: 1px solid #166534;
            ">
                <div style="font-size: 1.35rem; font-weight: 700;">{selected_device.name}</div>
                <div style="margin-top: 6px; font-size: 0.9rem; opacity: 0.9;">{badge_labels}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        interface_stats = _extract_interface_stats(selected_device.labels)
        parsed_notes = _parse_notes(selected_device.notes)
        with st.expander("Summary", expanded=True):
            st.write(f"**IP Address:** {selected_device.ip_address}")
            st.write(f"**Role:** {selected_device.role}")
            st.write(f"**Vendor:** {selected_device.vendor}")
            st.markdown(
                f"""
                <div style="
                    display: inline-block;
                    padding: 4px 10px;
                    border-radius: 999px;
                    background-color: {'#052e16' if status_color == 'green' else '#7c2d12'};
                    color: white;
                    font-size: 0.85rem;
                    font-weight: 600;
                    margin-top: 4px;
                    margin-bottom: 8px;
                ">
                    {selected_device.status}
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.progress(selected_device.cpu_usage / 100, text=f"CPU {selected_device.cpu_usage}%")
            st.progress(selected_device.memory_usage / 100, text=f"Memory {selected_device.memory_usage}%")
            st.progress(selected_device.storage_usage / 100, text=f"Storage {selected_device.storage_usage}%")
            st.write(f"**OS / Version:** {selected_device.os_version}")
            st.write(f"**Model:** {selected_device.model}")
            if interface_stats["interfaces"] is not None:
                st.write(f"**Interface Count:** {interface_stats['interfaces']}")
            if interface_stats["interfaces_up"] is not None:
                st.write(f"**Interfaces Up:** {interface_stats['interfaces_up']}")
            if interface_stats["interfaces_down"] is not None:
                st.write(f"**Interfaces Down:** {interface_stats['interfaces_down']}")
            if parsed_notes["location"]:
                st.write(f"**Location:** {parsed_notes['location']}")
            if parsed_notes["contact"]:
                st.write(f"**Contact:** {parsed_notes['contact']}")
            if parsed_notes["summary"]:
                st.write("**Notes:**")
                for line in parsed_notes["summary"]:
                    st.write(line)
            if parsed_notes["interface_preview"]:
                st.markdown("#### Interface Preview")
                for item in parsed_notes["interface_preview"]:
                    st.write(f"- {item}")
            _render_structured_ssh_block(parsed_notes["ssh_block"])

        latest = latest_device_baseline(snapshot.tenant_id, selected_device.device_id)
        previous = previous_device_baseline(snapshot.tenant_id, selected_device.device_id)
        total_baselines = baseline_count(snapshot.tenant_id, selected_device.device_id)

        approval = load_device_approval(snapshot.tenant_id, selected_device.device_id)
        latest_index = latest_baseline_index(snapshot.tenant_id, selected_device.device_id)
        with st.expander("Baseline and Approval", expanded=False):
            st.write(f"**Stored Baselines:** {total_baselines}")
            if latest:
                st.write(f"**Latest Baseline Time:** {latest.get('captured_at', 'unknown')}")
                payload = latest.get("payload", {})
                st.write(f"**Baseline Source Environment:** {payload.get('environment_name', 'unknown')}")
            else:
                st.write("No baseline stored yet.")
            if approval:
                st.write(f"**Approved At:** {approval.get('approved_at', 'unknown')}")
                st.write(f"**Approved Baseline Index:** {approval.get('baseline_index', 'unknown')}")
                st.write(f"**Approved Signature:** {approval.get('signature', 'unknown')[:12]}...")
            else:
                st.write("No approved baseline selected.")

            decision_reason = st.text_area(
                "Decision Note",
                key=f"decision_note_{selected_device.device_id}",
                placeholder="Planned maintenance, emergency fix, unauthorized drift, validated change...",
                height=80,
            )
            promote_col, reject_col, clear_col = st.columns(3)
            with promote_col:
                if st.button("Promote Current", use_container_width=True, key=f"approve_{selected_device.device_id}"):
                    if latest and latest_index is not None:
                        save_device_approval(
                            snapshot.tenant_id,
                            selected_device.device_id,
                            {
                                "baseline_index": latest_index,
                                "approved_at": latest.get("captured_at"),
                                "signature": latest.get("signature"),
                            },
                        )
                        append_device_decision(
                            snapshot.tenant_id,
                            selected_device.device_id,
                            action="promote_current",
                            reason=decision_reason,
                            baseline_index=latest_index,
                            baseline_signature=latest.get("signature"),
                        )
                        st.success("Current baseline promoted to approved.")
                        st.rerun()
            with reject_col:
                if st.button("Reject / Flag Drift", use_container_width=True, key=f"reject_{selected_device.device_id}"):
                    append_device_decision(
                        snapshot.tenant_id,
                        selected_device.device_id,
                        action="reject_drift",
                        reason=decision_reason,
                        baseline_index=latest_index,
                        baseline_signature=(latest or {}).get("signature"),
                    )
                    st.success("Drift flagged for review.")
                    st.rerun()
            with clear_col:
                if st.button("Clear Approval", use_container_width=True, key=f"clear_{selected_device.device_id}"):
                    clear_device_approval(snapshot.tenant_id, selected_device.device_id)
                    append_device_decision(
                        snapshot.tenant_id,
                        selected_device.device_id,
                        action="clear_approval",
                        reason=decision_reason,
                        baseline_index=None,
                        baseline_signature=None,
                    )
                    st.success("Approved baseline cleared.")
                    st.rerun()

            latest_decision = latest_device_decision(snapshot.tenant_id, selected_device.device_id)
            _render_latest_decision(latest_decision)

        current_structured = (latest or {}).get("payload", {}).get("structured_state", {})
        previous_structured = (previous or {}).get("payload", {}).get("structured_state", {})
        previous_diff = diff_structured_state(current_structured, previous_structured)
        previous_change_summary = summarize_state_change(previous_diff)
        previous_findings = build_state_risk_findings(selected_device, previous_diff)

        approved_baseline = None
        if approval and approval.get("baseline_index") is not None:
            approved_baseline = baseline_at_index(
                snapshot.tenant_id,
                selected_device.device_id,
                int(approval["baseline_index"]),
            )

        approved_structured = (approved_baseline or {}).get("payload", {}).get("structured_state", {})
        approved_diff = diff_structured_state(current_structured, approved_structured if approved_baseline else None)
        approved_change_summary = summarize_state_change(approved_diff)
        approved_findings = build_state_risk_findings(selected_device, approved_diff)
        with st.expander("Drift Analysis", expanded=False):
            _render_change_summary(previous_change_summary, title="Change Summary vs Previous")
            _render_risk_findings(previous_findings, title="Risk Findings vs Previous")
            _render_state_diff(previous_diff, title="State Diff vs Previous")
            _render_change_summary(approved_change_summary, title="Change Summary vs Approved Baseline")
            _render_risk_findings(approved_findings, title="Risk Findings vs Approved Baseline")
            _render_state_diff(approved_diff, title="State Diff vs Approved Baseline")

        # AI drift panels live OUTSIDE the Drift Analysis expander because
        # Streamlit forbids nesting st.expander inside another st.expander
        # (the AI panel itself uses inner expanders for "How to enable",
        # "Copy markdown", and the payload preview).
        _render_drift_ai_panels(
            tenant_id=snapshot.tenant_id,
            device=selected_device,
            previous_diff=previous_diff,
            previous_change_summary=previous_change_summary,
            previous_findings=previous_findings,
            approved_diff=approved_diff,
            approved_change_summary=approved_change_summary,
            approved_findings=approved_findings,
            approved_baseline_available=bool(approved_baseline),
        )

        history = baseline_history_meta(snapshot.tenant_id, selected_device.device_id)
        historical_baseline = None
        historical_change_summary = None
        historical_findings = None
        historical_diff = None

        with st.expander("History and Export", expanded=False):
            if history:
                index_options = [item["index"] for item in history]
                selected_history_index = st.selectbox(
                    "Compare Current Against Historical Baseline",
                    options=index_options,
                    format_func=lambda idx: _history_option_label(next(item for item in history if item["index"] == idx)),
                    index=len(index_options) - 1 if index_options else 0,
                    key=f"history_select_{selected_device.device_id}",
                )
                historical_baseline = baseline_at_index(
                    snapshot.tenant_id,
                    selected_device.device_id,
                    int(selected_history_index),
                )
                if historical_baseline:
                    st.write(f"**Selected History Baseline:** #{selected_history_index}")
                    st.write(f"**Captured At:** {historical_baseline.get('captured_at', 'unknown')}")
                    st.write(f"**Signature:** {historical_baseline.get('signature', '')[:12]}...")
                    historical_structured = historical_baseline.get("payload", {}).get("structured_state", {})
                    historical_diff = diff_structured_state(current_structured, historical_structured if historical_baseline else None)
                    historical_change_summary = summarize_state_change(historical_diff)
                    historical_findings = build_state_risk_findings(selected_device, historical_diff)
                    _render_change_summary(historical_change_summary, title="Change Summary vs Selected History")
                    _render_risk_findings(historical_findings, title="Risk Findings vs Selected History")
                    _render_state_diff(historical_diff, title="State Diff vs Selected History")
            else:
                st.write("No baseline history available yet.")

            report_text = build_device_change_report(
                snapshot=snapshot,
                device=selected_device,
                latest_baseline=latest,
                approved_baseline=approved_baseline,
                latest_decision=latest_device_decision(snapshot.tenant_id, selected_device.device_id),
                approved_change_summary=approved_change_summary,
                approved_findings=approved_findings,
                approved_diff=approved_diff,
            )
            st.download_button(
                label="Download Markdown Report",
                data=report_text,
                file_name=f"{selected_device.name.replace(' ', '_').lower()}_change_report.md",
                mime="text/markdown",
                use_container_width=True,
                key=f"download_report_{selected_device.device_id}",
            )

            connected_neighbors = []
            for link in snapshot.links:
                if link.source == selected_device.device_id:
                    connected_neighbors.append(link.target)
                elif link.target == selected_device.device_id:
                    connected_neighbors.append(link.source)

            if connected_neighbors:
                device_lookup = {device.device_id: device.name for device in snapshot.devices}
                neighbor_names = [device_lookup.get(device_id, device_id) for device_id in connected_neighbors]
                st.markdown("#### Connected Devices")
                for neighbor_name in neighbor_names:
                    st.write(f"- {neighbor_name}")

        coverage = provenance.get("source_coverage") or {}
        if coverage:
            st.caption(
                f"Collector coverage: VMware={bool(coverage.get('vmware'))}, SNMP={bool(coverage.get('snmp'))}"
            )
        flow_summary = provenance.get("flow_summary") or {}
        flow_for_device = _device_flow_insight(selected_device.ip_address, flow_summary)
        if flow_summary:
            with st.expander("NetFlow Live Telemetry", expanded=False):
                st.write(f"**Flow samples (window):** {flow_summary.get('samples', 0)}")
                st.write(f"**Ingress octets:** {flow_for_device['ingress_octets']}")
                st.write(f"**Egress octets:** {flow_for_device['egress_octets']}")
                if flow_for_device["top_peers"]:
                    st.write("**Top peers:**")
                    for peer, octets in flow_for_device["top_peers"]:
                        st.write(f"- {peer} ({octets} bytes)")

        with st.expander("Interactive Node Actions", expanded=False):
            ssh_user = "root"
            ssh_port = 22
            settings_map = load_all_settings()
            selected_settings = settings_map.get(snapshot.tenant_id)
            if selected_settings and selected_settings.ssh_username:
                ssh_user = selected_settings.ssh_username
            if selected_settings:
                ssh_port = int(selected_settings.ssh_port or 22)

            # Streamlit disallows nested expanders; fallback to a plain container on older versions.
            popup_container = st.popover("Open Access Popup") if hasattr(st, "popover") else st.container()
            with popup_container:
                if not hasattr(st, "popover"):
                    st.caption("Access panel")
                tab_ssh, tab_gui = st.tabs(["Open SSH", "Open GUI"])
                with tab_ssh:
                    st.caption(f"Target: {selected_device.ip_address}:{ssh_port} as {ssh_user}")
                    st.caption("Use your existing SSH gateway (Guacamole/Teleport/MeshCentral/WebSSH2).")
                    ssh_template = str(os.getenv("VISINET_SSH_INTEGRATION_URL_TEMPLATE", "")).strip()
                    if _guac_provider_enabled():
                        ssh_template = ssh_template or str(os.getenv("VISINET_GUAC_SSH_URL_TEMPLATE", "")).strip()
                    ssh_url = _integration_url(
                        ssh_template,
                        {
                            "host": selected_device.ip_address,
                            "ip": selected_device.ip_address,
                            "user": ssh_user,
                            "port": ssh_port,
                            "tenant_id": snapshot.tenant_id,
                            "device_id": selected_device.device_id,
                        },
                    )
                    if ssh_url:
                        st.link_button("Open SSH in integrated access tool", url=ssh_url, use_container_width=True)
                    else:
                        guac_base = _guac_base_url()
                        if _guac_provider_enabled() and guac_base:
                            quick_uri = f"ssh://{ssh_user}@{selected_device.ip_address}:{ssh_port}/"
                            st.link_button("Open Apache Guacamole", url=guac_base, use_container_width=True)
                            st.caption("Use this QuickConnect URI inside Guacamole:")
                            st.code(quick_uri, language="text")
                        else:
                            st.link_button(
                                "Fallback: system ssh:// handler",
                                url=f"ssh://{ssh_user}@{selected_device.ip_address}",
                                use_container_width=True,
                            )
                            st.caption("Tip: set `VISINET_SSH_INTEGRATION_URL_TEMPLATE` to route through your standard tool.")

                    st.markdown("---")
                    st.caption("Built-in web SSH runner (fallback when external terminal does not launch)")
                    cmd_key = f"inline_ssh_cmd_{selected_device.device_id}"
                    out_key = f"inline_ssh_out_{selected_device.device_id}"
                    err_key = f"inline_ssh_err_{selected_device.device_id}"
                    ts_key = f"inline_ssh_ts_{selected_device.device_id}"
                    if cmd_key not in st.session_state:
                        st.session_state[cmd_key] = "hostname"
                    if out_key not in st.session_state:
                        st.session_state[out_key] = ""
                    if err_key not in st.session_state:
                        st.session_state[err_key] = ""
                    if ts_key not in st.session_state:
                        st.session_state[ts_key] = ""
                    st.text_input("Command", key=cmd_key)
                    if st.button("Run command in-node", use_container_width=True, key=f"inline_run_{selected_device.device_id}"):
                        if not selected_settings or not selected_settings.ssh_enabled:
                            st.warning("Enable SSH in Twin Settings first.")
                        else:
                            try:
                                command_value = str(st.session_state.get(cmd_key, "")).strip()
                                if not command_value:
                                    raise ValueError("Command is empty.")
                                result = execute_readonly_commands(
                                    host_ip=selected_device.ip_address,
                                    username=selected_settings.ssh_username,
                                    password=selected_settings.ssh_password,
                                    port=int(selected_settings.ssh_port),
                                    timeout=int(selected_settings.ssh_timeout),
                                    commands=[command_value],
                                )
                                st.session_state[out_key] = (result.get(command_value, "") or "").strip()
                                st.session_state[err_key] = ""
                                st.session_state[ts_key] = datetime.now().strftime("%H:%M:%S")
                            except Exception as exc:
                                st.session_state[out_key] = ""
                                st.session_state[err_key] = str(exc)
                                st.session_state[ts_key] = datetime.now().strftime("%H:%M:%S")
                    if st.session_state.get(ts_key):
                        st.caption(f"Last run: {st.session_state.get(ts_key)}")
                    if st.session_state.get(err_key):
                        st.error(f"Inline SSH failed: {st.session_state.get(err_key)}")
                    output_text = st.session_state.get(out_key, "")
                    if output_text:
                        st.code(output_text[:12000], language="text")
                    elif st.session_state.get(ts_key) and not st.session_state.get(err_key):
                        st.info("Command executed with empty output.")
                    if st.button("Test SSH Login for this node", use_container_width=True, key=f"sshdiag_{selected_device.device_id}"):
                        if not selected_settings or not selected_settings.ssh_enabled:
                            st.warning("Enable SSH in Twin Settings first.")
                        else:
                            try:
                                test = execute_readonly_commands(
                                    host_ip=selected_device.ip_address,
                                    username=selected_settings.ssh_username,
                                    password=selected_settings.ssh_password,
                                    port=int(selected_settings.ssh_port),
                                    timeout=int(selected_settings.ssh_timeout),
                                    commands=["hostname"],
                                )
                                st.success("SSH test successful.")
                                st.code((test.get("hostname") or "").strip()[:300], language="text")
                            except Exception as exc:
                                st.error(f"SSH test failed for this node: {exc}")
                with tab_gui:
                    scheme = st.radio(
                        "GUI protocol",
                        options=["https", "http"],
                        horizontal=True,
                        key=f"gui_scheme_{selected_device.device_id}",
                    )
                    gui_url = f"{scheme}://{selected_device.ip_address}"
                    gui_template = str(os.getenv("VISINET_GUI_INTEGRATION_URL_TEMPLATE", "")).strip()
                    if _guac_provider_enabled():
                        gui_template = gui_template or str(os.getenv("VISINET_GUAC_GUI_URL_TEMPLATE", "")).strip()
                    integrated_gui_url = _integration_url(
                        gui_template,
                        {
                            "host": selected_device.ip_address,
                            "ip": selected_device.ip_address,
                            "scheme": scheme,
                            "url": gui_url,
                            "url_enc": quote_plus(gui_url),
                            "tenant_id": snapshot.tenant_id,
                            "device_id": selected_device.device_id,
                        },
                    )
                    if integrated_gui_url:
                        st.link_button("Open GUI in integrated access tool", url=integrated_gui_url, use_container_width=True)
                    else:
                        if _guac_provider_enabled() and _guac_base_url():
                            st.caption(
                                "For non-web GUIs (RDP/VNC), set `VISINET_GUAC_GUI_URL_TEMPLATE`. "
                                "For appliance web UIs, use direct browser access below."
                            )
                        st.link_button("Open in external browser", url=gui_url, use_container_width=True)
                        st.markdown(f"[Open GUI in new tab]({gui_url})")
                    if str(selected_device.role).lower().strip() in {"server", "database"}:
                        st.caption(
                            "This node may not run a web admin GUI by default. "
                            "If this is a plain Ubuntu SNMP host, GUI links can be empty even when SSH works."
                        )
                    st.caption("Embedded preview (if the device allows frame embedding):")
                    components.iframe(gui_url, height=420, scrolling=True)

            if st.button("Pull Config Now (read-only)", use_container_width=True, key=f"pullcfg_{selected_device.device_id}"):
                if not selected_settings or not selected_settings.ssh_enabled:
                    st.error("Enable SSH in Twin Settings and provide credentials first.")
                else:
                    try:
                        result = pull_device_config(snapshot.tenant_id, selected_device, selected_settings)
                        if result["changed"]:
                            st.warning("Config drift detected from previous pull.")
                            st.code(result["diff_text"][:6000], language="diff")
                        else:
                            st.success("No config drift detected from previous pull.")
                        st.caption(f"Captured at {result['captured_at']}")
                    except Exception as exc:
                        st.error(f"Config pull failed: {exc}")
        st.caption("Read-only mode is enforced. No production changes are possible.")