"""Digital Twin → Reports tab.

Network inventory + multi-format exports for the active client snapshot.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List

import pandas as pd
import streamlit as st


def _build_inventory_rows(snapshot) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for device in snapshot.devices:
        rows.append(
            {
                "Device Name": device.name,
                "IP Address": device.ip_address,
                "Role": device.role,
                "Vendor": device.vendor,
                "Model": device.model or "—",
                "OS / Version": device.os_version or "—",
                "Status": device.status,
                "Health": device.health_score,
                "CPU %": device.cpu_usage,
                "Memory %": device.memory_usage,
                "Storage %": device.storage_usage,
            }
        )
    return rows


def _summarize_inventory(snapshot) -> Dict[str, Any]:
    devices = snapshot.devices
    if not devices:
        return {
            "device_count": 0,
            "active": 0,
            "vendors": {},
            "roles": {},
            "avg_health": 0.0,
            "avg_cpu": 0.0,
            "avg_mem": 0.0,
            "high_cpu": 0,
            "high_mem": 0,
            "high_storage": 0,
        }
    vendors: Dict[str, int] = {}
    roles: Dict[str, int] = {}
    active = 0
    for device in devices:
        vendors[device.vendor] = vendors.get(device.vendor, 0) + 1
        roles[device.role] = roles.get(device.role, 0) + 1
        if str(device.status).lower() == "active":
            active += 1
    return {
        "device_count": len(devices),
        "active": active,
        "vendors": vendors,
        "roles": roles,
        "avg_health": sum(d.health_score for d in devices) / len(devices),
        "avg_cpu": sum(d.cpu_usage for d in devices) / len(devices),
        "avg_mem": sum(d.memory_usage for d in devices) / len(devices),
        "high_cpu": sum(1 for d in devices if d.cpu_usage >= 85),
        "high_mem": sum(1 for d in devices if d.memory_usage >= 85),
        "high_storage": sum(1 for d in devices if d.storage_usage >= 85),
    }


def _build_markdown_report(snapshot, summary: Dict[str, Any]) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines: List[str] = []
    lines.append(f"# Network Snapshot Report — {snapshot.tenant_name}")
    lines.append("")
    lines.append(f"**Generated:** {timestamp}")
    lines.append(f"**Environment:** {snapshot.environment_name}")
    lines.append(f"**Last scan:** {snapshot.last_scan}")
    lines.append(f"**Tenant ID:** `{snapshot.tenant_id}`")
    lines.append("")
    lines.append("## Snapshot Summary")
    lines.append("")
    lines.append(f"- Devices: **{summary['device_count']}** ({summary['active']} active)")
    lines.append(f"- Network health: **{snapshot.network_health:.1f}%**")
    lines.append(f"- Open alerts: **{snapshot.alerts_count}**")
    lines.append(f"- Average CPU: **{summary['avg_cpu']:.1f}%**")
    lines.append(f"- Average memory: **{summary['avg_mem']:.1f}%**")
    lines.append(f"- Devices over 85% CPU: **{summary['high_cpu']}**")
    lines.append(f"- Devices over 85% memory: **{summary['high_mem']}**")
    lines.append(f"- Devices over 85% storage: **{summary['high_storage']}**")
    lines.append("")
    if summary["vendors"]:
        lines.append("## Vendor distribution")
        lines.append("")
        for vendor, count in sorted(summary["vendors"].items(), key=lambda x: -x[1]):
            lines.append(f"- {vendor}: {count}")
        lines.append("")
    if summary["roles"]:
        lines.append("## Role distribution")
        lines.append("")
        for role, count in sorted(summary["roles"].items(), key=lambda x: -x[1]):
            lines.append(f"- {role}: {count}")
        lines.append("")
    lines.append("## Inventory")
    lines.append("")
    if not snapshot.devices:
        lines.append("_No devices in this snapshot yet._")
    else:
        lines.append("| Device | IP | Role | Vendor | Status | Health | CPU% | Mem% | Storage% |")
        lines.append("|--------|----|------|--------|--------|--------|------|------|----------|")
        for d in snapshot.devices:
            lines.append(
                f"| {d.name} | {d.ip_address} | {d.role} | {d.vendor} | "
                f"{d.status} | {d.health_score} | {d.cpu_usage} | {d.memory_usage} | {d.storage_usage} |"
            )
    lines.append("")
    lines.append("## Topology links")
    lines.append("")
    if not snapshot.links:
        lines.append("_No links inferred for this snapshot._")
    else:
        for link in snapshot.links:
            inferred = "(inferred)" if link.inferred else "(observed)"
            lines.append(f"- `{link.source}` → `{link.target}` · {link.relation} · {link.status} {inferred}")
    return "\n".join(lines)


def _build_json_payload(snapshot, summary: Dict[str, Any]) -> str:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tenant_id": snapshot.tenant_id,
        "tenant_name": snapshot.tenant_name,
        "environment_name": snapshot.environment_name,
        "last_scan": snapshot.last_scan,
        "network_health": snapshot.network_health,
        "alerts_count": snapshot.alerts_count,
        "summary": summary,
        "snapshot": snapshot.to_dict(),
    }
    return json.dumps(payload, indent=2, default=str)


def render_twin_reports(snapshot):
    st.subheader(f"Network Reports — {snapshot.tenant_name}")
    st.caption(
        f"Last scan: {snapshot.last_scan} · Environment: {snapshot.environment_name} · "
        f"Tenant: `{snapshot.tenant_id}`"
    )

    summary = _summarize_inventory(snapshot)

    col_a, col_b, col_c, col_d = st.columns(4)
    with col_a:
        st.metric("Devices", summary["device_count"], f"{summary['active']} active")
    with col_b:
        st.metric("Network health", f"{snapshot.network_health:.1f}%")
    with col_c:
        st.metric("Open alerts", snapshot.alerts_count)
    with col_d:
        st.metric(
            "Hot resources",
            summary["high_cpu"] + summary["high_mem"] + summary["high_storage"],
            "Devices > 85% CPU/Mem/Storage",
        )

    st.markdown("---")
    st.markdown("### Latest inventory snapshot")

    rows = _build_inventory_rows(snapshot)
    if not rows:
        st.info(
            "No devices in this snapshot yet. Run a discovery refresh from the "
            "header above to populate the inventory."
        )
    else:
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True, hide_index=True, height=320)

    if summary["vendors"]:
        st.markdown("### Composition")
        comp_a, comp_b = st.columns(2)
        with comp_a:
            st.write("**Vendors**")
            vendor_df = pd.DataFrame(
                [{"Vendor": k, "Devices": v} for k, v in summary["vendors"].items()]
            )
            st.dataframe(vendor_df, use_container_width=True, hide_index=True, height=180)
        with comp_b:
            st.write("**Roles**")
            role_df = pd.DataFrame(
                [{"Role": k, "Devices": v} for k, v in summary["roles"].items()]
            )
            st.dataframe(role_df, use_container_width=True, hide_index=True, height=180)

    st.markdown("---")
    st.markdown("### Export")
    st.caption(
        "All exports reflect the snapshot you see above. They're computed once per render — "
        "click without worrying about double-fetching."
    )

    csv_data = pd.DataFrame(rows).to_csv(index=False).encode("utf-8") if rows else b""
    md_report = _build_markdown_report(snapshot, summary)
    json_payload = _build_json_payload(snapshot, summary)

    e1, e2, e3 = st.columns(3)
    with e1:
        st.download_button(
            "Download inventory (CSV)",
            data=csv_data,
            file_name=f"{snapshot.tenant_id}_inventory.csv",
            mime="text/csv",
            disabled=not rows,
            use_container_width=True,
        )
    with e2:
        st.download_button(
            "Download summary report (Markdown)",
            data=md_report,
            file_name=f"{snapshot.tenant_id}_network_report.md",
            mime="text/markdown",
            use_container_width=True,
        )
    with e3:
        st.download_button(
            "Download full snapshot (JSON)",
            data=json_payload,
            file_name=f"{snapshot.tenant_id}_snapshot.json",
            mime="application/json",
            use_container_width=True,
        )

    st.caption(
        "Per-device change reports (with baseline diff + risk findings) live "
        "inside **Network Topology** → click any device → **Export Change Report**."
    )
