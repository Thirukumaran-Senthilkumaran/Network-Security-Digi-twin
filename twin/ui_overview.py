import streamlit as st
import json
from datetime import datetime, timezone
from pathlib import Path


def _collector_ops_status(tenant_id: str) -> dict:
    path = Path("data") / "api" / "collector_heartbeats.json"
    if not path.exists():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}
    row = payload.get(tenant_id) or {}
    lag_seconds = None
    if row.get("last_seen_at"):
        try:
            seen_at = datetime.fromisoformat(str(row["last_seen_at"]).replace("Z", "+00:00"))
            lag_seconds = int((datetime.now(timezone.utc) - seen_at).total_seconds())
        except ValueError:
            lag_seconds = None
    return {"heartbeat": row, "lag_seconds": lag_seconds}


def render_twin_overview(snapshot):
    st.subheader("Overview")

    c1, c2, c3 = st.columns(3)
    with c1:
        st.metric("Total Devices", len(snapshot.devices), "Active in network")
    with c2:
        st.metric("Network Health", f"{snapshot.network_health:.1f}%", "All systems operational")
    with c3:
        st.metric("Active Alerts", snapshot.alerts_count, "Current open alerts")

    st.markdown("---")
    st.markdown("### Quick Stats")

    for metric in snapshot.quick_stats:
        left, right = st.columns([5, 1])
        with left:
            st.write(metric.name)
        with right:
            st.write(metric.value)

    status = _collector_ops_status(snapshot.tenant_id)
    if status.get("heartbeat"):
        st.markdown("---")
        st.markdown("### Collector Health")
        h = status["heartbeat"]
        st.write(f"**Collector ID:** {h.get('collector_id', 'unknown')}")
        st.write(f"**Last heartbeat:** {h.get('last_seen_at', 'unknown')}")
        st.write(f"**Heartbeat lag:** {status.get('lag_seconds', 'unknown')}s")
        if h.get("last_error"):
            st.warning(f"Collector error: {h.get('last_error')}")