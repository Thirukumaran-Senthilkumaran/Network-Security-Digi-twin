"""Digital Twin → Impact tab (topology-driven blast).

Blast / hub signals are computed from the **live discovery graph** (devices + links)
via `twin_impact_engine`. Config-change **risk findings** stay in **Config Compare**;
Impact answers structural questions: articulation points, infrastructure hubs, and
isolated or under-linked segments for the current snapshot.
"""

from __future__ import annotations

from typing import Any, Dict

import pandas as pd
import streamlit as st

from twin.models import TwinSnapshot
from twin.twin_impact_engine import compute_topology_impact


def render_twin_impact(snapshot: TwinSnapshot | None = None) -> None:
    if snapshot is None:
        st.warning("No snapshot is loaded for this tenant.")
        return

    st.markdown("### Impact (topology blast)")
    st.caption(
        "Structural blast from the **current Digital Twin graph** — hubs, articulation points, "
        "and discovery coverage. Policy and config risk live under **Config Compare**."
    )

    analysis = compute_topology_impact(snapshot)
    gs: Dict[str, Any] = analysis["graph_summary"]
    tiers: Dict[str, int] = analysis["tier_counts"]

    col_a, col_b, col_c, col_d = st.columns(4)
    with col_a:
        st.metric("Devices", gs["device_count"])
    with col_b:
        st.metric("Undirected edges", gs["link_count"])
    with col_c:
        st.metric("Graph components", gs["component_count"])
    with col_d:
        st.metric("Articulation points", gs["articulation_count"])

    col_e, col_f, col_g = st.columns(3)
    with col_e:
        st.metric("High impact (topology)", tiers.get("High", 0))
    with col_f:
        st.metric("Medium", tiers.get("Medium", 0))
    with col_g:
        st.metric("Twin health", f"{gs['network_health']:.1f}%")

    st.caption(
        f"Environment: **{gs['environment_name']}** · Last scan: **{gs['last_scan']}** · "
        f"Alerts: **{gs['alerts_count']}**"
    )

    rows = analysis["device_insights"]
    display_cols = ["Impact", "Device", "Role", "IP", "Neighbors", "Component size", "Articulation", "Topology insight"]
    df = pd.DataFrame([{k: r[k] for k in display_cols} for r in rows])

    st.markdown("#### Per-device topology impact")
    st.dataframe(df, use_container_width=True, hide_index=True)

    with st.expander("How this is computed", expanded=False):
        st.markdown(
            """
We treat the twin as an **undirected graph** from discovery links (VMware + SNMP + inferred access).

- **Neighbors** — degree in that graph (direct blast if this hop disappears).
- **Articulation** — classic cut-vertex detection: removing the node would disconnect some parts of the same component.
- **Impact tiers** — combine articulation, infrastructure roles (firewall/router/switch/hypervisor/etc.), and fan-out.

This is **discovery-limited**: if links are mock or incomplete, impact reflects the graph we have, not the entire physical plant.
"""
        )

    st.markdown("#### Config Compare")
    st.info(
        "**Risk findings** (policy changes, weak crypto, new admins, etc.) appear in the **Config Compare** tab "
        "after you run a comparison there."
    )
