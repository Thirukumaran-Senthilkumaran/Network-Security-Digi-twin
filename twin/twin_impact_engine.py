"""Topology-driven impact analysis for the Digital Twin (v0.4.x).

Computes blast / dependency signals from the live snapshot graph (devices + links).
Config-change risk findings stay in Config Compare; this module answers:
"which discovered nodes are structural hubs or single points of partition?"

Uses undirected articulation-point detection (DFS low-link) on the discovery graph.
"""

from __future__ import annotations

from collections import deque
from typing import Any, Dict, List, Optional, Set, Tuple

from twin.models import TwinSnapshot

INFRA_ROLES = frozenset({"firewall", "router", "switch", "hypervisor", "storage", "management"})


def _build_adjacency(snapshot: TwinSnapshot) -> Dict[str, Set[str]]:
    ids = {d.device_id for d in snapshot.devices}
    adj: Dict[str, Set[str]] = {i: set() for i in ids}
    for link in snapshot.links:
        s, t = link.source, link.target
        if s in adj and t in adj:
            adj[s].add(t)
            adj[t].add(s)
    return adj


def _connected_components(adj: Dict[str, Set[str]]) -> List[Set[str]]:
    seen: Set[str] = set()
    out: List[Set[str]] = []
    for start in adj:
        if start in seen:
            continue
        comp: Set[str] = set()
        q = deque([start])
        seen.add(start)
        comp.add(start)
        while q:
            u = q.popleft()
            for v in adj.get(u, set()):
                if v not in seen:
                    seen.add(v)
                    comp.add(v)
                    q.append(v)
        out.append(comp)
    return out


def _articulation_points(adj: Dict[str, Set[str]]) -> Set[str]:
    """Undirected articulation vertices (cut vertices)."""
    visited: Set[str] = set()
    disc: Dict[str, int] = {}
    low: Dict[str, int] = {}
    parent: Dict[str, Optional[str]] = {}
    ap: Set[str] = set()
    counter = [0]

    def dfs(u: str) -> None:
        visited.add(u)
        counter[0] += 1
        disc[u] = low[u] = counter[0]
        children = 0
        for v in adj.get(u, set()):
            if v not in visited:
                children += 1
                parent[v] = u
                dfs(v)
                low[u] = min(low[u], low[v])
                if parent[u] is not None and low[v] >= disc[u]:
                    ap.add(u)
                if parent[u] is None and children > 1:
                    ap.add(u)
            elif v != parent.get(u):
                low[u] = min(low[u], disc[v])

    for node in adj:
        if node not in visited:
            parent[node] = None
            dfs(node)

    return ap


def _tier_order(tier: str) -> int:
    return {"High": 0, "Medium": 1, "Low": 2, "Info": 3}.get(tier, 4)


def _classify_row(
    *,
    degree: int,
    role: str,
    is_ap: bool,
    component_size: int,
    total_devices: int,
) -> Tuple[str, str]:
    rl = (role or "").lower().strip()
    infra = rl in INFRA_ROLES

    if is_ap and infra:
        return (
            "High",
            "Articulation on an infrastructure role — failure can split reachability for this discovery graph.",
        )
    if is_ap:
        return (
            "High",
            "Graph articulation point — removing this node disconnects parts of the topology.",
        )
    if infra and degree >= 6:
        return (
            "High",
            f"Infrastructure hub with {degree} direct peers — large adjacency blast if this path fails.",
        )
    if degree == 0 and total_devices > 1:
        return (
            "Medium",
            "No edges in snapshot — verify SNMP/VMware links or discovery coverage.",
        )
    if component_size == 1 and total_devices > 1:
        return (
            "Medium",
            "Singleton component — segment may be isolated or under-linked in discovery.",
        )
    if infra and 3 <= degree <= 5:
        return (
            "Medium",
            f"{role} with {degree} attachment(s) — direct peers lose this hop on failure.",
        )
    if degree >= 5:
        return (
            "Medium",
            f"High fan-out ({degree} neighbors) — many assets lose direct attachment.",
        )
    if degree == 0:
        return ("Info", "Standalone node in graph.")
    return ("Low", f"{degree} adjacent node(s) in the current discovery graph.")


def compute_topology_impact(snapshot: TwinSnapshot) -> Dict[str, Any]:
    """Return rollup metrics + per-device impact rows from the live twin graph."""
    devices = snapshot.devices
    total = len(devices)
    adj = _build_adjacency(snapshot)
    components = _connected_components(adj)
    comp_for: Dict[str, int] = {}
    comp_sizes: List[int] = []
    for i, comp in enumerate(components):
        comp_sizes.append(len(comp))
        for nid in comp:
            comp_for[nid] = i

    ap_set = _articulation_points(adj)
    edge_count = sum(len(adj[u]) for u in adj) // 2

    rows: List[Dict[str, Any]] = []
    tier_counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}

    for d in devices:
        deg = len(adj.get(d.device_id, set()))
        cid = comp_for[d.device_id]
        csize = comp_sizes[cid]
        is_ap = d.device_id in ap_set
        tier, summary = _classify_row(
            degree=deg,
            role=d.role,
            is_ap=is_ap,
            component_size=csize,
            total_devices=total,
        )
        tier_counts[tier] = tier_counts.get(tier, 0) + 1
        rows.append(
            {
                "Impact": tier,
                "Device": d.name,
                "Role": d.role,
                "IP": d.ip_address or "—",
                "Neighbors": deg,
                "Component size": csize,
                "Articulation": "Yes" if is_ap else "—",
                "Topology insight": summary,
                "device_id": d.device_id,
            }
        )

    rows.sort(key=lambda r: (_tier_order(str(r["Impact"])), -int(r["Neighbors"])))

    graph_summary = {
        "device_count": total,
        "link_count": edge_count,
        "component_count": len(components),
        "articulation_count": len(ap_set),
        "high_impact_rows": tier_counts["High"],
        "environment_name": snapshot.environment_name,
        "last_scan": snapshot.last_scan,
        "network_health": snapshot.network_health,
        "alerts_count": snapshot.alerts_count,
    }

    return {
        "graph_summary": graph_summary,
        "device_insights": rows,
        "tier_counts": tier_counts,
        "articulation_device_ids": sorted(ap_set),
    }
