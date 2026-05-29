"""Tests for topology-driven Digital Twin impact analysis."""

from __future__ import annotations

from twin.models import Device, Link, TwinMetric, TwinSnapshot
from twin.twin_impact_engine import _articulation_points, _build_adjacency, compute_topology_impact


def test_articulation_points_path_middle_nodes():
    # a — b — c : b is articulation
    adj = {"a": {"b"}, "b": {"a", "c"}, "c": {"b"}}
    ap = _articulation_points(adj)
    assert ap == {"b"}


def test_articulation_points_cycle_has_none():
    adj = {"a": {"b", "c"}, "b": {"a", "c"}, "c": {"a", "b"}}
    assert _articulation_points(adj) == set()


def test_isolated_vertex_not_articulation():
    adj = {"x": set(), "y": {"z"}, "z": {"y"}}
    ap = _articulation_points(adj)
    assert "x" not in ap


def test_compute_topology_impact_mock_snapshot_shape():
    snap = TwinSnapshot(
        tenant_id="t1",
        tenant_name="T",
        environment_name="Lab",
        last_scan="now",
        network_health=95.0,
        alerts_count=0,
        devices=[
            Device(
                device_id="a",
                name="A",
                ip_address="10.0.0.1",
                role="router",
                vendor="x",
                status="active",
                health_score=90,
                cpu_usage=0,
                memory_usage=0,
                storage_usage=0,
            ),
            Device(
                device_id="b",
                name="B",
                ip_address="10.0.0.2",
                role="switch",
                vendor="x",
                status="active",
                health_score=90,
                cpu_usage=0,
                memory_usage=0,
                storage_usage=0,
            ),
            Device(
                device_id="c",
                name="C",
                ip_address="10.0.0.3",
                role="server",
                vendor="x",
                status="active",
                health_score=90,
                cpu_usage=0,
                memory_usage=0,
                storage_usage=0,
            ),
        ],
        links=[
            Link(source="a", target="b", relation="ether", status="active", inferred=False),
            Link(source="b", target="c", relation="ether", status="active", inferred=False),
        ],
        quick_stats=[TwinMetric(name="x", value="y")],
    )
    out = compute_topology_impact(snap)
    assert out["graph_summary"]["device_count"] == 3
    assert out["graph_summary"]["link_count"] == 2
    assert out["graph_summary"]["component_count"] == 1
    assert "b" in out["articulation_device_ids"]
    adj = _build_adjacency(snap)
    assert len(adj["b"]) == 2


def test_invalid_link_endpoints_ignored():
    snap = TwinSnapshot(
        tenant_id="t1",
        tenant_name="T",
        environment_name="Lab",
        last_scan="now",
        network_health=100.0,
        alerts_count=0,
        devices=[
            Device("a", "A", "1.1.1.1", "router", "v", "active", 100, 0, 0, 0),
        ],
        links=[Link("a", "ghost", relation="x", inferred=False)],
        quick_stats=[],
    )
    adj = _build_adjacency(snap)
    assert adj["a"] == set()
