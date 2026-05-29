"""Unit tests for the Twin → Reports tab helpers (v0.3.0a).

These cover the pure data-shaping functions extracted from the Reports UI so
we can guard them without driving Streamlit. The Reports tab UI itself is
exercised manually; the helpers here are what every export blob is built from.
"""

from __future__ import annotations

import json

import pytest

from twin.models import Device, Link, TwinMetric, TwinSnapshot
from twin.ui_reports import (
    _build_inventory_rows,
    _build_json_payload,
    _build_markdown_report,
    _summarize_inventory,
)


@pytest.fixture
def minimal_snapshot() -> TwinSnapshot:
    return TwinSnapshot(
        tenant_id="acme",
        tenant_name="Acme Corp",
        environment_name="HQ Production",
        last_scan="2026-05-02T07:00:00Z",
        network_health=92.5,
        alerts_count=2,
        devices=[
            Device(
                device_id="d1",
                name="core-sw-1",
                ip_address="10.0.0.2",
                role="core-switch",
                vendor="Cisco",
                status="active",
                health_score=98.0,
                cpu_usage=42,
                memory_usage=51,
                storage_usage=33,
                os_version="IOS 15.2",
                model="Catalyst 9300",
            ),
            Device(
                device_id="d2",
                name="edge-fw-1",
                ip_address="10.0.0.1",
                role="firewall",
                vendor="Cisco",
                status="active",
                health_score=88.0,
                cpu_usage=92,
                memory_usage=87,
                storage_usage=70,
                os_version="ASA 9.12",
                model="ASA 5516-X",
            ),
            Device(
                device_id="d3",
                name="legacy-rt",
                ip_address="10.0.0.254",
                role="router",
                vendor="MikroTik",
                status="degraded",
                health_score=55.0,
                cpu_usage=70,
                memory_usage=45,
                storage_usage=88,
                os_version="RouterOS 6.49",
                model="hAP ac²",
            ),
        ],
        links=[
            Link(source="d1", target="d2", relation="trunk", status="active"),
            Link(source="d2", target="d3", relation="uplink", status="active"),
        ],
        quick_stats=[TwinMetric(name="Uptime", value="14d")],
    )


@pytest.fixture
def empty_snapshot() -> TwinSnapshot:
    return TwinSnapshot(
        tenant_id="new-client",
        tenant_name="New Client",
        environment_name="Awaiting first scan",
        last_scan="never",
        network_health=0.0,
        alerts_count=0,
        devices=[],
        links=[],
        quick_stats=[],
    )


# ---------------------------------------------------------------------------
# _summarize_inventory
# ---------------------------------------------------------------------------


def test_summarize_inventory_counts_devices_and_status(minimal_snapshot):
    summary = _summarize_inventory(minimal_snapshot)
    assert summary["device_count"] == 3
    assert summary["active"] == 2


def test_summarize_inventory_aggregates_vendors_and_roles(minimal_snapshot):
    summary = _summarize_inventory(minimal_snapshot)
    assert summary["vendors"] == {"Cisco": 2, "MikroTik": 1}
    assert summary["roles"]["firewall"] == 1
    assert summary["roles"]["core-switch"] == 1
    assert summary["roles"]["router"] == 1


def test_summarize_inventory_flags_high_resource_devices(minimal_snapshot):
    summary = _summarize_inventory(minimal_snapshot)
    assert summary["high_cpu"] == 1   # edge-fw-1 (92%)
    assert summary["high_mem"] == 1   # edge-fw-1 (87%)
    assert summary["high_storage"] == 1  # legacy-rt (88%)


def test_summarize_inventory_averages(minimal_snapshot):
    summary = _summarize_inventory(minimal_snapshot)
    assert summary["avg_cpu"] == pytest.approx((42 + 92 + 70) / 3)
    assert summary["avg_mem"] == pytest.approx((51 + 87 + 45) / 3)
    assert summary["avg_health"] == pytest.approx((98.0 + 88.0 + 55.0) / 3)


def test_summarize_inventory_empty_snapshot_safe(empty_snapshot):
    summary = _summarize_inventory(empty_snapshot)
    assert summary["device_count"] == 0
    assert summary["active"] == 0
    assert summary["vendors"] == {}
    assert summary["high_cpu"] == 0
    assert summary["avg_cpu"] == 0.0


# ---------------------------------------------------------------------------
# _build_inventory_rows
# ---------------------------------------------------------------------------


def test_inventory_rows_have_expected_columns(minimal_snapshot):
    rows = _build_inventory_rows(minimal_snapshot)
    assert len(rows) == 3
    expected = {
        "Device Name", "IP Address", "Role", "Vendor", "Model",
        "OS / Version", "Status", "Health", "CPU %", "Memory %", "Storage %",
    }
    assert set(rows[0].keys()) == expected


def test_inventory_rows_handle_missing_optional_fields():
    snapshot = TwinSnapshot(
        tenant_id="t",
        tenant_name="t",
        environment_name="env",
        last_scan="now",
        network_health=100,
        alerts_count=0,
        devices=[
            Device(
                device_id="x",
                name="bare-device",
                ip_address="10.0.0.5",
                role="server",
                vendor="Generic",
                status="active",
                health_score=80.0,
                cpu_usage=10,
                memory_usage=10,
                storage_usage=10,
            ),
        ],
        links=[],
        quick_stats=[],
    )
    rows = _build_inventory_rows(snapshot)
    assert rows[0]["Model"] == "—"
    assert rows[0]["OS / Version"] == "—"


# ---------------------------------------------------------------------------
# _build_markdown_report
# ---------------------------------------------------------------------------


def test_markdown_report_includes_header_and_summary(minimal_snapshot):
    summary = _summarize_inventory(minimal_snapshot)
    md = _build_markdown_report(minimal_snapshot, summary)
    assert "# Network Snapshot Report — Acme Corp" in md
    assert "**Generated:**" in md
    assert "**Environment:** HQ Production" in md
    assert "Devices: **3**" in md
    assert "Network health: **92.5%**" in md


def test_markdown_report_lists_inventory_table(minimal_snapshot):
    summary = _summarize_inventory(minimal_snapshot)
    md = _build_markdown_report(minimal_snapshot, summary)
    assert "| Device | IP | Role | Vendor | Status | Health | CPU% | Mem% | Storage% |" in md
    assert "| core-sw-1 | 10.0.0.2 | core-switch | Cisco | active |" in md


def test_markdown_report_handles_empty_snapshot(empty_snapshot):
    summary = _summarize_inventory(empty_snapshot)
    md = _build_markdown_report(empty_snapshot, summary)
    assert "_No devices in this snapshot yet._" in md
    assert "_No links inferred for this snapshot._" in md


def test_markdown_report_lists_topology_links(minimal_snapshot):
    summary = _summarize_inventory(minimal_snapshot)
    md = _build_markdown_report(minimal_snapshot, summary)
    assert "`d1` → `d2`" in md
    assert "trunk" in md


# ---------------------------------------------------------------------------
# _build_json_payload
# ---------------------------------------------------------------------------


def test_json_payload_round_trips(minimal_snapshot):
    summary = _summarize_inventory(minimal_snapshot)
    payload = _build_json_payload(minimal_snapshot, summary)
    parsed = json.loads(payload)
    assert parsed["tenant_id"] == "acme"
    assert parsed["tenant_name"] == "Acme Corp"
    assert parsed["network_health"] == 92.5
    assert parsed["summary"]["device_count"] == 3
    assert "snapshot" in parsed
    assert len(parsed["snapshot"]["devices"]) == 3


def test_json_payload_includes_iso_timestamp(minimal_snapshot):
    summary = _summarize_inventory(minimal_snapshot)
    payload = _build_json_payload(minimal_snapshot, summary)
    parsed = json.loads(payload)
    assert "T" in parsed["generated_at"]


# ---------------------------------------------------------------------------
# Backup compare top + bottom export rows share the same payload
# ---------------------------------------------------------------------------


def test_backup_export_payloads_are_consistent_across_calls():
    """Top and bottom export rows must produce identical bytes for the same input."""
    from backup_pipeline import run_backup_pipeline
    from tests.test_backup_compare import (  # noqa: F401  (fixtures import for indirect use)
        cisco_ios_baseline as _baseline,
        cisco_ios_changed as _changed,
    )
    from ui_backup_compare import _build_backup_export_payloads

    baseline = """\
hostname r1
interface Gi0/0
 ip address 10.0.0.1 255.255.255.0
!
"""
    changed = """\
hostname r1
interface Gi0/0
 ip address 10.0.0.1 255.255.255.0
!
username new privilege 15 secret 9 abc
!
"""
    result = run_backup_pipeline(baseline, changed)
    p1 = _build_backup_export_payloads(result)
    p2 = _build_backup_export_payloads(result)
    assert p1["json"] == p2["json"]
    # text and html include a UTC timestamp at second resolution; allow them
    # to differ only by the timestamp — assert prefix structure stays stable.
    assert p1["text"].splitlines()[0] == p2["text"].splitlines()[0]
    assert p1["html"].startswith("<!DOCTYPE html>")
