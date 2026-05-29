"""Unit tests for ticket metrics (no Streamlit runtime)."""

from __future__ import annotations

from ticket_metrics.metrics import (
    build_ticket_metrics,
    summarize_all_tenants,
    _session_config_compare_hint,
)
from twin.models import TenantSettings


def test_config_compare_hint_detects_active_session():
    session = {
        "analysis_ready": True,
        "severity_counts": {"High": 2, "Medium": 1},
        "rollout_decision": {"decision": "Review Before Rollout"},
    }
    hint = _session_config_compare_hint(session)
    assert hint["linked"] is True
    assert hint["high_count"] == 2
    assert "Review" in hint["decision"]


def test_build_ticket_metrics_is_stable_per_tenant():
    first = build_ticket_metrics("acme-corp", "Acme Corporation")
    second = build_ticket_metrics("acme-corp", "Acme Corporation")
    assert first["open_tickets"] == second["open_tickets"]
    assert len(first["tickets"]) == len(second["tickets"])
    assert first["tickets"][0]["Client"] == "Acme Corporation"


def _minimal_settings(tenant_id: str, tenant_name: str) -> TenantSettings:
    return TenantSettings(
        tenant_id=tenant_id,
        tenant_name=tenant_name,
        vmware_url="",
        network_range="10.0.0.0/24",
        scan_interval="Every 15 minutes",
    )


def test_summarize_all_tenants_aggregates():
    settings = {
        "a": _minimal_settings("a", "A"),
        "b": _minimal_settings("b", "B"),
    }
    summary = summarize_all_tenants(settings)
    assert summary["tenant_count"] == 2
    assert summary["open_tickets"] >= 2
    assert len(summary["per_tenant"]) == 2


def test_session_links_extra_pending_approval():
    base = build_ticket_metrics("techstart", "TechStart")
    linked = build_ticket_metrics(
        "techstart",
        "TechStart",
        session={"analysis_ready": True, "severity_counts": {"High": 1}},
    )
    assert linked["pending_approval"] >= base["pending_approval"]
