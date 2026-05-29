"""Smoke tests for the v0.3.0a navigation consolidation.

We don't (and can't) execute Streamlit pages headlessly here — Streamlit
requires its own runtime context. Instead we cover the *non-UI* helpers we
factored out so they can be exercised without `st`:

- The backup compare TXT/HTML/JSON report builders.
- Topology impact rollup: see `tests/test_twin_impact_engine.py`.

This guards against regressions when the UI is reshuffled in future slices.
"""

from __future__ import annotations

import json

from backup_pipeline import run_backup_pipeline
from tests.test_backup_compare import (  # reuse fixtures
    cisco_ios_baseline,
    cisco_ios_changed,
)
from ui_backup_compare import (
    _build_backup_html_report,
    _build_backup_text_report,
)


# ---------------------------------------------------------------------------
# Backup compare export builders
# ---------------------------------------------------------------------------


def test_backup_text_report_contains_decision_and_findings(
    cisco_ios_baseline, cisco_ios_changed
):
    result = run_backup_pipeline(cisco_ios_baseline, cisco_ios_changed)
    report = _build_backup_text_report(result)
    assert "VisiNet Backup Compare Report" in report
    assert "DEPLOY DECISION" in report
    assert "BLOCK" in report or "REVIEW" in report
    assert "RISK FINDINGS" in report
    assert "Cisco IOS / IOS-XE" in report


def test_backup_text_report_lists_severity_counts(
    cisco_ios_baseline, cisco_ios_changed
):
    result = run_backup_pipeline(cisco_ios_baseline, cisco_ios_changed)
    report = _build_backup_text_report(result)
    assert "High" in report and "Medium" in report and "Low" in report and "Info" in report


def test_backup_html_report_wraps_text(cisco_ios_baseline, cisco_ios_changed):
    result = run_backup_pipeline(cisco_ios_baseline, cisco_ios_changed)
    html = _build_backup_html_report(result)
    assert html.startswith("<!DOCTYPE html>")
    assert "<pre>" in html and "</pre>" in html
    assert "VisiNet Backup Compare Report" in html


def test_backup_html_report_escapes_unsafe_chars():
    """Even crafted hostname/version values should not break the HTML."""
    fake_result = {
        "baseline_backup": type(
            "FakeBackup",
            (),
            {"vendor": "cisco_ios", "hostname": "<script>alert(1)</script>"},
        )(),
        "changed_backup": type(
            "FakeBackup",
            (),
            {"vendor": "cisco_ios", "hostname": "edge-r1"},
        )(),
        "decision": {"decision": "Allow", "level": "None", "summary": ""},
        "findings": [],
        "severity_counts": {"High": 0, "Medium": 0, "Low": 0, "Info": 0},
        "diff": {"summary": {"added": {}, "removed": {}, "modified": {}}},
    }
    html = _build_backup_html_report(fake_result)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_backup_export_payload_round_trips(cisco_ios_baseline, cisco_ios_changed):
    result = run_backup_pipeline(cisco_ios_baseline, cisco_ios_changed)
    payload = json.dumps(
        {
            "vendor": result["baseline_backup"].vendor,
            "decision": result["decision"],
            "severity_counts": result["severity_counts"],
            "findings": result["findings"],
        },
        default=str,
    )
    parsed = json.loads(payload)
    assert parsed["vendor"] == "cisco_ios"
    assert parsed["decision"]["decision"] in ("Block", "Review", "Allow")


# ---------------------------------------------------------------------------
# Sanity: app.py imports without side effects beyond Streamlit
# ---------------------------------------------------------------------------


def test_app_module_imports_cleanly():
    import importlib
    import app  # noqa: F401
    importlib.reload(app)
    assert hasattr(app, "main")
    assert hasattr(app, "render_config_compare")
    assert hasattr(app, "render_license_and_account")
    assert not hasattr(app, "render_dashboard"), "render_dashboard should have been removed"
    assert not hasattr(app, "render_risk_findings"), "render_risk_findings should have been removed"
    assert not hasattr(app, "render_blast_radius"), "render_blast_radius should have been removed"
    assert not hasattr(app, "render_reports"), "render_reports should have been removed"
