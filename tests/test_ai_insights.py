"""Tests for the AI insights layer.

These tests never hit the real OpenAI API. We monkey-patch the thin
``_call_openai`` wrapper instead.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from ai import insights as ai_insights
from ai.insights import (
    AIFeatureStatus,
    InsightsResult,
    InsightsStream,
    ai_feature_status,
    generate_change_insights,
    stream_change_insights,
    summarize_backup_compare,
    summarize_drift,
    summarize_quick_check,
)


# ---------------------------------------------------------------------------
# ai_feature_status
# ---------------------------------------------------------------------------


def test_status_disabled_when_master_switch_off(monkeypatch):
    monkeypatch.setenv("VISINET_AI_ENABLED", "false")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    status = ai_feature_status()
    assert isinstance(status, AIFeatureStatus)
    assert status.enabled is False
    assert "VISINET_AI_ENABLED" in status.reason


def test_status_disabled_when_no_key(monkeypatch):
    monkeypatch.setenv("VISINET_AI_ENABLED", "true")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(ai_insights, "_has_openai_sdk", lambda: True)
    status = ai_feature_status()
    assert status.enabled is False
    assert status.has_key is False
    assert "OPENAI_API_KEY" in status.reason


def test_status_disabled_when_sdk_missing(monkeypatch):
    monkeypatch.setenv("VISINET_AI_ENABLED", "true")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setattr(ai_insights, "_has_openai_sdk", lambda: False)
    status = ai_feature_status()
    assert status.enabled is False
    assert status.sdk_installed is False
    assert "openai" in status.reason.lower()


def test_status_enabled_when_all_present(monkeypatch):
    monkeypatch.setenv("VISINET_AI_ENABLED", "true")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("OPENAI_MODEL", "gpt-4o-mini")
    monkeypatch.setattr(ai_insights, "_has_openai_sdk", lambda: True)
    status = ai_feature_status()
    assert status.enabled is True
    assert status.model == "gpt-4o-mini"


# ---------------------------------------------------------------------------
# summarize_backup_compare
# ---------------------------------------------------------------------------


def _fake_backup(vendor="cisco_ios", hostname="fw-edge-01", version="15.6"):
    return SimpleNamespace(vendor=vendor, hostname=hostname, version=version)


def _fake_backup_result():
    return {
        "baseline_backup": _fake_backup(hostname="fw-edge-01"),
        "changed_backup": _fake_backup(hostname="fw-edge-01", version="15.7"),
        "decision": {
            "decision": "Review Before Rollout",
            "level": "Medium",
            "summary": "Two new exposed services and one SSH config change.",
        },
        "severity_counts": {"High": 1, "Medium": 2, "Low": 1, "Info": 0},
        "diff": {
            "summary": {
                "added": {"acls": 2, "nat_rules": 1},
                "removed": {"acls": 0, "nat_rules": 0},
                "modified": {"interfaces": 1},
                "service_flag_changes": 1,
                "metadata_changes": 1,
            },
            "sections": {},
        },
        "findings": [
            {
                "severity": "High",
                "category": "exposure",
                "title": "New public SSH exposure",
                "details": "Port 22 now reachable from any source via ACL 100 line 30.",
                "recommendation": "Restrict source to management subnet.",
            },
            {
                "severity": "Medium",
                "category": "service",
                "title": "SNMP community 'public' enabled",
                "details": "Default SNMP community detected on new ACL.",
                "recommendation": "Replace with random community or disable v1/v2c.",
            },
        ],
    }


def test_summarize_backup_compare_shape():
    payload = summarize_backup_compare(_fake_backup_result())
    assert payload["kind"] == "backup_compare"
    assert payload["vendor"] == "cisco_ios"
    assert payload["hostnames"] == {"baseline": "fw-edge-01", "changed": "fw-edge-01"}
    assert payload["versions"]["changed"] == "15.7"
    assert payload["decision"]["level"] == "Medium"
    assert payload["severity_counts"]["High"] == 1
    assert payload["section_counts"] == {
        "acls": {"added": 2, "removed": 0, "modified": 0},
        "nat_rules": {"added": 1, "removed": 0, "modified": 0},
        "interfaces": {"added": 0, "removed": 0, "modified": 1},
    }
    assert payload["service_flag_changes"] == 1
    titles = [f["title"] for f in payload["findings"]]
    assert "New public SSH exposure" in titles
    assert payload["findings_truncated"] == 0


def test_summarize_backup_compare_truncates_findings():
    result = _fake_backup_result()
    result["findings"] = [
        {"severity": "Low", "title": f"f{i}", "details": "x"} for i in range(50)
    ]
    payload = summarize_backup_compare(result)
    assert len(payload["findings"]) == ai_insights.MAX_FINDINGS_IN_PROMPT
    assert payload["findings_truncated"] == 50 - ai_insights.MAX_FINDINGS_IN_PROMPT


def test_summarize_backup_compare_omits_raw_config(high_risk_diff):
    """Sanity check: nothing in the backup payload contains raw rule text."""
    # high_risk_diff is a rule-shaped dict, but the principle is the same:
    # we want to confirm we never serialize raw `before` / `after` rule bodies
    # in the *backup* payload either, even if a caller passes them.
    result = _fake_backup_result()
    result["diff"]["sections"] = {"acls": {"modified": high_risk_diff["modified"]}}
    payload = summarize_backup_compare(result)
    import json

    serialized = json.dumps(payload)
    assert "before" not in serialized
    assert "after" not in serialized


# ---------------------------------------------------------------------------
# summarize_quick_check
# ---------------------------------------------------------------------------


def test_summarize_quick_check_shape(high_risk_diff, high_risk_findings, high_risk_blast):
    state = {
        "diff_result": high_risk_diff,
        "risk_findings": high_risk_findings,
        "blast_radius_findings": high_risk_blast,
        "recommendations": [{"priority": "High", "title": "Roll back rule 100_4"}],
        "dashboard_summary": {
            "overall_risk": "High",
            "score": 87,
            "added_count": 1,
            "removed_count": 0,
            "modified_count": 2,
            "high_count": 3,
            "affected_assets": 3,
        },
        "rollout_decision": {"decision": "Block", "summary": "RDP + SSH exposure"},
        "decision_drivers": ["RDP exposure", "SSH exposure", "Broad IP allow"],
        "highest_concern": "SSH exposure on 192.168.1.60",
        "detected_format": "cisco_ios",
        "protocol_summary": "tcp/udp",
    }
    payload = summarize_quick_check(state)
    assert payload["kind"] == "quick_check"
    assert payload["summary"]["overall_risk"] == "High"
    assert payload["decision"]["decision"] == "Block"
    assert len(payload["findings"]) == 3
    assert payload["modified_sample"][0]["rule_id"] == "100_1"
    assert payload["highest_concern"] == "SSH exposure on 192.168.1.60"


# ---------------------------------------------------------------------------
# generate_change_insights
# ---------------------------------------------------------------------------


def test_generate_returns_disabled_when_no_key(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(ai_insights, "_has_openai_sdk", lambda: True)
    payload = {"kind": "backup_compare", "findings": []}
    result = generate_change_insights(payload, kind="backup_compare")
    assert isinstance(result, InsightsResult)
    assert result.ok is False
    assert "OPENAI_API_KEY" in result.error
    assert result.payload_preview == payload


def test_generate_unknown_kind_is_rejected():
    result = generate_change_insights({}, kind="bogus")
    assert result.ok is False
    assert "Unknown insight kind" in result.error


def test_generate_happy_path(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("VISINET_AI_ENABLED", "true")
    monkeypatch.setattr(ai_insights, "_has_openai_sdk", lambda: True)

    captured = {}

    def fake_call(messages, model):
        captured["messages"] = messages
        captured["model"] = model
        return {
            "markdown": "## TL;DR\nLooks risky.",
            "prompt_tokens": 120,
            "completion_tokens": 80,
            "total_tokens": 200,
        }

    monkeypatch.setattr(ai_insights, "_call_openai", fake_call)

    payload = summarize_backup_compare(_fake_backup_result())
    result = generate_change_insights(payload, kind="backup_compare", model="gpt-4o-mini")

    assert result.ok is True
    assert result.markdown.startswith("## TL;DR")
    assert result.model == "gpt-4o-mini"
    assert result.total_tokens == 200
    assert captured["model"] == "gpt-4o-mini"
    assert captured["messages"][0]["role"] == "system"
    assert "VisiNet" in captured["messages"][0]["content"]
    # User message must carry the JSON payload, not raw config text.
    user_content = captured["messages"][1]["content"]
    assert "```json" in user_content
    assert "backup_compare" in user_content


def test_generate_wraps_api_errors(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("VISINET_AI_ENABLED", "true")
    monkeypatch.setattr(ai_insights, "_has_openai_sdk", lambda: True)

    def boom(messages, model):
        raise RuntimeError("rate limited")

    monkeypatch.setattr(ai_insights, "_call_openai", boom)

    result = generate_change_insights({"kind": "quick_check"}, kind="quick_check")
    assert result.ok is False
    assert "rate limited" in result.error
    assert "RuntimeError" in result.error


def test_generate_quick_check_uses_quick_prompt(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("VISINET_AI_ENABLED", "true")
    monkeypatch.setattr(ai_insights, "_has_openai_sdk", lambda: True)

    captured = {}

    def fake_call(messages, model):
        captured["messages"] = messages
        return {"markdown": "ok"}

    monkeypatch.setattr(ai_insights, "_call_openai", fake_call)

    generate_change_insights({"kind": "quick_check"}, kind="quick_check")
    system_msg = captured["messages"][0]["content"]
    assert "quick-rule-check" in system_msg


@pytest.fixture
def high_risk_diff_full(high_risk_diff):
    return high_risk_diff


# ---------------------------------------------------------------------------
# summarize_drift
# ---------------------------------------------------------------------------


def _fake_device(name="edge-fw-01", role="firewall", vendor="Cisco", ip="10.0.0.1"):
    return SimpleNamespace(
        name=name,
        role=role,
        vendor=vendor,
        ip_address=ip,
        device_id="dev-1",
    )


def _drift_diff_with_changes():
    return {
        "has_previous": True,
        "hostname_changed": True,
        "previous_hostname": "fw-old",
        "current_hostname": "fw-new",
        "os_changed": False,
        "interfaces_added": [{"interface": "Gi0/3", "ip": "10.0.0.5/24"}],
        "interfaces_removed": [],
        "interfaces_changed": [{"interface": "Gi0/1"}, {"interface": "Gi0/2"}],
        "routes_added": [
            {"prefix": "10.0.10.0/24", "next_hop": "10.0.0.254"},
            {"prefix": "10.0.20.0/24", "next_hop": "10.0.0.254"},
        ],
        "routes_removed": [],
        "services_added": [{"port": "8443", "proto": "tcp"}],
        "services_removed": [{"port": "23", "proto": "tcp"}],
    }


def _drift_change_summary():
    return {
        "severity": "high",
        "score": 47,
        "summary": "High-impact state change detected.",
        "highlights": [
            "Hostname changed: fw-old → fw-new",
            "1 interface(s) added",
            "2 interface(s) changed",
        ],
        "change_count": 7,
    }


def _drift_findings():
    return [
        {
            "title": "Hostname changed",
            "severity": "medium",
            "impact": "Monitoring keyed on hostname may break.",
            "recommendation": "Confirm intent and update CMDB.",
        },
        {
            "title": "New listening service on 8443/tcp",
            "severity": "high",
            "impact": "New TCP listener may be unauthorized.",
            "recommendation": "Verify owner and add monitoring.",
        },
    ]


def test_summarize_drift_shape():
    device = _fake_device()
    payload = summarize_drift(
        device,
        _drift_diff_with_changes(),
        _drift_change_summary(),
        _drift_findings(),
        baseline_kind="previous_snapshot",
    )
    assert payload["kind"] == "drift"
    assert payload["baseline_kind"] == "previous_snapshot"
    assert payload["device"]["name"] == "edge-fw-01"
    assert payload["device"]["vendor"] == "Cisco"
    assert payload["has_previous"] is True
    assert payload["hostname_changed"] is True
    assert payload["os_changed"] is False
    assert payload["interface_changes"]["added"] == ["Gi0/3"]
    assert payload["interface_changes"]["changed"] == ["Gi0/1", "Gi0/2"]
    assert payload["route_changes"]["added_count"] == 2
    assert payload["service_changes"]["removed_count"] == 1
    titles = [f["title"] for f in payload["findings"]]
    assert "Hostname changed" in titles
    assert "New listening service on 8443/tcp" in titles
    # Drift findings carry "impact" — make sure _coerce_finding kept it.
    assert any(f.get("impact") for f in payload["findings"])


def test_summarize_drift_no_previous_baseline():
    payload = summarize_drift(
        _fake_device(),
        {"has_previous": False},
        {"severity": "info", "score": 0, "summary": "No previous baseline.", "highlights": []},
        [{"title": "No historical baseline for comparison", "severity": "info"}],
    )
    assert payload["has_previous"] is False
    assert payload["change_summary"]["score"] == 0
    assert payload["interface_changes"]["added"] == []


def test_summarize_drift_truncates_findings():
    findings = [{"title": f"f{i}", "severity": "low"} for i in range(40)]
    payload = summarize_drift(
        _fake_device(),
        _drift_diff_with_changes(),
        _drift_change_summary(),
        findings,
    )
    assert len(payload["findings"]) == ai_insights.MAX_FINDINGS_IN_PROMPT
    assert payload["findings_truncated"] == 40 - ai_insights.MAX_FINDINGS_IN_PROMPT


def test_generate_drift_uses_drift_prompt(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("VISINET_AI_ENABLED", "true")
    monkeypatch.setattr(ai_insights, "_has_openai_sdk", lambda: True)

    captured = {}

    def fake_call(messages, model):
        captured["messages"] = messages
        return {"markdown": "## drift\nok"}

    monkeypatch.setattr(ai_insights, "_call_openai", fake_call)

    generate_change_insights({"kind": "drift"}, kind="drift")
    system_msg = captured["messages"][0]["content"]
    assert "drift-review" in system_msg
    assert "has_previous" in system_msg  # explicit instruction in the prompt


def test_generate_rejects_drift_when_disabled(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(ai_insights, "_has_openai_sdk", lambda: True)
    result = generate_change_insights({"kind": "drift"}, kind="drift")
    assert result.ok is False
    assert "OPENAI_API_KEY" in result.error


# ---------------------------------------------------------------------------
# Streaming
# ---------------------------------------------------------------------------


def _fake_stream_chunks(text_pieces, usage=None):
    """Build SimpleNamespace chunks that mimic OpenAI's streaming shape."""
    chunks = []
    for piece in text_pieces:
        chunks.append(
            SimpleNamespace(
                choices=[SimpleNamespace(delta=SimpleNamespace(content=piece))],
                usage=None,
            )
        )
    # Final usage-only chunk (matches stream_options={"include_usage": True}).
    if usage is not None:
        chunks.append(
            SimpleNamespace(
                choices=[],
                usage=SimpleNamespace(**usage),
            )
        )
    return chunks


def test_stream_disabled_returns_handle_with_error(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(ai_insights, "_has_openai_sdk", lambda: True)
    stream = stream_change_insights({"kind": "drift"}, kind="drift")
    assert isinstance(stream, InsightsStream)
    assert stream.error and "OPENAI_API_KEY" in stream.error
    # Consuming the iterator should yield nothing and then surface the error.
    chunks = list(stream.text_chunks())
    assert chunks == []
    result = stream.result()
    assert result.ok is False
    assert "OPENAI_API_KEY" in result.error


def test_stream_rejects_unknown_kind():
    stream = stream_change_insights({}, kind="bogus")
    assert stream.error
    chunks = list(stream.text_chunks())
    assert chunks == []
    assert stream.result().ok is False


def test_stream_happy_path(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("VISINET_AI_ENABLED", "true")
    monkeypatch.setattr(ai_insights, "_has_openai_sdk", lambda: True)

    captured = {}

    def fake_open_stream(model, messages):
        captured["model"] = model
        captured["messages"] = messages
        return iter(
            _fake_stream_chunks(
                ["## TL", ";DR\n", "Looks risky."],
                usage={"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
            )
        )

    monkeypatch.setattr(ai_insights, "_open_stream", fake_open_stream)

    payload = summarize_drift(
        _fake_device(),
        _drift_diff_with_changes(),
        _drift_change_summary(),
        _drift_findings(),
    )
    stream = stream_change_insights(payload, kind="drift", model="gpt-4o-mini")
    chunks = list(stream.text_chunks())
    assert chunks == ["## TL", ";DR\n", "Looks risky."]
    result = stream.result()
    assert result.ok is True
    assert result.markdown == "## TL;DR\nLooks risky."
    assert result.model == "gpt-4o-mini"
    assert result.total_tokens == 150
    assert result.prompt_tokens == 100
    assert result.completion_tokens == 50
    # System prompt for drift should have been used.
    assert "drift-review" in captured["messages"][0]["content"]
    assert captured["model"] == "gpt-4o-mini"


def test_stream_wraps_exceptions(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("VISINET_AI_ENABLED", "true")
    monkeypatch.setattr(ai_insights, "_has_openai_sdk", lambda: True)

    def boom(model, messages):
        raise RuntimeError("network down")

    monkeypatch.setattr(ai_insights, "_open_stream", boom)

    stream = stream_change_insights({"kind": "backup_compare"}, kind="backup_compare")
    chunks = list(stream.text_chunks())
    assert chunks == []
    result = stream.result()
    assert result.ok is False
    assert "network down" in result.error
    assert "RuntimeError" in result.error


def test_stream_skips_empty_deltas(monkeypatch):
    """Mid-stream chunks with no content (e.g. role-only or finish_reason) must be skipped."""
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("VISINET_AI_ENABLED", "true")
    monkeypatch.setattr(ai_insights, "_has_openai_sdk", lambda: True)

    def fake_open_stream(model, messages):
        return iter(
            [
                SimpleNamespace(
                    choices=[SimpleNamespace(delta=SimpleNamespace(content=None))],
                    usage=None,
                ),
                SimpleNamespace(
                    choices=[SimpleNamespace(delta=SimpleNamespace(content="hello"))],
                    usage=None,
                ),
                SimpleNamespace(
                    choices=[SimpleNamespace(delta=SimpleNamespace(content=""))],
                    usage=None,
                ),
            ]
        )

    monkeypatch.setattr(ai_insights, "_open_stream", fake_open_stream)

    stream = stream_change_insights({"kind": "quick_check"}, kind="quick_check")
    assert list(stream.text_chunks()) == ["hello"]
    assert stream.result().markdown == "hello"


def test_stream_result_before_consume_returns_sentinel():
    stream = InsightsStream(payload={}, kind="drift", model="gpt-4o-mini")
    result = stream.result()
    assert result.ok is False
    assert "not been consumed" in result.error
