"""OpenAI-backed change-insight generator for VisiNet.

Design goals:
    1. Never leak raw configuration text to the model. Only the structured
       diff summary, risk findings, decision, and counts are sent.
    2. Hard-fail safely. When the API key is missing or the SDK is not
       installed, callers get a structured "disabled" status instead of an
       exception, so the UI can render a graceful hint.
    3. Cheap by default. Uses ``gpt-4o-mini`` unless the operator overrides
       via ``OPENAI_MODEL``. The prompt is a compact JSON payload, not raw
       config dumps.
    4. Deterministic surface area. Callers see a small public API:
       :func:`ai_feature_status`, :func:`summarize_backup_compare`,
       :func:`summarize_quick_check`, :func:`generate_change_insights`.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional

DEFAULT_MODEL = "gpt-4o-mini"
DEFAULT_TIMEOUT_SECONDS = 30
MAX_FINDINGS_IN_PROMPT = 25
MAX_MODIFIED_SAMPLES = 8

_BACKUP_SYSTEM_PROMPT = (
    "You are VisiNet's AI change-review assistant for MSP network engineers. "
    "You receive a structured summary of a firewall / router backup-compare run "
    "(vendor, decision, severity counts, per-section change counts, and risk "
    "findings). You never receive raw configuration text. "
    "Write a concise, technician-focused briefing in Markdown with these sections:\n"
    "1. **TL;DR** — one-paragraph executive verdict that mirrors the deploy decision.\n"
    "2. **What changed** — 3-6 bullets grouped by section (interfaces, ACLs, NAT, VPN, etc.).\n"
    "3. **Why it matters** — the 3 most material risks in plain English, citing the finding title.\n"
    "4. **Verify before rollout** — actionable checklist (5-8 bullets) tied to the actual findings.\n"
    "Do not invent findings that aren't in the payload. If the payload is empty, say so."
)

_QUICK_SYSTEM_PROMPT = (
    "You are VisiNet's AI change-review assistant for MSP network engineers. "
    "You receive a structured summary of a quick-rule-check run (added / removed / "
    "modified rule counts, severity-tagged risk findings, recommendations, and the "
    "rollout decision). You never receive raw configuration text. "
    "Write a concise, technician-focused briefing in Markdown with these sections:\n"
    "1. **TL;DR** — one paragraph mirroring the rollout decision.\n"
    "2. **Rule changes that matter** — 3-5 bullets highlighting the highest-risk rules.\n"
    "3. **Suggested checks** — 4-6 bullets the on-call engineer should do before approval.\n"
    "Do not invent findings that aren't in the payload."
)

_DRIFT_SYSTEM_PROMPT = (
    "You are VisiNet's AI drift-review assistant for MSP network engineers. "
    "You receive a structured per-device drift summary (device name / role / "
    "vendor, hostname & OS change flags, interface add/remove/change lists, "
    "route deltas, listening service deltas, severity-tagged risk findings, "
    "and a deterministic change score). You never receive raw configuration text. "
    "Write a concise drift briefing in Markdown with these sections:\n"
    "1. **TL;DR** — one paragraph stating overall severity and the biggest risk; "
    "if `has_previous` is false, say there's no comparison baseline and stop.\n"
    "2. **What drifted** — 3-6 bullets grouped by category (hostname, OS, "
    "interfaces, routes, services).\n"
    "3. **Why it matters** — the 2-3 most material risks in plain English.\n"
    "4. **Verify before approve / reject** — 4-6 actionable checks the engineer "
    "should run before promoting or rejecting this drift.\n"
    "Do not invent findings that aren't in the payload."
)

_SYSTEM_PROMPTS: Dict[str, str] = {
    "backup_compare": _BACKUP_SYSTEM_PROMPT,
    "quick_check": _QUICK_SYSTEM_PROMPT,
    "drift": _DRIFT_SYSTEM_PROMPT,
}

VALID_KINDS = frozenset(_SYSTEM_PROMPTS.keys())


@dataclass(frozen=True)
class AIFeatureStatus:
    """Snapshot of whether the AI feature is currently usable."""

    enabled: bool
    reason: str
    model: str
    has_key: bool
    sdk_installed: bool


@dataclass
class InsightsResult:
    """Result of a single AI call."""

    ok: bool
    markdown: str = ""
    model: str = ""
    error: str = ""
    prompt_tokens: Optional[int] = None
    completion_tokens: Optional[int] = None
    total_tokens: Optional[int] = None
    payload_preview: Dict[str, Any] = field(default_factory=dict)


def _master_switch_enabled() -> bool:
    raw = os.getenv("VISINET_AI_ENABLED", "true").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def _resolve_model() -> str:
    return (os.getenv("OPENAI_MODEL") or DEFAULT_MODEL).strip() or DEFAULT_MODEL


def _has_openai_sdk() -> bool:
    try:
        import openai  # noqa: F401
        return True
    except Exception:
        return False


def ai_feature_status() -> AIFeatureStatus:
    """Inspect environment + dependencies and report whether the AI feature is usable."""
    model = _resolve_model()
    has_key = bool((os.getenv("OPENAI_API_KEY") or "").strip())
    sdk = _has_openai_sdk()
    if not _master_switch_enabled():
        return AIFeatureStatus(
            enabled=False,
            reason="AI insights are disabled via VISINET_AI_ENABLED=false.",
            model=model,
            has_key=has_key,
            sdk_installed=sdk,
        )
    if not sdk:
        return AIFeatureStatus(
            enabled=False,
            reason=(
                "The `openai` Python package is not installed. "
                "Install it with `pip install openai>=1.40.0` (already pinned in requirements.txt)."
            ),
            model=model,
            has_key=has_key,
            sdk_installed=False,
        )
    if not has_key:
        return AIFeatureStatus(
            enabled=False,
            reason=(
                "`OPENAI_API_KEY` is not set. Add it to your `.env` (see `.env.example`) "
                "and restart Streamlit."
            ),
            model=model,
            has_key=False,
            sdk_installed=True,
        )
    return AIFeatureStatus(
        enabled=True,
        reason="Ready.",
        model=model,
        has_key=True,
        sdk_installed=True,
    )


def _coerce_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Strip a finding down to the fields useful for narrative generation.

    Covers both Config Compare findings (severity / category / title / details
    / recommendation / why_it_matters / rule_id) and Digital Twin drift
    findings (title / severity / impact / recommendation).
    """
    if not isinstance(finding, dict):
        return {"title": str(finding)}
    keep = (
        "severity",
        "category",
        "title",
        "issue",
        "details",
        "recommendation",
        "why_it_matters",
        "finding_code",
        "rule_id",
        "impact",
    )
    return {k: finding[k] for k in keep if k in finding and finding[k] not in (None, "")}


def _list_names(items: List[Any]) -> List[str]:
    """Flatten interface-or-dict lists down to display names for the prompt."""
    out: List[str] = []
    for item in items or []:
        if isinstance(item, dict):
            out.append(item.get("interface") or item.get("name") or str(item))
        else:
            out.append(str(item))
    return out


def _section_counts(diff_summary: Dict[str, Any]) -> Dict[str, Dict[str, int]]:
    """Roll up per-section add/remove/modify counts."""
    sections: Dict[str, Dict[str, int]] = {}
    added = diff_summary.get("added") or {}
    removed = diff_summary.get("removed") or {}
    modified = diff_summary.get("modified") or {}
    all_keys = set(added.keys()) | set(removed.keys()) | set(modified.keys())
    for key in sorted(all_keys):
        a, r, m = int(added.get(key, 0)), int(removed.get(key, 0)), int(modified.get(key, 0))
        if a + r + m == 0:
            continue
        sections[key] = {"added": a, "removed": r, "modified": m}
    return sections


def summarize_backup_compare(result: Dict[str, Any]) -> Dict[str, Any]:
    """Compact JSON payload for the AI from a ``run_backup_pipeline`` result.

    No raw config text or device-identifying free text beyond hostnames /
    vendor / version is included. Findings are truncated to keep the prompt
    tight.
    """
    if not isinstance(result, dict):
        return {"kind": "backup_compare", "empty": True}

    baseline = result.get("baseline_backup")
    changed = result.get("changed_backup")
    diff = result.get("diff", {}) or {}
    summary = diff.get("summary", {}) or {}
    decision = result.get("decision", {}) or {}
    findings = result.get("findings", []) or []
    severity_counts = result.get("severity_counts", {}) or {}

    payload: Dict[str, Any] = {
        "kind": "backup_compare",
        "vendor": getattr(baseline, "vendor", None) or getattr(changed, "vendor", None),
        "hostnames": {
            "baseline": getattr(baseline, "hostname", None),
            "changed": getattr(changed, "hostname", None),
        },
        "versions": {
            "baseline": getattr(baseline, "version", None),
            "changed": getattr(changed, "version", None),
        },
        "decision": {
            "decision": decision.get("decision"),
            "level": decision.get("level"),
            "summary": decision.get("summary"),
        },
        "severity_counts": severity_counts,
        "section_counts": _section_counts(summary),
        "service_flag_changes": summary.get("service_flag_changes", 0),
        "metadata_changes": summary.get("metadata_changes", 0),
        "findings": [_coerce_finding(f) for f in findings[:MAX_FINDINGS_IN_PROMPT]],
        "findings_truncated": max(0, len(findings) - MAX_FINDINGS_IN_PROMPT),
    }
    return payload


def _quick_modified_sample(modified: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    sample: List[Dict[str, Any]] = []
    for item in modified[:MAX_MODIFIED_SAMPLES]:
        if not isinstance(item, dict):
            continue
        sample.append(
            {
                "rule_id": item.get("rule_id"),
                "change_reason": item.get("change_reason"),
                "change_category": item.get("change_category"),
                "change_flags": item.get("change_flags", []),
            }
        )
    return sample


def summarize_quick_check(state: Dict[str, Any]) -> Dict[str, Any]:
    """Compact JSON payload for the AI from the quick-rule-check session state."""
    if not isinstance(state, dict):
        return {"kind": "quick_check", "empty": True}

    diff_result = state.get("diff_result", {}) or {}
    summary = state.get("dashboard_summary", {}) or {}
    findings = state.get("risk_findings", []) or []
    blast = state.get("blast_radius_findings", []) or []
    recommendations = state.get("recommendations", []) or []
    decision = state.get("rollout_decision", {}) or {}

    return {
        "kind": "quick_check",
        "detected_format": state.get("detected_format"),
        "protocol_summary": state.get("protocol_summary"),
        "summary": {
            "overall_risk": summary.get("overall_risk"),
            "score": summary.get("score"),
            "added_count": summary.get("added_count", len(diff_result.get("added", []))),
            "removed_count": summary.get("removed_count", len(diff_result.get("removed", []))),
            "modified_count": summary.get("modified_count", len(diff_result.get("modified", []))),
            "high_count": summary.get("high_count", 0),
            "affected_assets": summary.get("affected_assets", 0),
        },
        "decision": {
            "decision": decision.get("decision"),
            "summary": decision.get("summary"),
            "drivers": state.get("decision_drivers", []),
        },
        "findings": [_coerce_finding(f) for f in findings[:MAX_FINDINGS_IN_PROMPT]],
        "blast_radius": [_coerce_finding(b) for b in blast[:MAX_FINDINGS_IN_PROMPT]],
        "recommendations": [_coerce_finding(r) for r in recommendations[:MAX_FINDINGS_IN_PROMPT]],
        "modified_sample": _quick_modified_sample(diff_result.get("modified", [])),
        "highest_concern": state.get("highest_concern"),
    }


def summarize_drift(
    device: Any,
    diff: Dict[str, Any],
    change_summary: Dict[str, Any],
    findings: List[Dict[str, Any]],
    *,
    baseline_kind: str = "approved_baseline",
) -> Dict[str, Any]:
    """Compact JSON payload for the AI from Digital Twin per-device drift.

    Args:
        device: a twin device object with name / role / vendor / ip_address
            attributes.
        diff: output of :func:`twin.diff_engine.diff_structured_state`.
        change_summary: output of
            :func:`twin.change_tracker.summarize_state_change`.
        findings: output of
            :func:`twin.risk_finder.build_state_risk_findings`.
        baseline_kind: free-form label so the prompt knows whether the
            comparison is vs the previous snapshot, the approved baseline,
            or a historical baseline.
    """
    diff = diff or {}
    change_summary = change_summary or {}
    findings = findings or []

    payload = {
        "kind": "drift",
        "baseline_kind": baseline_kind,
        "device": {
            "name": getattr(device, "name", None),
            "role": getattr(device, "role", None),
            "vendor": getattr(device, "vendor", None),
            "ip_address": getattr(device, "ip_address", None),
        },
        "has_previous": bool(diff.get("has_previous", True)),
        "change_summary": {
            "severity": change_summary.get("severity"),
            "score": change_summary.get("score"),
            "summary": change_summary.get("summary"),
            "highlights": list(change_summary.get("highlights", []))[:25],
            "change_count": change_summary.get("change_count", 0),
        },
        "hostname_changed": bool(diff.get("hostname_changed", False)),
        "os_changed": bool(diff.get("os_changed", False)),
        "interface_changes": {
            "added": _list_names(diff.get("interfaces_added", []))[:25],
            "removed": _list_names(diff.get("interfaces_removed", []))[:25],
            "changed": _list_names(diff.get("interfaces_changed", []))[:25],
        },
        "route_changes": {
            "added_count": len(diff.get("routes_added", []) or []),
            "removed_count": len(diff.get("routes_removed", []) or []),
            "added_sample": (diff.get("routes_added", []) or [])[:10],
            "removed_sample": (diff.get("routes_removed", []) or [])[:10],
        },
        "service_changes": {
            "added_count": len(diff.get("services_added", []) or []),
            "removed_count": len(diff.get("services_removed", []) or []),
            "added_sample": (diff.get("services_added", []) or [])[:10],
            "removed_sample": (diff.get("services_removed", []) or [])[:10],
        },
        "findings": [_coerce_finding(f) for f in findings[:MAX_FINDINGS_IN_PROMPT]],
        "findings_truncated": max(0, len(findings) - MAX_FINDINGS_IN_PROMPT),
    }
    return payload


def _build_messages(payload: Dict[str, Any], kind: str) -> List[Dict[str, str]]:
    system = _SYSTEM_PROMPTS.get(kind, _BACKUP_SYSTEM_PROMPT)
    user = (
        "Here is the VisiNet change summary as JSON. Produce the briefing as instructed.\n\n"
        "```json\n" + json.dumps(payload, indent=2, default=str) + "\n```"
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def _call_openai(messages: List[Dict[str, str]], model: str) -> Dict[str, Any]:
    """Thin wrapper around the OpenAI Chat Completions API.

    Returns a dict with ``markdown`` and optional usage counters. Raises on
    network / API errors so the caller can wrap into an :class:`InsightsResult`.
    """
    from openai import OpenAI  # local import so the module imports cleanly without the SDK

    client = OpenAI(timeout=DEFAULT_TIMEOUT_SECONDS)
    response = client.chat.completions.create(
        model=model,
        messages=messages,
        temperature=0.2,
    )
    choice = response.choices[0]
    text = (choice.message.content or "").strip()
    usage = getattr(response, "usage", None)
    out: Dict[str, Any] = {"markdown": text}
    if usage is not None:
        out["prompt_tokens"] = getattr(usage, "prompt_tokens", None)
        out["completion_tokens"] = getattr(usage, "completion_tokens", None)
        out["total_tokens"] = getattr(usage, "total_tokens", None)
    return out


def generate_change_insights(
    payload: Dict[str, Any],
    *,
    kind: str = "backup_compare",
    model: Optional[str] = None,
) -> InsightsResult:
    """Generate a Markdown change-narrative from a structured VisiNet summary.

    Args:
        payload: JSON-serializable dict from :func:`summarize_backup_compare`
            or :func:`summarize_quick_check`.
        kind: ``"backup_compare"`` (default) or ``"quick_check"`` — selects
            the system prompt.
        model: Override the model. Defaults to ``OPENAI_MODEL`` or ``gpt-4o-mini``.

    Returns:
        An :class:`InsightsResult` — ``ok=False`` with a friendly ``error``
        message if the feature is disabled, the SDK is missing, or the API
        call fails. ``ok=True`` with ``markdown`` populated on success.
    """
    if kind not in VALID_KINDS:
        return InsightsResult(ok=False, error=f"Unknown insight kind: {kind!r}")

    status = ai_feature_status()
    if not status.enabled:
        return InsightsResult(
            ok=False,
            error=status.reason,
            model=status.model,
            payload_preview=payload,
        )

    resolved_model = (model or status.model).strip() or DEFAULT_MODEL
    messages = _build_messages(payload, kind=kind)

    try:
        out = _call_openai(messages, model=resolved_model)
    except Exception as exc:  # network / auth / rate-limit / etc.
        return InsightsResult(
            ok=False,
            error=f"OpenAI call failed: {type(exc).__name__}: {exc}",
            model=resolved_model,
            payload_preview=payload,
        )

    return InsightsResult(
        ok=True,
        markdown=out.get("markdown", ""),
        model=resolved_model,
        prompt_tokens=out.get("prompt_tokens"),
        completion_tokens=out.get("completion_tokens"),
        total_tokens=out.get("total_tokens"),
        payload_preview=payload,
    )


# ---------------------------------------------------------------------------
# Streaming variant
# ---------------------------------------------------------------------------


def _open_stream(model: str, messages: List[Dict[str, str]]) -> Iterator[Any]:
    """Open a streaming chat completion. Factored out so tests can monkey-patch.

    Returns an iterator of ``ChatCompletionChunk``-shaped objects with
    ``.choices[0].delta.content`` (str-or-None) and an optional final ``.usage``
    chunk when ``stream_options={"include_usage": True}`` is honoured.
    """
    from openai import OpenAI  # local import so the module imports cleanly without the SDK

    client = OpenAI(timeout=DEFAULT_TIMEOUT_SECONDS)
    return client.chat.completions.create(
        model=model,
        messages=messages,
        temperature=0.2,
        stream=True,
        stream_options={"include_usage": True},
    )


@dataclass
class InsightsStream:
    """Streaming handle for an AI insight.

    Typical usage::

        stream = stream_change_insights(payload, kind="drift")
        for chunk in stream.text_chunks():
            ui.write(chunk)
        final = stream.result()  # InsightsResult with markdown + tokens

    If the feature is disabled or the SDK errors out, ``text_chunks`` yields
    nothing and ``result()`` returns an ``InsightsResult(ok=False, error=...)``.
    """

    payload: Dict[str, Any]
    kind: str
    model: str
    error: str = ""
    _result: Optional[InsightsResult] = field(default=None, repr=False)

    def text_chunks(self) -> Iterator[str]:
        """Yield markdown deltas from the model.

        After the iterator is exhausted, call :meth:`result` to get the final
        :class:`InsightsResult` (with accumulated markdown and token usage).
        """
        if self.error:
            self._result = InsightsResult(
                ok=False,
                error=self.error,
                model=self.model,
                payload_preview=self.payload,
            )
            return

        messages = _build_messages(self.payload, kind=self.kind)
        accumulated: List[str] = []
        usage: Dict[str, Optional[int]] = {}

        try:
            stream = _open_stream(self.model, messages)
            for chunk in stream:
                chunk_usage = getattr(chunk, "usage", None)
                if chunk_usage is not None:
                    usage = {
                        "prompt_tokens": getattr(chunk_usage, "prompt_tokens", None),
                        "completion_tokens": getattr(chunk_usage, "completion_tokens", None),
                        "total_tokens": getattr(chunk_usage, "total_tokens", None),
                    }
                choices = getattr(chunk, "choices", None) or []
                if not choices:
                    continue
                delta = getattr(choices[0], "delta", None)
                if delta is None:
                    continue
                text = getattr(delta, "content", None) or ""
                if text:
                    accumulated.append(text)
                    yield text
        except Exception as exc:
            self._result = InsightsResult(
                ok=False,
                error=f"OpenAI stream failed: {type(exc).__name__}: {exc}",
                model=self.model,
                payload_preview=self.payload,
            )
            return

        self._result = InsightsResult(
            ok=True,
            markdown="".join(accumulated),
            model=self.model,
            prompt_tokens=usage.get("prompt_tokens"),
            completion_tokens=usage.get("completion_tokens"),
            total_tokens=usage.get("total_tokens"),
            payload_preview=self.payload,
        )

    def result(self) -> InsightsResult:
        """Return the finalized :class:`InsightsResult`.

        If called before :meth:`text_chunks` has been consumed, returns a
        not-yet-streamed sentinel result so the caller never sees ``None``.
        """
        if self._result is not None:
            return self._result
        return InsightsResult(
            ok=False,
            error="Stream has not been consumed yet.",
            model=self.model,
            payload_preview=self.payload,
        )


def stream_change_insights(
    payload: Dict[str, Any],
    *,
    kind: str = "backup_compare",
    model: Optional[str] = None,
) -> InsightsStream:
    """Streaming variant of :func:`generate_change_insights`.

    Returns an :class:`InsightsStream`. Iterate ``stream.text_chunks()`` for
    Markdown deltas (Streamlit users can pass it straight to
    ``st.write_stream``), then call ``stream.result()`` for the finalized
    :class:`InsightsResult` (with accumulated markdown and token usage).

    Errors are *not* raised — they are recorded on the stream and surface via
    ``stream.result()``, exactly mirroring the non-streaming API.
    """
    if kind not in VALID_KINDS:
        return InsightsStream(
            payload=payload,
            kind=kind,
            model=(model or _resolve_model()),
            error=f"Unknown insight kind: {kind!r}",
        )

    status = ai_feature_status()
    if not status.enabled:
        return InsightsStream(
            payload=payload,
            kind=kind,
            model=status.model,
            error=status.reason,
        )

    resolved_model = (model or status.model).strip() or DEFAULT_MODEL
    return InsightsStream(payload=payload, kind=kind, model=resolved_model)
