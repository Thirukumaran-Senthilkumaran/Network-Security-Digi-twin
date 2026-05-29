"""Ticket metrics derived from tenant registry, twin snapshots, and on-disk approvals."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from twin.storage import load_snapshot

APPROVAL_DIR = Path("data") / "twin" / "approvals"
DECISION_DIR = Path("data") / "twin" / "decisions"

_TICKET_TYPES = ("Change", "Incident", "Problem")
_SOURCES = (
    "Config Compare",
    "Digital Twin — Impact",
    "Digital Twin — Topology",
    "Collector",
)
_STATUSES = ("Open", "In Progress", "Pending Approval", "Resolved")
_PRIORITIES = ("Critical", "High", "Medium", "Low")


def _tenant_seed(tenant_id: str) -> int:
    return int(hashlib.md5(tenant_id.encode("utf-8")).hexdigest()[:8], 16)


def _count_json_files(directory: Path) -> int:
    if not directory.is_dir():
        return 0
    return sum(1 for path in directory.glob("*.json") if path.is_file())


def count_tenant_approvals(tenant_id: str) -> int:
    return _count_json_files(APPROVAL_DIR / tenant_id)


def count_tenant_decisions(tenant_id: str) -> int:
    tenant_path = DECISION_DIR / tenant_id
    if not tenant_path.is_dir():
        return 0
    total = 0
    for path in tenant_path.glob("*.json"):
        if not path.is_file():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        if isinstance(payload, list):
            total += len(payload)
    return total


def _session_config_compare_hint(session: dict | None) -> dict[str, Any]:
    if not session or not session.get("analysis_ready"):
        return {"linked": False, "high_count": 0, "decision": ""}
    severity = session.get("severity_counts") or {}
    high = int(severity.get("High", 0) or 0)
    decision = ""
    rollout = session.get("rollout_decision") or {}
    if isinstance(rollout, dict):
        decision = str(rollout.get("decision", "") or "")
    return {"linked": high > 0 or bool(decision), "high_count": high, "decision": decision}


def _build_sample_tickets(
    tenant_id: str,
    tenant_name: str,
    *,
    device_count: int,
    alerts_count: int,
    approvals: int,
    decisions: int,
    config_hint: dict[str, Any],
) -> list[dict[str, Any]]:
    seed = _tenant_seed(tenant_id)
    ticket_count = 5 + (seed % 4)
    rows: list[dict[str, Any]] = []

    for index in range(ticket_count):
        mix = (seed + index * 7919) % 10_000
        ticket_type = _TICKET_TYPES[mix % len(_TICKET_TYPES)]
        source = _SOURCES[mix % len(_SOURCES)]
        status = _STATUSES[(mix // 7) % len(_STATUSES)]
        priority = _PRIORITIES[(mix // 13) % len(_PRIORITIES)]
        ticket_id = f"CHG-{(seed % 9000) + 1000 + index}"

        if index == 0 and config_hint.get("linked"):
            source = "Config Compare"
            ticket_type = "Change"
            status = "Pending Approval"
            priority = "High" if config_hint.get("high_count") else "Medium"
            ticket_id = f"CHG-{9000 + (seed % 999)}"

        asset = f"fw-{(mix % max(1, device_count)) + 1:02d}" if device_count else "edge-gw-01"
        rows.append(
            {
                "Ticket": ticket_id,
                "Client": tenant_name,
                "Type": ticket_type,
                "Source": source,
                "Priority": priority,
                "Status": status,
                "Linked asset": asset,
                "Age (days)": 1 + (mix % 14),
            }
        )

    if approvals > 0:
        rows.insert(
            0,
            {
                "Ticket": f"APR-{tenant_id[:4].upper()}-{approvals}",
                "Client": tenant_name,
                "Type": "Change",
                "Source": "Digital Twin — Topology",
                "Priority": "Medium",
                "Status": "Pending Approval",
                "Linked asset": f"{approvals} device baseline(s)",
                "Age (days)": 0,
            },
        )

    if alerts_count > 0 and not any(r["Type"] == "Incident" for r in rows):
        rows.append(
            {
                "Ticket": f"INC-{(seed % 5000) + 2000}",
                "Client": tenant_name,
                "Type": "Incident",
                "Source": "Digital Twin — Impact",
                "Priority": "High" if alerts_count >= 3 else "Medium",
                "Status": "Open",
                "Linked asset": f"{alerts_count} active alert(s)",
                "Age (days)": 0,
            }
        )

    if decisions > 0:
        rows.append(
            {
                "Ticket": f"DEC-{decisions:03d}",
                "Client": tenant_name,
                "Type": "Problem",
                "Source": "Digital Twin — Topology",
                "Priority": "Low",
                "Status": "Resolved",
                "Linked asset": f"{decisions} topology decision(s)",
                "Age (days)": 2 + (seed % 5),
            }
        )

    return rows[:12]


def build_ticket_metrics(
    tenant_id: str,
    tenant_name: str,
    *,
    session: dict | None = None,
) -> dict[str, Any]:
    snapshot = load_snapshot(tenant_id)
    device_count = len(snapshot.devices) if snapshot else 0
    alerts_count = int(snapshot.alerts_count) if snapshot else 0
    network_health = float(snapshot.network_health) if snapshot else 0.0

    approvals = count_tenant_approvals(tenant_id)
    decisions = count_tenant_decisions(tenant_id)
    config_hint = _session_config_compare_hint(session)

    seed = _tenant_seed(tenant_id)
    open_tickets = 3 + (seed % 5) + alerts_count + (1 if config_hint.get("linked") else 0)
    pending_approval = approvals + (1 if config_hint.get("linked") else 0) + (seed % 2)
    resolved_7d = 4 + (seed % 6) + decisions
    avg_resolution_hrs = round(18 + (seed % 40) + (alerts_count * 2.5), 1)
    sla_at_risk = min(open_tickets, 1 + alerts_count + (1 if network_health < 90 else 0))
    config_linked = (1 if config_hint.get("linked") else 0) + (seed % 2)
    twin_linked = approvals + min(device_count, 3) + (1 if alerts_count else 0)

    tickets = _build_sample_tickets(
        tenant_id,
        tenant_name,
        device_count=device_count,
        alerts_count=alerts_count,
        approvals=approvals,
        decisions=decisions,
        config_hint=config_hint,
    )

    return {
        "tenant_id": tenant_id,
        "tenant_name": tenant_name,
        "device_count": device_count,
        "alerts_count": alerts_count,
        "network_health": network_health,
        "approvals": approvals,
        "decisions": decisions,
        "config_compare_linked": config_linked,
        "digital_twin_linked": twin_linked,
        "open_tickets": open_tickets,
        "pending_approval": pending_approval,
        "resolved_7d": resolved_7d,
        "avg_resolution_hrs": avg_resolution_hrs,
        "sla_at_risk": sla_at_risk,
        "tickets": tickets,
        "config_hint": config_hint,
    }


def summarize_all_tenants(settings_map: dict, *, session: dict | None = None) -> dict[str, Any]:
    per_tenant = [
        build_ticket_metrics(tid, settings.tenant_name, session=session)
        for tid, settings in settings_map.items()
    ]
    if not per_tenant:
        return {
            "tenant_count": 0,
            "open_tickets": 0,
            "pending_approval": 0,
            "sla_at_risk": 0,
            "avg_resolution_hrs": 0.0,
        }
    return {
        "tenant_count": len(per_tenant),
        "open_tickets": sum(row["open_tickets"] for row in per_tenant),
        "pending_approval": sum(row["pending_approval"] for row in per_tenant),
        "sla_at_risk": sum(row["sla_at_risk"] for row in per_tenant),
        "avg_resolution_hrs": round(
            sum(row["avg_resolution_hrs"] for row in per_tenant) / len(per_tenant),
            1,
        ),
        "per_tenant": per_tenant,
    }
