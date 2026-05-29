"""Persistent store for collector auth, ingest, heartbeat, and audit events.

Uses local JSON files for pilot/dev mode. The layout is tenant-scoped so it
matches eventual DB-backed multi-tenant semantics.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from twin.models import TwinSnapshot


API_DIR = Path("data") / "api"
KEYS_FILE = API_DIR / "collector_keys.json"
HEARTBEATS_FILE = API_DIR / "collector_heartbeats.json"
INGEST_INDEX_FILE = API_DIR / "collector_ingest_index.json"
SNAPSHOT_DIR = API_DIR / "snapshots"
AUDIT_LOG = API_DIR / "collector_audit.jsonl"


def _ensure_dirs() -> None:
    API_DIR.mkdir(parents=True, exist_ok=True)
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _read_json(path: Path, default: Any) -> Any:
    _ensure_dirs()
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return default


def _write_json(path: Path, payload: Any) -> None:
    _ensure_dirs()
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _key_prefix(raw_key: str) -> str:
    return raw_key[:12]


def _append_audit(event_type: str, tenant_id: str, payload: Dict[str, Any]) -> None:
    _ensure_dirs()
    row = {
        "timestamp": _utc_now(),
        "event_type": event_type,
        "tenant_id": tenant_id,
        "payload": payload,
    }
    with AUDIT_LOG.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row) + "\n")


def _normalize_snapshot(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate/normalize payload to the canonical TwinSnapshot shape."""
    snap = TwinSnapshot.from_dict(payload)
    return snap.to_dict()


def create_collector_key(tenant_id: str, label: str, created_by: str) -> Dict[str, Any]:
    keys = _read_json(KEYS_FILE, {})
    tenant_keys = keys.get(tenant_id, [])

    token = secrets.token_urlsafe(32)
    raw_key = f"vck_{tenant_id}_{token}"
    key_hash = _sha256(raw_key)
    key_id = secrets.token_hex(8)

    row = {
        "key_id": key_id,
        "tenant_id": tenant_id,
        "label": label or "default",
        "key_hash": key_hash,
        "key_prefix": _key_prefix(raw_key),
        "created_at": _utc_now(),
        "created_by": created_by,
        "revoked_at": None,
        "last_seen_at": None,
    }
    tenant_keys.append(row)
    keys[tenant_id] = tenant_keys
    _write_json(KEYS_FILE, keys)
    _append_audit("collector_key_created", tenant_id, {"key_id": key_id, "label": row["label"]})

    return {
        "tenant_id": tenant_id,
        "key_id": key_id,
        "label": row["label"],
        "key_prefix": row["key_prefix"],
        "created_at": row["created_at"],
        "raw_api_key": raw_key,
    }


def list_collector_keys(tenant_id: str) -> List[Dict[str, Any]]:
    keys = _read_json(KEYS_FILE, {})
    rows = keys.get(tenant_id, [])
    return [
        {
            "key_id": row.get("key_id"),
            "label": row.get("label", "default"),
            "key_prefix": row.get("key_prefix", ""),
            "created_at": row.get("created_at"),
            "revoked_at": row.get("revoked_at"),
            "last_seen_at": row.get("last_seen_at"),
        }
        for row in rows
    ]


def revoke_collector_key(tenant_id: str, key_id: str) -> bool:
    keys = _read_json(KEYS_FILE, {})
    rows = keys.get(tenant_id, [])
    changed = False
    for row in rows:
        if row.get("key_id") == key_id and not row.get("revoked_at"):
            row["revoked_at"] = _utc_now()
            changed = True
            break
    if changed:
        keys[tenant_id] = rows
        _write_json(KEYS_FILE, keys)
        _append_audit("collector_key_revoked", tenant_id, {"key_id": key_id})
    return changed


def rotate_collector_key(tenant_id: str, label: str, created_by: str, old_key_id: Optional[str] = None) -> Dict[str, Any]:
    if old_key_id:
        revoke_collector_key(tenant_id, old_key_id)
    return create_collector_key(tenant_id, label=label or "rotated", created_by=created_by)


def verify_collector_key(raw_key: str, tenant_id: str) -> Optional[Dict[str, Any]]:
    if not raw_key:
        return None

    keys = _read_json(KEYS_FILE, {})
    rows = keys.get(tenant_id, [])
    key_hash = _sha256(raw_key)
    for row in rows:
        if row.get("key_hash") == key_hash and not row.get("revoked_at"):
            row["last_seen_at"] = _utc_now()
            keys[tenant_id] = rows
            _write_json(KEYS_FILE, keys)
            return row
    return None


def store_heartbeat(
    tenant_id: str,
    collector_id: str,
    collector_version: str,
    hostname: str,
    source_status: Dict[str, Any],
    last_error: str = "",
) -> Dict[str, Any]:
    rows = _read_json(HEARTBEATS_FILE, {})
    record = {
        "tenant_id": tenant_id,
        "collector_id": collector_id,
        "collector_version": collector_version,
        "hostname": hostname,
        "source_status": source_status,
        "last_error": last_error,
        "last_seen_at": _utc_now(),
    }
    rows[tenant_id] = record
    _write_json(HEARTBEATS_FILE, rows)
    _append_audit("collector_heartbeat", tenant_id, {"collector_id": collector_id, "last_error": last_error})
    return record


def _snapshot_path(tenant_id: str) -> Path:
    return SNAPSHOT_DIR / f"{tenant_id}_latest.json"


def _snapshot_history_path(tenant_id: str) -> Path:
    return SNAPSHOT_DIR / f"{tenant_id}_history.jsonl"


def _ingest_index_key(tenant_id: str, idempotency_key: str) -> str:
    return f"{tenant_id}:{idempotency_key}"


def ingest_snapshot(
    *,
    tenant_id: str,
    collector_id: str,
    snapshot_payload: Dict[str, Any],
    source_coverage: Dict[str, bool],
    flow_summary: Dict[str, Any],
    idempotency_key: str,
) -> Tuple[Dict[str, Any], bool]:
    """Ingest a snapshot, honoring tenant+idempotency de-duplication."""
    index = _read_json(INGEST_INDEX_FILE, {})
    lookup_key = _ingest_index_key(tenant_id, idempotency_key)
    if lookup_key in index:
        stored = _read_json(_snapshot_path(tenant_id), {})
        return (
            {
                "ingest_id": index[lookup_key]["ingest_id"],
                "tenant_id": tenant_id,
                "deduplicated": True,
                "captured_at": index[lookup_key]["captured_at"],
                "snapshot_devices": len((stored.get("snapshot") or {}).get("devices", [])),
            },
            True,
        )

    normalized = _normalize_snapshot(snapshot_payload)
    ingest_id = secrets.token_hex(12)
    captured_at = _utc_now()
    envelope = {
        "ingest_id": ingest_id,
        "tenant_id": tenant_id,
        "collector_id": collector_id,
        "captured_at": captured_at,
        "snapshot_version": "1.0",
        "source_coverage": {
            "vmware": bool(source_coverage.get("vmware")),
            "snmp": bool(source_coverage.get("snmp")),
        },
        "flow_summary": flow_summary or {},
        "snapshot": normalized,
    }

    _snapshot_path(tenant_id).write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    with _snapshot_history_path(tenant_id).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(envelope) + "\n")

    index[lookup_key] = {"ingest_id": ingest_id, "captured_at": captured_at}
    _write_json(INGEST_INDEX_FILE, index)
    _append_audit(
        "collector_snapshot_ingested",
        tenant_id,
        {
            "ingest_id": ingest_id,
            "collector_id": collector_id,
            "devices": len(normalized.get("devices", [])),
            "links": len(normalized.get("links", [])),
            "flow_samples": int((flow_summary or {}).get("samples", 0)),
        },
    )
    return (
        {
            "ingest_id": ingest_id,
            "tenant_id": tenant_id,
            "deduplicated": False,
            "captured_at": captured_at,
            "snapshot_devices": len(normalized.get("devices", [])),
            "flow_samples": int((flow_summary or {}).get("samples", 0)),
        },
        False,
    )


def latest_snapshot_envelope(tenant_id: str) -> Optional[Dict[str, Any]]:
    payload = _read_json(_snapshot_path(tenant_id), None)
    if not payload:
        return None
    return payload


def get_collector_status(tenant_id: str) -> Dict[str, Any]:
    heartbeat_map = _read_json(HEARTBEATS_FILE, {})
    latest = latest_snapshot_envelope(tenant_id)
    heartbeat = heartbeat_map.get(tenant_id)
    now = datetime.now(timezone.utc)

    lag_seconds = None
    if heartbeat and heartbeat.get("last_seen_at"):
        try:
            hb = datetime.fromisoformat(str(heartbeat["last_seen_at"]).replace("Z", "+00:00"))
            lag_seconds = int((now - hb).total_seconds())
        except ValueError:
            lag_seconds = None

    return {
        "tenant_id": tenant_id,
        "heartbeat": heartbeat,
        "latest_ingest": {
            "ingest_id": latest.get("ingest_id") if latest else None,
            "captured_at": latest.get("captured_at") if latest else None,
            "source_coverage": latest.get("source_coverage") if latest else None,
            "device_count": len((latest or {}).get("snapshot", {}).get("devices", [])),
            "flow_summary": (latest or {}).get("flow_summary", {}),
        },
        "heartbeat_lag_seconds": lag_seconds,
    }

