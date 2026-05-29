"""Collector control-plane endpoints (heartbeat, ingest, key lifecycle)."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, Field

from api.config import get_settings
from api.deps import require_user
from api.collector_store import (
    create_collector_key,
    get_collector_status,
    ingest_snapshot,
    latest_snapshot_envelope,
    list_collector_keys,
    revoke_collector_key,
    rotate_collector_key,
    store_heartbeat,
    verify_collector_key,
)

router = APIRouter()


def _validate_collector_auth(tenant_id: str, x_collector_api_key: str) -> Dict[str, Any]:
    record = verify_collector_key(x_collector_api_key.strip(), tenant_id=tenant_id)
    if not record:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid collector API key")
    return record


class CollectorKeyCreateRequest(BaseModel):
    tenant_id: str = Field(..., min_length=1, max_length=120)
    label: str = Field(default="default", max_length=120)


class CollectorKeyRevokeRequest(BaseModel):
    tenant_id: str = Field(..., min_length=1, max_length=120)
    key_id: str = Field(..., min_length=1)


class CollectorKeyRotateRequest(BaseModel):
    tenant_id: str = Field(..., min_length=1, max_length=120)
    label: str = Field(default="rotated", max_length=120)
    revoke_key_id: Optional[str] = None


class CollectorHeartbeatRequest(BaseModel):
    tenant_id: str = Field(..., min_length=1, max_length=120)
    collector_id: str = Field(..., min_length=1, max_length=120)
    collector_version: str = Field(default="unknown", max_length=40)
    hostname: str = Field(default="", max_length=120)
    source_status: Dict[str, Any] = Field(default_factory=dict)
    last_error: str = Field(default="", max_length=500)


class CollectorSnapshotRequest(BaseModel):
    tenant_id: str = Field(..., min_length=1, max_length=120)
    collector_id: str = Field(..., min_length=1, max_length=120)
    source_coverage: Dict[str, bool] = Field(default_factory=dict)
    snapshot: Dict[str, Any]
    flow_summary: Dict[str, Any] = Field(default_factory=dict)


@router.post("/keys", status_code=status.HTTP_201_CREATED)
def create_key(
    body: CollectorKeyCreateRequest,
    user: dict = Depends(require_user),
):
    return create_collector_key(
        tenant_id=body.tenant_id.strip(),
        label=body.label.strip() or "default",
        created_by=str(user.get("id", "unknown")),
    )


@router.get("/keys/{tenant_id}")
def list_keys(
    tenant_id: str,
    _user: dict = Depends(require_user),
):
    return {"tenant_id": tenant_id, "keys": list_collector_keys(tenant_id)}


@router.post("/keys/revoke")
def revoke_key(
    body: CollectorKeyRevokeRequest,
    _user: dict = Depends(require_user),
):
    if not revoke_collector_key(body.tenant_id.strip(), body.key_id.strip()):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Collector key not found")
    return {"ok": True}


@router.post("/keys/rotate", status_code=status.HTTP_201_CREATED)
def rotate_key(
    body: CollectorKeyRotateRequest,
    user: dict = Depends(require_user),
):
    return rotate_collector_key(
        tenant_id=body.tenant_id.strip(),
        label=body.label.strip() or "rotated",
        old_key_id=(body.revoke_key_id or "").strip() or None,
        created_by=str(user.get("id", "unknown")),
    )


@router.post("/heartbeat")
def collector_heartbeat(
    body: CollectorHeartbeatRequest,
    x_collector_api_key: str = Header(..., alias="X-Collector-API-Key"),
):
    _validate_collector_auth(body.tenant_id.strip(), x_collector_api_key)
    record = store_heartbeat(
        tenant_id=body.tenant_id.strip(),
        collector_id=body.collector_id.strip(),
        collector_version=body.collector_version.strip(),
        hostname=body.hostname.strip(),
        source_status=body.source_status,
        last_error=body.last_error,
    )
    return {"ok": True, "heartbeat": record}


@router.post("/snapshots", status_code=status.HTTP_202_ACCEPTED)
def collector_snapshot_ingest(
    body: CollectorSnapshotRequest,
    x_collector_api_key: str = Header(..., alias="X-Collector-API-Key"),
    x_idempotency_key: str = Header(..., alias="X-Idempotency-Key"),
):
    _validate_collector_auth(body.tenant_id.strip(), x_collector_api_key)
    settings = get_settings()
    coverage = body.source_coverage or {}
    if settings.collector_require_hybrid and not (coverage.get("vmware") and coverage.get("snmp")):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Hybrid source coverage required: source_coverage.vmware + source_coverage.snmp must both be true.",
        )

    if not x_idempotency_key.strip():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing X-Idempotency-Key")

    result, deduped = ingest_snapshot(
        tenant_id=body.tenant_id.strip(),
        collector_id=body.collector_id.strip(),
        snapshot_payload=body.snapshot,
        source_coverage=coverage,
        flow_summary=body.flow_summary or {},
        idempotency_key=x_idempotency_key.strip(),
    )
    return {"ok": True, "deduplicated": deduped, "result": result}


@router.get("/status/{tenant_id}")
def collector_status(
    tenant_id: str,
    _user: dict = Depends(require_user),
):
    return get_collector_status(tenant_id)


@router.get("/snapshots/latest/{tenant_id}")
def latest_snapshot(
    tenant_id: str,
    _user: dict = Depends(require_user),
):
    envelope = latest_snapshot_envelope(tenant_id)
    if not envelope:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No snapshot found for tenant")
    return envelope

