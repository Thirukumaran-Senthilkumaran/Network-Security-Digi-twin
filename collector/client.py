"""Cloud API client for heartbeat + snapshot ingest with spool retry."""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable

import httpx

from collector.config import CollectorSettings


def _spool_paths(spool_dir: str) -> Iterable[Path]:
    path = Path(spool_dir)
    path.mkdir(parents=True, exist_ok=True)
    return sorted(path.glob("*.json"))


def _write_spool(spool_dir: str, envelope: Dict[str, Any]) -> Path:
    path = Path(spool_dir)
    path.mkdir(parents=True, exist_ok=True)
    file_path = path / f"{int(time.time())}_{uuid.uuid4().hex}.json"
    file_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    return file_path


def _request_with_retry(
    *,
    method: str,
    url: str,
    headers: Dict[str, str],
    payload: Dict[str, Any],
    timeout_seconds: int,
    attempts: int = 3,
) -> httpx.Response:
    last_exc = None
    for attempt in range(1, attempts + 1):
        try:
            with httpx.Client(timeout=timeout_seconds) as client:
                response = client.request(method, url, headers=headers, json=payload)
            if response.status_code < 500:
                return response
        except httpx.HTTPError as exc:
            last_exc = exc
        sleep_seconds = min(8, 2 ** (attempt - 1))
        time.sleep(sleep_seconds)

    if last_exc:
        raise RuntimeError(f"Request failed after retries: {last_exc}") from last_exc
    raise RuntimeError("Request failed after retries with server-side 5xx responses.")


def send_heartbeat(settings: CollectorSettings, source_status: Dict[str, Any], last_error: str = "") -> Dict[str, Any]:
    response = _request_with_retry(
        method="POST",
        url=f"{settings.api_base_url}/collector/heartbeat",
        headers={"X-Collector-API-Key": settings.collector_api_key},
        payload={
            "tenant_id": settings.tenant_id,
            "collector_id": settings.collector_id,
            "collector_version": settings.collector_version,
            "hostname": settings.collector_id,
            "source_status": source_status,
            "last_error": last_error,
        },
        timeout_seconds=settings.request_timeout_seconds,
    )
    if response.status_code != 200:
        raise RuntimeError(f"Heartbeat failed: {response.status_code} {response.text}")
    return response.json()


def send_snapshot(settings: CollectorSettings, envelope: Dict[str, Any]) -> Dict[str, Any]:
    flow_summary = envelope.get("flow_summary")
    response = _request_with_retry(
        method="POST",
        url=f"{settings.api_base_url}/collector/snapshots",
        headers={
            "X-Collector-API-Key": settings.collector_api_key,
            "X-Idempotency-Key": uuid.uuid4().hex,
        },
        payload={
            "tenant_id": settings.tenant_id,
            "collector_id": settings.collector_id,
            "source_coverage": envelope["source_coverage"],
            "snapshot": envelope["snapshot"],
            "flow_summary": flow_summary or {},
        },
        timeout_seconds=settings.request_timeout_seconds,
    )
    if response.status_code != 202:
        raise RuntimeError(f"Snapshot ingest failed: {response.status_code} {response.text}")
    return response.json()


def flush_spool(settings: CollectorSettings) -> int:
    sent = 0
    for file_path in _spool_paths(settings.spool_dir):
        envelope = json.loads(file_path.read_text(encoding="utf-8"))
        send_snapshot(settings, envelope)
        file_path.unlink(missing_ok=True)
        sent += 1
    return sent


def spool_snapshot(settings: CollectorSettings, envelope: Dict[str, Any]) -> Path:
    return _write_spool(settings.spool_dir, envelope)

