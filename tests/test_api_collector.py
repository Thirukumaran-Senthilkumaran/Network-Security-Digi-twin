"""Collector API contract tests."""

from pathlib import Path

from fastapi.testclient import TestClient

from api.main import app
import api.collector_store as store


def _snapshot_payload(tenant_id: str = "acme-corp") -> dict:
    return {
        "tenant_id": tenant_id,
        "tenant_name": "Acme Corp",
        "environment_name": "Live Hybrid",
        "last_scan": "May 05, 2026 12:10",
        "network_health": 95.1,
        "alerts_count": 0,
        "devices": [],
        "links": [],
        "quick_stats": [],
    }


def _auth_headers() -> dict:
    return {"Authorization": "Bearer mock-token-demo"}


def test_collector_key_heartbeat_and_snapshot_flow(tmp_path, monkeypatch):
    api_dir = tmp_path / "api"
    monkeypatch.setattr(store, "API_DIR", api_dir)
    monkeypatch.setattr(store, "KEYS_FILE", api_dir / "collector_keys.json")
    monkeypatch.setattr(store, "HEARTBEATS_FILE", api_dir / "collector_heartbeats.json")
    monkeypatch.setattr(store, "INGEST_INDEX_FILE", api_dir / "collector_ingest_index.json")
    monkeypatch.setattr(store, "SNAPSHOT_DIR", api_dir / "snapshots")
    monkeypatch.setattr(store, "AUDIT_LOG", api_dir / "collector_audit.jsonl")

    client = TestClient(app)

    create = client.post(
        "/collector/keys",
        headers=_auth_headers(),
        json={"tenant_id": "acme-corp", "label": "hq"},
    )
    assert create.status_code == 201
    raw_key = create.json()["raw_api_key"]
    assert raw_key.startswith("vck_acme-corp_")

    hb = client.post(
        "/collector/heartbeat",
        headers={"X-Collector-API-Key": raw_key},
        json={
            "tenant_id": "acme-corp",
            "collector_id": "collector-01",
            "collector_version": "0.1.0",
            "hostname": "edge-node",
            "source_status": {"vmware": "ok", "snmp": "ok"},
            "last_error": "",
        },
    )
    assert hb.status_code == 200
    assert hb.json()["ok"] is True

    ingest = client.post(
        "/collector/snapshots",
        headers={
            "X-Collector-API-Key": raw_key,
            "X-Idempotency-Key": "abc-123",
        },
        json={
            "tenant_id": "acme-corp",
            "collector_id": "collector-01",
            "source_coverage": {"vmware": True, "snmp": True},
            "snapshot": _snapshot_payload(),
        },
    )
    assert ingest.status_code == 202
    assert ingest.json()["deduplicated"] is False

    ingest_again = client.post(
        "/collector/snapshots",
        headers={
            "X-Collector-API-Key": raw_key,
            "X-Idempotency-Key": "abc-123",
        },
        json={
            "tenant_id": "acme-corp",
            "collector_id": "collector-01",
            "source_coverage": {"vmware": True, "snmp": True},
            "snapshot": _snapshot_payload(),
        },
    )
    assert ingest_again.status_code == 202
    assert ingest_again.json()["deduplicated"] is True

    status_resp = client.get("/collector/status/acme-corp", headers=_auth_headers())
    assert status_resp.status_code == 200
    status_body = status_resp.json()
    assert status_body["heartbeat"]["collector_id"] == "collector-01"
    assert status_body["latest_ingest"]["device_count"] == 0

    latest = client.get("/collector/snapshots/latest/acme-corp", headers=_auth_headers())
    assert latest.status_code == 200
    assert latest.json()["tenant_id"] == "acme-corp"
    assert (Path(api_dir) / "collector_audit.jsonl").exists()


def test_collector_snapshot_requires_hybrid_coverage(tmp_path, monkeypatch):
    api_dir = tmp_path / "api2"
    monkeypatch.setattr(store, "API_DIR", api_dir)
    monkeypatch.setattr(store, "KEYS_FILE", api_dir / "collector_keys.json")
    monkeypatch.setattr(store, "HEARTBEATS_FILE", api_dir / "collector_heartbeats.json")
    monkeypatch.setattr(store, "INGEST_INDEX_FILE", api_dir / "collector_ingest_index.json")
    monkeypatch.setattr(store, "SNAPSHOT_DIR", api_dir / "snapshots")
    monkeypatch.setattr(store, "AUDIT_LOG", api_dir / "collector_audit.jsonl")

    client = TestClient(app)
    create = client.post(
        "/collector/keys",
        headers=_auth_headers(),
        json={"tenant_id": "acme-corp", "label": "hq"},
    )
    raw_key = create.json()["raw_api_key"]

    bad = client.post(
        "/collector/snapshots",
        headers={
            "X-Collector-API-Key": raw_key,
            "X-Idempotency-Key": "missing-snmp",
        },
        json={
            "tenant_id": "acme-corp",
            "collector_id": "collector-01",
            "source_coverage": {"vmware": True, "snmp": False},
            "snapshot": _snapshot_payload(),
        },
    )
    assert bad.status_code == 422


def test_collector_key_revoke_blocks_auth(tmp_path, monkeypatch):
    api_dir = tmp_path / "api3"
    monkeypatch.setattr(store, "API_DIR", api_dir)
    monkeypatch.setattr(store, "KEYS_FILE", api_dir / "collector_keys.json")
    monkeypatch.setattr(store, "HEARTBEATS_FILE", api_dir / "collector_heartbeats.json")
    monkeypatch.setattr(store, "INGEST_INDEX_FILE", api_dir / "collector_ingest_index.json")
    monkeypatch.setattr(store, "SNAPSHOT_DIR", api_dir / "snapshots")
    monkeypatch.setattr(store, "AUDIT_LOG", api_dir / "collector_audit.jsonl")

    client = TestClient(app)
    created = client.post(
        "/collector/keys",
        headers=_auth_headers(),
        json={"tenant_id": "acme-corp", "label": "hq"},
    )
    key_body = created.json()
    key_id = key_body["key_id"]
    raw_key = key_body["raw_api_key"]

    revoked = client.post(
        "/collector/keys/revoke",
        headers=_auth_headers(),
        json={"tenant_id": "acme-corp", "key_id": key_id},
    )
    assert revoked.status_code == 200

    hb = client.post(
        "/collector/heartbeat",
        headers={"X-Collector-API-Key": raw_key},
        json={
            "tenant_id": "acme-corp",
            "collector_id": "collector-01",
            "collector_version": "0.1.0",
            "hostname": "edge-node",
            "source_status": {"vmware": "ok", "snmp": "ok"},
            "last_error": "",
        },
    )
    assert hb.status_code == 401

