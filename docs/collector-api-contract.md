# Collector API Contract (Pilot v1)

This contract defines the on-prem Docker collector integration with the VisiNet
cloud API for MSP pilots.

## Authentication

- Header: `X-Collector-API-Key: <raw_key>`
- Keys are tenant-scoped and managed via `/collector/keys*` endpoints.
- Keys are stored hashed server-side (`SHA-256`); raw keys are shown once at creation.

## Idempotency

- Snapshot ingest requires `X-Idempotency-Key`.
- Scope: `tenant_id + X-Idempotency-Key`.
- Repeated requests with the same key are accepted as deduplicated and return the
  original ingest metadata.

## Endpoints

### 1) Create collector key (operator action)

- `POST /collector/keys`
- Auth: VisiNet bearer token (operator/admin)
- Body:

```json
{
  "tenant_id": "acme-corp",
  "label": "hq-collector-01"
}
```

- Returns `raw_api_key` once.

### 2) Collector heartbeat

- `POST /collector/heartbeat`
- Auth: `X-Collector-API-Key`
- Body:

```json
{
  "tenant_id": "acme-corp",
  "collector_id": "collector-hq-01",
  "collector_version": "0.1.0",
  "hostname": "msp-hq-node",
  "source_status": {
    "vmware": "ok",
    "snmp": "ok"
  },
  "last_error": ""
}
```

### 3) Snapshot ingest

- `POST /collector/snapshots`
- Auth: `X-Collector-API-Key`
- Required header: `X-Idempotency-Key`
- Body:

```json
{
  "tenant_id": "acme-corp",
  "collector_id": "collector-hq-01",
  "source_coverage": {
    "vmware": true,
    "snmp": true
  },
  "flow_summary": {
    "samples": 120,
    "top_edges": []
  },
  "snapshot": {
    "tenant_id": "acme-corp",
    "tenant_name": "Acme Corp",
    "environment_name": "VMware Environment - Live Discovery + SNMP Overlay",
    "last_scan": "May 05, 2026 12:14",
    "network_health": 94.2,
    "alerts_count": 1,
    "devices": [],
    "links": [],
    "quick_stats": []
  }
}
```

### 4) Operator status view

- `GET /collector/status/{tenant_id}`
- Auth: VisiNet bearer token
- Returns latest heartbeat, ingest metadata, and heartbeat lag.

### 5) Latest snapshot fetch (tenant scoped)

- `GET /collector/snapshots/latest/{tenant_id}`
- Auth: VisiNet bearer token
- Returns latest stored envelope.

## Validation Rules

- Snapshot payload is validated against `TwinSnapshot` shape.
- Optional `flow_summary` payload stores NetFlow-derived telemetry for Twin UI.
- Pilot setting enforces hybrid coverage:
  - `source_coverage.vmware == true`
  - `source_coverage.snmp == true`
- Partial hybrid payloads are rejected in strict mode.

## Operational Notes

- Heartbeats and ingests are audit-logged in `data/api/collector_audit.jsonl`.
- Latest snapshot stored per tenant under `data/api/snapshots/`.
