# Pilot Acceptance Checklist (1–3 MSP Clients)

Use this checklist to mark the MVP as pilot-ready.

## Deployment

- [ ] API deployed from `deploy/Dockerfile.api` and reachable.
- [ ] Streamlit deployed from `deploy/Dockerfile.streamlit`.
- [ ] Health probe passes (`/health/ready`).
- [ ] Required secrets configured in environment.

## Collector Installation

- [ ] Collector key created for each tenant.
- [ ] Collector container deployed from `deploy/Dockerfile.collector`.
- [ ] First heartbeat arrives within 5 minutes.
- [ ] First snapshot ingest completes within 15 minutes.

## Hybrid Discovery Contract

- [ ] Ingest payload includes `source_coverage.vmware=true`.
- [ ] Ingest payload includes `source_coverage.snmp=true`.
- [ ] Partial source payload is rejected in strict mode.
- [ ] Idempotent replay with same key deduplicates.

## Twin UX and Operations

- [ ] `Network Topology` device panel is manageable (expanders).
- [ ] `Overview` shows collector heartbeat lag.
- [ ] `Impact` reflects latest ingested topology.
- [ ] Latest snapshot retrievable via API endpoint.

## Security and Audit

- [ ] Collector key hashes stored; raw keys not persisted.
- [ ] Key revoke prevents further collector auth.
- [ ] Key rotate creates new usable key.
- [ ] Audit log captures key events, heartbeats, and ingests.

## Failure Modes

- [ ] VMware unavailable path tested.
- [ ] SNMP timeout path tested.
- [ ] API unreachable path spools pending snapshot.
- [ ] Recovery flushes spooled payloads after connectivity returns.
