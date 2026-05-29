# MSP Pilot Operations Runbook

## 1. Onboard a Client Site

1. Create tenant in Digital Twin UI.
2. Create collector API key:
   - `POST /collector/keys` with tenant ID.
3. Deploy collector Docker container on customer LAN host.
4. Validate heartbeat:
   - `GET /collector/status/{tenant_id}` must show `heartbeat`.
5. Validate ingest:
   - `latest_ingest.ingest_id` populated.
   - `source_coverage.vmware=true` and `source_coverage.snmp=true`.

## 2. Rotate / Revoke Collector Keys

- Rotate:
  - `POST /collector/keys/rotate` with `tenant_id` and optional `revoke_key_id`.
- Revoke:
  - `POST /collector/keys/revoke`.
- Verify revoked key no longer authenticates:
  - collector heartbeat should return `401 Invalid collector API key`.

## 3. Monitor Site Health

- Digital Twin `Overview` shows collector heartbeat lag and latest error.
- API status endpoint:
  - `GET /collector/status/{tenant_id}`.
- Audit log for all key/heartbeat/ingest events:
  - `data/api/collector_audit.jsonl`.

## 4. Incident Response

### Collector heartbeat missing

1. Check host/container uptime.
2. Check outbound access to API base URL.
3. Check key revocation state (`/collector/keys/{tenant_id}`).
4. Restart collector container.

### Hybrid ingest rejected

- API rejects partial coverage when `COLLECTOR_REQUIRE_HYBRID=true`.
- Validate collector can reach both:
  - VMware endpoint credentials/SSL.
  - SNMP targets/community/version.

### Repeated ingest failures

- Collector stores spool files under `VISINET_COLLECTOR_SPOOL_DIR`.
- Restore connectivity and verify spool flush in next cycle.

## 5. Offboard a Site

1. Revoke collector key(s).
2. Stop and remove collector container.
3. Archive last snapshot and audit entries for support records.
