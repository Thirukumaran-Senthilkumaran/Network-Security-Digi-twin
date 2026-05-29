# VisiNet On-Prem Collector

Tenant-scoped collector service installed on customer LAN. It runs discovery
locally and pushes snapshots to the VisiNet cloud API.

## Current pilot scope

- Mandatory hybrid cycle:
  - VMware inventory (`discover_real_vmware_inventory`)
  - SNMP inventory (`discover_snmp_inventory`)
- NetFlow v5 UDP listener (default `0.0.0.0:2055`) for near-real-time traffic telemetry.
- Heartbeat + snapshot ingest via `/collector/*` API endpoints.
- Retry + offline spool for transient network failures.

## Build

```powershell
docker build -f deploy/Dockerfile.collector -t visinet/collector:pilot .
```

## Run (example)

```powershell
docker run -d --name visinet-collector --network host `
  -e VISINET_TENANT_ID=acme-corp `
  -e VISINET_TENANT_NAME="Acme Corp" `
  -e VISINET_COLLECTOR_ID=acme-hq-01 `
  -e VISINET_API_BASE_URL=https://visinet-api.onrender.com `
  -e VISINET_COLLECTOR_API_KEY=<raw-collector-key> `
  -e VISINET_VMWARE_URL=https://vcenter.local `
  -e VISINET_VMWARE_USERNAME=readonly `
  -e VISINET_VMWARE_PASSWORD=<secret> `
  -e VISINET_VMWARE_VERIFY_SSL=false `
  -e VISINET_SNMP_ENABLED=true `
  -e VISINET_SNMP_MODE=real `
  -e VISINET_SNMP_VERSION=v2c `
  -e VISINET_SNMP_COMMUNITY=public `
  -e VISINET_SNMP_NETWORK_RANGE=192.168.1.0/24 `
  -e VISINET_SNMP_TARGET_IP=192.168.1.1 `
  -e VISINET_NETFLOW_ENABLED=true `
  -e VISINET_NETFLOW_PORT=2055 `
  -e VISINET_COLLECTOR_INTERVAL_SECONDS=300 `
  visinet/collector:pilot
```

## One-shot smoke run

```powershell
docker run --rm --network host `
  -e VISINET_COLLECTOR_RUN_ONCE=true `
  ...same env vars... `
  visinet/collector:pilot
```

## Security model

- API keys are tenant-scoped and validated with `X-Collector-API-Key`.
- Keys are hashed in storage; raw values are returned only at creation time.
- Snapshots require `X-Idempotency-Key` to prevent duplicate writes.
- NetFlow is read-only telemetry input; no network config changes are pushed.
