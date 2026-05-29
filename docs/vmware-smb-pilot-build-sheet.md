# VMware SMB Pilot Build Sheet (VisiNet)

Use this as a practical lab blueprint to move from demo to pilot-ready validation.

## 1) Lab Goal

- Simulate a realistic single-site SMB network for MSP pilot testing.
- Produce meaningful topology, blast-radius, and drift signals.
- Support hybrid discovery: VMware inventory + SNMP-enriched infrastructure.

## 2) Host Requirements (minimum)

- **ESXi cluster/host**: 1 (2 preferred for HA scenarios)
- **vCenter**: 1
- **CPU**: 16 cores minimum (24 preferred)
- **RAM**: 64 GB minimum (96 GB preferred)
- **Storage**: 1.5 TB fast SSD/NVMe

## 3) Network Segments (Portgroups/VLANs)

- **VLAN10-MGMT** (`10.10.10.0/24`) - vCenter, ESXi mgmt, collector host
- **VLAN20-SERVER** (`10.10.20.0/24`) - AD, DNS, app, DB, backup
- **VLAN30-USERS** (`10.10.30.0/24`) - user endpoints
- **VLAN40-DMZ** (`10.10.40.0/24`) - public-facing app/reverse proxy
- **VLAN50-IOT-GUEST** (`10.10.50.0/24`) - optional phase-2 noise/segmentation

## 4) VM Inventory (Day-1)


| VM Name               | Role                            | VLAN           | OS                | vCPU | RAM   | Disk   | SNMP     |
| --------------------- | ------------------------------- | -------------- | ----------------- | ---- | ----- | ------ | -------- |
| `vcsa01`              | vCenter Server                  | 10             | vCenter Appliance | 4    | 16 GB | 250 GB | No       |
| `fw01`                | Firewall/UTM (pfSense/OPNsense) | 10/20/30/40/50 | Appliance         | 2    | 4 GB  | 20 GB  | Yes      |
| `rtr01`               | L3 Router (VyOS/CHR)            | 20/30/40/50    | Appliance         | 2    | 2 GB  | 10 GB  | Yes      |
| `dc01`                | AD + DNS + DHCP                 | 20             | Windows Server    | 2    | 8 GB  | 100 GB | Yes      |
| `fs01`                | File Server                     | 20             | Windows/Linux     | 2    | 8 GB  | 300 GB | Yes      |
| `app01`               | Internal App Server             | 20             | Ubuntu            | 2    | 4 GB  | 80 GB  | Yes      |
| `db01`                | PostgreSQL/MySQL                | 20             | Ubuntu            | 2    | 8 GB  | 120 GB | Yes      |
| `bkp01`               | Backup/NAS target               | 20             | Linux/NAS OS      | 2    | 8 GB  | 500 GB | Yes      |
| `dmz-web01`           | DMZ Web/Reverse Proxy           | 40             | Ubuntu            | 2    | 4 GB  | 60 GB  | Yes      |
| `win11-01`            | User endpoint                   | 30             | Windows 11        | 2    | 8 GB  | 80 GB  | Optional |
| `linux-client01`      | User endpoint                   | 30             | Ubuntu Desktop    | 2    | 4 GB  | 50 GB  | Optional |
| `visinet-collector01` | Collector host                  | 10             | Ubuntu            | 2    | 4 GB  | 40 GB  | N/A      |


## 5) IP Plan (recommended)

- `fw01`: `10.10.10.1`, `10.10.20.1`, `10.10.30.1`, `10.10.40.1`, `10.10.50.1`
- `rtr01`: `10.10.20.254`, `10.10.30.254`, `10.10.40.254`, `10.10.50.254`
- `dc01`: `10.10.20.10`
- `fs01`: `10.10.20.20`
- `app01`: `10.10.20.30`
- `db01`: `10.10.20.40`
- `bkp01`: `10.10.20.50`
- `dmz-web01`: `10.10.40.10`
- `win11-01`: `10.10.30.10`
- `linux-client01`: `10.10.30.20`
- `visinet-collector01`: `10.10.10.30`

## 6) Services to Enable (critical)

- **Firewall**
  - Inter-VLAN allow/deny policies
  - NAT/port-forward for DMZ service
  - SNMP enabled (read-only community or v3)
- **Domain Controller**
  - AD DS, DNS, DHCP
  - SNMP service enabled
- **App/DB/File/Backup**
  - Core services running
  - SNMP daemon enabled (`snmpd` on Linux)
- **Routing**
  - Static/default routes + test route drift scenario

## 7) VisiNet Collector Host Setup

On `visinet-collector01`:

1. Install Docker.
2. Ensure connectivity:
  - outbound HTTPS to VisiNet API
  - reachability to VMware endpoint (`vcenter`/ESXi)
  - SNMP access to infra nodes
3. Run collector container with env vars:
  - tenant ID/name
  - API base URL + collector API key
  - VMware URL/credentials
  - SNMP settings

## 8) Pilot Test Scenarios (must run)

1. **Baseline ingest**
  - First hybrid snapshot arrives
  - topology and impact render from real data
2. **Firewall policy change**
  - Open inbound `443` to DMZ web
  - confirm config/risk and topology context
3. **Routing drift**
  - Change route on `rtr01`
  - confirm drift and impact updates
4. **Service failure**
  - stop DB service / disconnect NIC
  - confirm health + impact degradation
5. **Collector resilience**
  - block API temporarily
  - verify spool/retry and recovery ingest

## 9) Acceptance Targets

- Collector install and first ingest in < 10 minutes.
- Snapshot freshness < 15 minutes.
- Hybrid source coverage true (VMware + SNMP).
- No mock-only tenant dependency for pilot clients.

## 10) Build Sequence (recommended)

1. Create VLANs/portgroups
2. Deploy firewall + router
3. Deploy AD/DNS/DHCP
4. Deploy app/db/file/backup
5. Enable SNMP on network-critical nodes
6. Deploy collector host
7. Connect VisiNet and run pilot scenarios

