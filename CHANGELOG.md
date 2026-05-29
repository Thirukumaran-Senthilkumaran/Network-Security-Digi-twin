# Changelog

All notable changes to VisiNet are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased] — v0.4.0-dev

### Added — AI Insights (OpenAI, opt-in, Beta)

- **New `ai/` package** providing OpenAI-powered plain-English narrative on
  top of VisiNet's deterministic findings:
  - `ai/insights.py`:
    - `ai_feature_status()` — env + SDK + master-switch readiness check.
    - `summarize_backup_compare()`, `summarize_quick_check()`,
      `summarize_drift()` — compact, token-cheap payload builders. Only
      structured metadata (vendor, decision, severity counts, section
      counts, drift category counts, finding titles + recommendations) is
      sent. **Raw configuration text never leaves the box**, even for
      per-device drift narratives.
    - `generate_change_insights()` — non-streaming API for headless / CI use.
    - `stream_change_insights()` returning `InsightsStream` —
      **streaming** variant whose `.text_chunks()` iterator yields Markdown
      deltas (drop-in for `st.write_stream`), with `.result()` returning the
      finalized `InsightsResult` (accumulated markdown + token usage from
      `stream_options={"include_usage": True}`).
  - `ai/ui.py` — `render_ai_insights_panel()` Streamlit helper:
    - Streams the narrative live via `st.write_stream` on first generation.
    - Per-change-pair / per-device caching in `st.session_state` so reruns
      don't re-bill the API; Generate / Regenerate / Clear controls.
    - **Copy markdown** code block (Streamlit's built-in copy button on the
      `st.code` widget) plus a **Download .md** button under every finished
      briefing, so engineers can paste straight into Jira / ServiceNow /
      Linear / change tickets.
    - Friendly "How to enable" hint when `OPENAI_API_KEY` is absent — the
      rest of the UI is unaffected.
    - "Payload sent to the model" debug expander confirming no raw config
      text was transmitted.
- **Wired into three surfaces**:
  - **Config Compare → Backup compare** (`ui_backup_compare.py`) — narrative
    below the cross-section risk findings.
  - **Config Compare → Quick rule check** (`app.py`) — narrative below the
    recommendations table.
  - **Digital Twin → Topology → device → Drift Analysis**
    (`twin/ui_topology.py`) — two narratives per device, one vs the previous
    snapshot and one vs the approved baseline (when an approved baseline
    exists).
- **Env additions** (all optional; feature stays dark until `OPENAI_API_KEY`
  is set):
  - `OPENAI_API_KEY=` (empty → AI panel shows a "How to enable" hint,
    nothing breaks).
  - `OPENAI_MODEL=gpt-4o-mini` (cost-effective default).
  - `VISINET_AI_ENABLED=true` (master switch).
- **`openai>=1.40.0`** added to both `requirements.txt` and
  `requirements-mvp.txt`.
- **Tests**: `tests/test_ai_insights.py` covers:
  - disabled / enabled status matrix (master switch, SDK presence, key);
  - payload shape + truncation for backup compare, quick check, AND drift;
  - no-raw-config guarantee for the backup payload;
  - non-streaming happy path + API error wrapping;
  - all three system-prompt selectors (backup_compare / quick_check / drift);
  - streaming happy path with multi-chunk fake OpenAI stream + final usage
    chunk;
  - streaming exception wrapping;
  - empty / role-only delta skipping;
  - `InsightsStream.result()` sentinel before consumption.
  All tests monkey-patch the OpenAI client (`_call_openai` / `_open_stream`),
  so CI never touches the network.
- **Docs**: new "Enable AI Insights (OpenAI)" section in `Readme.md`
  covering all three surfaces, streaming, and copy-markdown UX, and
  `.env.example` updated with the three new variables.

### Added — Pilot-ready collector control plane + runtime

- **Collector API contract** documented in `docs/collector-api-contract.md`:
  tenant-scoped key auth (`X-Collector-API-Key`), idempotent snapshot ingest
  (`X-Idempotency-Key`), heartbeat/status endpoints.
- **New API routes** under `/collector`:
  - `POST /collector/keys`, `GET /collector/keys/{tenant_id}`,
    `POST /collector/keys/revoke`, `POST /collector/keys/rotate`
  - `POST /collector/heartbeat`
  - `POST /collector/snapshots` (hybrid coverage enforcement)
  - `GET /collector/status/{tenant_id}`
  - `GET /collector/snapshots/latest/{tenant_id}`
- **Persistent collector store** (`api/collector_store.py`) with JSON-backed
  tenant-scoped key hashes, heartbeats, ingest index, latest snapshot envelope,
  and append-only audit log.
- **On-prem collector runtime** (`collector/main.py`, `collector/runtime.py`,
  `collector/client.py`, `collector/config.py`) with:
  - mandatory VMware + SNMP hybrid discovery cycle
  - API retry with exponential backoff
  - offline spool and flush of pending snapshots
- **Deployment assets** added:
  `deploy/render.yaml`, `deploy/Dockerfile.api`,
  `deploy/Dockerfile.streamlit`, `deploy/Dockerfile.collector`.
- **Digital Twin UX polish**:
  - Topology right panel grouped into expanders for pilot usability
  - collector provenance surfaced (heartbeat + source coverage)
  - Overview includes collector heartbeat lag card.
- **NetFlow + interactive ops**:
  - collector-side NetFlow v5 listener + summarized traffic telemetry
  - ingest payload now accepts flow summary for twin visualization
  - topology panel shows per-node flow context, access popup with SSH/GUI tabs
  - Guacamole-first access integration with QuickConnect URI guidance and
    optional direct URL templates; still supports generic tool URL templates
  - embedded GUI preview with protocol toggle (HTTP/HTTPS) + external open link
  - per-node SSH diagnostic action
  - on-demand read-only config pull with local diff snapshot (`twin/config_pull.py`).
- **Operations docs**:
  `docs/pilot-operations-runbook.md`,
  `docs/pilot-acceptance-checklist.md`.

### Tests

- Added `tests/test_api_collector.py` for key lifecycle, heartbeat, ingest
  idempotency, and hybrid coverage enforcement.

### Added — Meraki inventory API + devices (v0.4.1-dev)

- **`MerakiConnector.list_network_devices`**, **`MerakiSnapshot.devices_by_network`**,
  and **`fetch_snapshot(..., include_devices=...)`** (skip device fan-out when false).
- **`POST /connectors/meraki/inventory`** — requires VisiNet **Bearer** token and
  **`X-Meraki-API-Key`** (Dashboard key; not sent as JSON). Returns `MerakiSnapshot`
  as JSON. Maps Meraki `401` → HTTP 401, other connector errors → 502.
- **`api/deps.require_user`** — shared bearer dependency; **`/auth/me`** and
  **tenant** routes refactored to use it.

### Tests

- Extended Meraki transport mocks; **`test_api_connectors`** covers inventory auth
  and mocked success path.

### Added — API connector framework (first slice)

- **Package `connectors/`** — shared errors (`ConnectorError`, `ConnectorAuthError`,
  `ConnectorHTTPError`), **`MerakiConnector`** wrapping Dashboard API v1
  (read-only `organizations` + `networks` → **`MerakiSnapshot`**), injectable
  `httpx` transport for tests.
- **`connectors/registry.py`** — catalog of connector kinds (Meraki **preview**;
  UniFi, Omada, Sophos Central **planned**) for product discovery.
- **FastAPI** — `GET /connectors/kinds` lists integrations without credentials.
- **Settings** — `api.config.Settings.visinet_version` defaults from repo root
  **`VERSION`** file (still overridable via env).

### Tests

- `tests/test_connectors_meraki.py`, `tests/test_api_connectors.py`.

---

## [Unreleased] — v0.3.0e-dev

### Added — MikroTik RouterOS `/export` text backup compare

- **New module** `parsers/mikrotik_backup.py` — parses RouterOS CLI-style exports
  (slash-sections, `key=value` props with comma-safe unquoted values). Maps
  identity, interfaces + `/ip address`, firewall filter rules, NAT (dst-nat vs
  masquerade/src-nat), static routes, local users, SNMP communities, RADIUS,
  basic IPsec peers, and `/ip service` management flags into the canonical
  `BackupConfig` model (same diff + risk pipeline as other vendors).
- **Vendor detection** — `detect_vendor()` returns `mikrotik` when
  `looks_like_mikrotik()` matches (banner + `/ip firewall` or path signatures).
- **Pipeline** — `parse_backup_text()` dispatches to `parse_mikrotik_backup()`;
  `SUPPORTED_BACKUP_VENDORS` includes `mikrotik`. `looks_like_backup()` treats
  RouterOS exports as full backups.
- **UI** — Backup support panel: MikroTik RouterOS marked full backup compare.
- **Tests** — `tests/test_mikrotik_backup.py` (parse, detect, diff, risk, pipeline).

---

## [Unreleased] — v0.3.0d-dev

### Added (v0.3.0d) — SonicWall (SonicOS) full backup compare

SonicOS CLI exports (the output of `show current-config` over SSH or the
text export from System / Settings) are now first-class citizens in
Backup Compare. Auto-detected, parsed, diffed, and risk-scored exactly
like Cisco IOS, Cisco ASA, Fortinet FortiGate, and Sophos SFOS — same
canonical model, same diff engine, same risk findings, same TXT / HTML /
JSON exports.

This completes the **four-firewall SMB pack** for the UK-first /
India-relevant roadmap: FortiGate (v0.3.0b) + Sophos (v0.3.0c) +
SonicWall (this slice). MikroTik (v0.3.0e) is next.

**New module: `parsers/sonicwall_backup.py`** — two-stage parser:

1. **Block AST** (`parse_sonicwall_blocks`) — tokenizes the CLI text into
   a flat list of top-level `SWBlock`s plus a list of global directives.
   Each block has its header (e.g. `interface`, `access-rule`,
   `address-object`), header arguments, body lines, and nested
   sub-blocks. `exit` closes the open block. The tokenizer uses
   `shlex` so quoted names with spaces (`"Web Server"`) are preserved
   intact, with a fallback to plain split when quotes don't balance.
   Top-level lines that aren't block headers (`hostname`, `domain-name`,
   `ip route`, `snmp-server community`, etc.) are kept as global
   directives — they don't open blocks.
   - **Heuristic block-vs-one-liner classifier** (`_looks_like_block_header`)
     handles SonicOS's annoying overload of header keywords:
     `snmp-server` alone opens a block, but `snmp-server community NAME RO`
     is a one-liner. `radius-server "name"` opens a block, but
     `radius-server host A.B.C.D key SECRET` is a one-liner. Same for
     `ip route ...`, etc.

2. **Section mappers** (`parse_sonicwall_backup`) — walks the AST and
   emits a canonical `BackupConfig`, **resolving address-object and
   service-object references into actual IPs and `(protocol, port)`
   pairs**. A new `access-rule from WAN to LAN` permitting SSH inbound
   to `"Jump-Host"` shows up downstream as
   `destination=192.168.1.99 port=22 protocol=tcp` — and the existing
   port-22 risk finding fires automatically with zero SonicWall-specific
   code in `risk_engine_backup.py`.

Sections parsed:

| SonicOS directive / block | Maps to BackupConfig field |
|--|--|
| `hostname X` / `domain-name X` (top-level) | hostname / domain_name |
| `interface X#` (with `zone Z`, `ip A M`, `management ...`) | interfaces (zone → nameif, public-IP marking) |
| `address-object ipv4 "NAME"` (host / network / range / fqdn) | object_groups (network) + address-resolution table |
| `address-group ipv4 "NAME"` | object_groups (network, group of address-objects) |
| `service-object "NAME"` (protocol + port-begin / port-end) | object_groups (service) + service-resolution table |
| `service-group "NAME"` | object_groups (service, first member resolved) |
| `access-rule from ZONE to ZONE` (with name + sources + destinations + services + action) | ACL rules with resolved IPs/ports |
| `nat-policy` (type, original-/translated-source/destination, original-service, in/outbound-interface) | NATRule (DNAT-as-inbound-static / SNAT) |
| `ip route DEST MASK GW IFACE [METRIC]` (top-level) | static_routes (with default-route detection) |
| `user "NAME"` (role, password, user-group "SonicWALL Administrators") | local users (Administrator / member-of-admins → priv 15) |
| `snmp-server community NAME RO` (top-level) AND `snmp-server` block with body | snmp_communities |
| `radius-server` / `tacacs-server` (top-level + block forms) | aaa_servers |
| `vpn policy "NAME"` / `vpn-policy "NAME"` (peer + ike-version + ike-encryption + ike-authentication + ike-dh-group + ipsec-encryption + ipsec-authentication + pre-shared-key) | vpn_peers (with weakest-primitive selection so weak alternates aren't masked by a strong primary) |
| `administration` (with `https-management` / `no http-management` / `ssh-management` / `no telnet-management`) | service_flags |

**Parser refinements (CLI reality)** — SonicOS exports vary by firmware
generation and by whether the blob came from `show current-config` vs a
GUI text export. The tokenizer now:

- Treats **all CLI keywords as case-insensitive** while preserving quoted
  object names exactly as shlex returns them.
- Normalizes body keys with **underscore → hyphen** and lower-case
  (e.g. `original_destination` matches `original-destination` mappers).
- Supports **`service-object tcp "Name"`** / **`service-object udp "Name"`**
  as well as **`service-object "Name"`** + body `protocol` — the service
  resolution table always keys off the true object name, not the protocol
  token.
- Parses **`subnet A.B.C.D M.M.M.M`** inside **`address-object`** (common
  alternate to `network`).
- Parses **`ip address A.B.C.D M.M.M.M`** inside **`interface`** as well as
  **`ip A.B.C.D M.M.M.M`**.
- Treats **`access-policy`** as an alias of **`access-rule`** (Gen 7-style
  naming seen in some exports).
- Reads zone context from body keys **`from-zone` / `to-zone`** (and
  **`source-zone` / `destination-zone`**) when the `from WAN to LAN` header
  form is absent.
- Accepts more source/destination field synonyms: **`src` / `src-addr` / `dst` /
  `dest` / `dst-addr`**.
- Parses a top-level **`system` … `exit`** block that wraps **`hostname` /
  `domain-name`** (common in structured exports).
- Extracts a **firmware banner hint** from leading `#` / `!` comment lines
  (`SonicOS` / `Firmware` / `Software Version`) into **`BackupConfig.version`**
  when no stronger version field exists.

**Tests** — deferred to a follow-up slice per project workflow; full suite
regression: **214/214** passing after tokenizer + mapper changes.

**Crypto normalization** — SonicOS uses hyphenated tokens (`aes-256`,
`sha-256`) while FortiGate uses unhyphenated (`aes256`, `sha256`). The
parser normalizes both to the canonical unhyphenated form so the diff
engine fingerprints match across vendors and the existing weak-crypto
risk finding fires identically.

**Vendor detection** — `parsers/vendor_detect.py` updated:
- New `SONICWALL_MARKERS` list (`address-object ipv4`, `access-rule from`,
  `nat-policy`, `ike-encryption`, `ike-dh-group`, `https-management`,
  `snmp-server community`, …).
- New `sonicwall` return value from `detect_vendor()`.
- **Disambiguation guard**: SonicOS shares some keywords with Cisco IOS
  (`interface`, `ip route`). The detector requires a strong SonicWall-
  specific lead (`address-object ipv4` / `access-rule from` /
  `nat-policy` / `ike-encryption`) AND a marker score of ≥3 AND
  outscoring Cisco IOS / ASA / FortiGate. So a Cisco IOS config with a
  stray "ssh-management" string in a banner won't get misrouted.
- `vendor_display_name("sonicwall")` → `"SonicWall (SonicOS)"`.

**Pipeline wiring** — `backup_pipeline.parse_backup_text()` now
dispatches to `parse_sonicwall_backup()` when the vendor detector returns
`sonicwall`. `SUPPORTED_BACKUP_VENDORS` updated to include `"sonicwall"`.
`looks_like_backup()` heuristic now also recognizes `address-object `,
`access-rule `, and `nat-policy` as block markers so SonicOS exports pass
the "this is a backup, not just a few rules" gate.

**Palo Alto messaging** — the Palo Alto stub now explicitly says it has
been *deprioritized* (was previously "planned for v0.3.0d"). The current
SMB/MSP wedge is FortiGate + Sophos + SonicWall + MikroTik; PAN-OS is
enterprise-focused and doesn't move the wedge.

**UI** — Backup support panel updated:
- SonicWall (SonicOS) → "Full backup compare (access-rule + address-object /
  service-object resolution, NAT policies, IPsec VPN, administration flags)"
- MikroTik RouterOS → "Planned v0.3.0e (lowest-cost-per-value parser;
  large India footprint)"
- Palo Alto PAN-OS → "Deprioritized — enterprise vendor, not SMB-relevant"

**Tests** — deferred. The user explicitly asked for the parser to be
shipped fully before tests are written. A `tests/test_sonicwall_backup.py`
file will be added in the next pass with the same shape as
`test_fortigate_backup.py` and `test_sophos_backup.py`: realistic CLI
fixtures, address/service-table resolution checks, every section mapper,
diff-engine round-trips for added admin / default SNMP community / new
inbound NAT / weak IPsec peer / telnet-enabled flag flip, risk-engine
Block-decision check, and pipeline e2e.

### Roadmap (unchanged)
- **v0.3.0e** — MikroTik RouterOS `/export` parser
- **v0.4.0** — Backup history per tenant + per-device drift baselines
- **v0.4.x** — Separate connector framework for API-driven platforms
  (Meraki / UniFi / Omada / Sophos Central / FortiManager)

---

## [v0.3.0c-dev]

### Added (v0.3.0c) — Sophos Firewall (SFOS / XG) full backup compare

Sophos SFOS XML backups are now first-class citizens in Backup Compare.
Auto-detected, parsed, diffed, and risk-scored exactly like Cisco IOS,
Cisco ASA, and FortiGate — same canonical model, same diff engine, same
risk findings, same TXT / HTML / JSON exports.

**Strategic context**: this is the first vendor delivered after a
deliberate roadmap pivot from "Palo Alto next" to "Sophos next" based on
UK-first / India-relevant SMB market data. Sophos and FortiGate together
cover the strongest SMB firewall segment in both target markets.

**New module: `parsers/sophos_backup.py`** — two-stage parser:

1. **XML walker** (`_parse_xml_root`) — uses Python's stdlib
   `xml.etree.ElementTree` with namespace stripping. Tolerates both the
   raw `<Configuration>` shape (extracted from a backup `.tar`) and the
   API `<Response><Configuration>...</Configuration></Response>` wrapper
   shape returned by the SFOS XML API. Malformed XML degrades gracefully
   to a Low-confidence `BackupConfig` with parse warnings.
2. **Section mappers** (`parse_sophos_backup`) — walks the XML tree and
   emits a canonical `BackupConfig`, **resolving `<IPHost>` and `<Services>`
   references into actual IPs and `(protocol, port)` pairs** so the
   existing diff/risk engines see the same shape they do for every other
   vendor. A new SSH-inbound `<FirewallRule>` referencing
   `<Network>JUMP-HOST</Network>` and `<Service>SSH</Service>` shows up
   downstream as `destination=192.168.10.99 port=22 protocol=tcp` — and
   the existing port-22 risk finding fires automatically.

Sections parsed:

| Sophos XML element | Maps to BackupConfig field |
|--|--|
| `<System>` (Hostname, SFOSVersion, DeviceName) | hostname, version |
| `<Interface><Configuration>` | interfaces (with `<Zone>` → nameif, public-IP marking) |
| `<IPHost>` | object_groups (network) + address-resolution table |
| `<IPHostGroup>` | object_groups (network, group of `<Host>`s) |
| `<Services>` | object_groups (service) + service-resolution table |
| `<FirewallRule>` (Name, Action, NetworkPolicy/{Source,Destination}{Networks,Zones}/Services) | ACL rules with resolved IPs/ports |
| `<NATRule>` (TranslatedDestination + InboundInterface + OriginalServices) | NATRule (inbound static / port-forward) |
| `<StaticRoute>` (Destination + Netmask + Gateway + Interface) | static_routes (with default-route detection) |
| `<Login>` / `<User>` (Profile=Administrator → priv 15) | local users |
| `<SNMPCommunity>` (Community is the secret string, Name is the label) | snmp_communities |
| `<RADIUSServer>` / `<TACACSServer>` | aaa_servers |
| `<IPSecConnection>` (Encryption / AuthHash / DHGroup) | vpn_peers (with weak-crypto detection) |
| `<SystemServices>` (SSHv1, Telnet, HTTP, HTTPS) | service_flags |

**Service-name translation** — built-in Sophos services (`HTTPS`, `SSH`,
`RDP`, `SMB`, `LDAP`, `NETBIOS-*`, `Any`) are pre-loaded so policies
without a custom `<Services>` definition still resolve. Unknown services
fall through with `service:NAME` for traceability.

**Bugfix in scaffolded parser** — the `SystemServices` parser used
`http = _enabled("HTTP") or _enabled("WebAdminHTTP")` which collapsed a
legitimate `False` (HTTP explicitly disabled) into `None`. Replaced with
a `_first_known()` helper that returns the first non-None tag value, so
Disable/Enable distinguish correctly. Also fixed an
`Element` boolean-truthiness `DeprecationWarning` in firewall-rule parsing.

**Pipeline wiring** — `backup_pipeline.parse_backup_text()` already
dispatches to `parse_sophos_backup()` when the vendor detector returns
`sophos`. Vendor detection routes lowercase `<config>` (PAN-OS) and
capital `<Configuration>` (Sophos) correctly so the two XML formats
don't shadow each other. `SUPPORTED_BACKUP_VENDORS` updated.

**UI** — Backup support panel lists Sophos as full backup compare:
*"FirewallRule + IPHost / Services resolution, NAT, IPsec, SystemServices flags"*.

**Tests** — 28 in `tests/test_sophos_backup.py` covering:
- Detection (Sophos vs Palo Alto XML disambiguation, `_looks_like_sophos`,
  `looks_like_backup` heuristic).
- XML walker (root unwrapping for the `<Response>` API shape).
- Address-table resolution (IP / Network / Any / IPHostGroup with member
  resolution).
- Service-table (built-ins + custom).
- Each section mapper (hostname + SFOSVersion, interfaces with
  Zone-as-nameif and public-IP marking, FirewallRule with name-resolved
  IPs and protocol/port, DNAT-as-inbound-static-NAT, default-route
  detection, Administrator-profile-as-priv-15, SNMPCommunity with
  secure community string, RADIUS with shared-secret-present, IPsec
  strong-crypto detection, address/service object_groups,
  SystemServices flags including HTTP=Disable → False).
- Diff engine (added admin `rogue`, default `public` SNMP community,
  new RDP DNAT, new weak IPsec peer, telnet_enabled flag flip).
- Risk engine (Block decision; titles include "privilege-15"/"rogue",
  "public"+"snmp", "weak", "telnet").
- Pipeline (e2e Block on realistic change, Allow on identical backups,
  errors on empty text, minimal config still parses, malformed XML
  gracefully degrades to Low confidence + warnings).

**Result**: 214/214 tests pass (was 186/186 before this slice).

### Roadmap update
- **v0.3.0d** — SonicWall TZ parser (text export, UK SMB)
- **v0.3.0e** — MikroTik RouterOS `/export` parser (lowest-cost-per-value, India footprint)
- **v0.4.0** — Backup history per tenant + per-device drift baselines
- **v0.4.x** — Separate connector framework for API-driven platforms
  (Meraki / UniFi / Omada / Sophos Central / FortiManager)

Palo Alto PAN-OS XML support has been **deprioritized** from the roadmap
(formerly v0.3.0c). Real SMB usage in UK + India is dominated by
Fortinet, Sophos, SonicWall, and MikroTik; PAN-OS is mostly an
enterprise vendor and doesn't move the SMB/MSP wedge.

---

## [v0.3.0b-dev]

### Added (v0.3.0b) — Fortinet FortiGate full backup compare

FortiGate `.conf` exports are now first-class citizens in Backup Compare.
Auto-detected, parsed, diffed, and risk-scored exactly like the Cisco IOS /
ASA path — same canonical model, same diff engine, same risk findings, same
TXT / HTML / JSON exports.

**New module: `parsers/fortigate_backup.py`** — two-stage parser:

1. **Block AST** (`parse_fortigate_blocks`) — turns raw text into a list of
   top-level `FGBlock`s. Each block has `settings` (for blocks like
   `system global` with no `edit` rows) and `entries` (for tables like
   `firewall policy`). Each entry has its own `settings` and `subblocks`
   for nested `config ...` inside an `edit ...`. Every value is normalized
   to `List[str]` so single-vs-multi-value `set` lines are shape-stable
   downstream (`set hostname "FG"` → `["FG"]`,
   `set proposal aes256-sha256 aes128-sha1` → `["aes256-sha256", "aes128-sha1"]`).
2. **Section mappers** (`parse_fortigate_backup`) — walks the AST and emits
   a canonical `BackupConfig`, **resolving `firewall address` and
   `firewall service` references into actual IPs and `(protocol, port)`
   pairs** so the existing diff/risk engines see the same shape they do
   for Cisco IOS / ASA. A new SSH-inbound policy shows up as
   `destination=10.20.30.99, port=22, protocol=tcp` (not as
   `destination=MGMT-JUMP, service=service:SSH`), so the existing port-22
   / public-IP risk findings fire automatically.

Sections parsed:

| FortiGate section | Maps to BackupConfig field |
|--|--|
| `system global` | hostname, timezone, admin port |
| `system interface` | interfaces (with `allowaccess` flags + public-IP marking) |
| `firewall policy` | ACL rules (canonical dict; expanded src×dst×service) |
| `firewall address` | object_groups (network) |
| `firewall addrgrp` | object_groups (network, multi-member) |
| `firewall service custom` | object_groups (service) |
| `firewall vip` | NAT rules (inbound port-forward) |
| `router static` | static_routes (with default-route detection) |
| `system admin` | local users (privilege from accprofile = super_admin → 15) |
| `system snmp community` | snmp_communities (with hosts-ACL detection) |
| `user radius` / `user tacacs+` | aaa_servers |
| `vpn ipsec phase1-interface` | vpn_peers (proposal parsed for weak-crypto) |
| `system console` / `system http` / interface allowaccess | service_flags |

**Service-name translation** — built-in FortiGate services (`HTTPS`, `SSH`,
`RDP`, `SMB`, `LDAP`, `NETBIOS-*`, etc.) are translated to canonical
`(protocol, port)` pairs so the diff engine and risk engine can flag
"new RDP exposure" or "new SMB inbound" without vendor-specific code.
Unknown services keep their raw name in the rule (`service:custom-thing`)
for traceability.

**Pipeline & UI wiring** — `backup_pipeline.parse_backup_text()` now
dispatches to `parse_fortigate_backup()` when the vendor detector returns
`fortigate`. The Backup support panel was updated: FortiGate moves from
"Detection only" to "Full backup compare". The Cisco-only error message
now also lists FortiGate as a recognized vendor.

**Tests** — 26 new in `tests/test_fortigate_backup.py` covering:
- Block AST (nested `config / edit / next / end`, quoted multi-word values,
  multi-value `set` returning lists, `unset` clearing fields).
- Address-table resolution (ipmask /32 → bare IP, ipmask /N → CIDR,
  0.0.0.0/0 → "any") and service-table (HTTPS/SSH/RDP built-ins + custom).
- Detection (`detect_vendor` returns `fortigate`, `_looks_like_fortigate`
  works, `looks_like_backup` heuristic accepts FortiGate text).
- Each section mapper (hostname + version from `#config-version=`,
  interfaces with public-IP marking + `alias`-as-nameif, policy with
  name-resolved IPs, VIP-as-static-NAT, default-route detection,
  admin priv-15-from-accprofile + ENC password, SNMP, VPN phase1 strong
  crypto, address/service object_groups).
- Diff engine (added admin `rogue`, default `public` SNMP, new SSH VIP,
  new weak VPN peer).
- Risk engine (Block decision; titles include "privilege-15 user",
  "public" + "snmp", "22", "weak"; severity_counts.High ≥ 3).
- Pipeline (e2e Block on realistic change, Allow on identical backups,
  errors on empty text, minimal config still parses).

**Quality wins**: address-object resolution means cross-vendor risk
findings work without any FortiGate-specific code in the risk engine.
The diff engine sees `destination=10.20.30.99 port=22 protocol=tcp`
regardless of whether the change came from a Cisco ACL or a FortiGate
policy that referenced an address object called `MGMT-JUMP` and a service
called `SSH`.

**Result**: 186/186 tests pass (was 160/160 before this slice).

### Roadmap (unchanged)
- **v0.3.0c** — Palo Alto PAN-OS XML parser
- **v0.3.0d** — backup history per tenant + topology-driven blast radius

---

## [v0.3.0a-dev]

### Fixed (v0.3.0a) — Twin Reports jitter & download discoverability

**Digital Twin → Reports tab no longer jitters.** Root cause: every Streamlit
rerun (any click, scroll, or keystroke on the page) triggered five JSON file
parses on disk — `bootstrap_seed_data()` reading three seed snapshots,
`load_all_settings()` reading the tenant settings file, and
`load_snapshot()` reading the active tenant's snapshot. This produced visible
re-render flicker, especially noticeable on the Reports tab where the
dataframe re-rendered in the cycle.

Changes:
- `bootstrap_seed_data()` is now gated behind a session-state flag and runs
  exactly once per session.
- New `_cached_settings_map()` and `_cached_snapshot()` helpers in
  `twin/ui.py` — settings and snapshots are loaded once per session and
  cached in `st.session_state`. New `_invalidate_twin_caches()` is called
  after Run Snapshot Refresh, Add Client, and Delete Tenant so cache
  consistency is preserved.

**Twin → Reports tab is now actually useful.** Previously: bare CSV download.
Now:
- 4 summary metric cards (devices · network health · open alerts · "hot
  resources" count of devices over 85% CPU/Mem/Storage).
- Stable-height inventory table (`height=320`) — no more scroll-bar
  pop-in/out causing layout shift.
- Vendor + role composition tables side by side.
- Three export formats: **CSV** (inventory), **Markdown** (full network
  summary report with metric rollup, vendor/role distribution, inventory
  table, and topology links), and **JSON** (full snapshot for external
  pipelines).
- Helpful pointer back to **Network Topology → Export Change Report** for
  per-device drill-down.

**Config Compare download buttons are now prominent.** Previously a single
row at the bottom of results — easy to miss after a long results list.
Now: **TXT + HTML buttons appear in the same row as the rollout decision
banner** (right at the top of results) AND remain at the bottom for
consistency. Same treatment for **Backup Compare**: TXT + HTML + JSON
download row directly under the executive summary card.

### Tests
- 14 new in `tests/test_twin_reports_helpers.py` covering the inventory
  summarizer (device counts, status, vendor/role aggregation, high-resource
  flagging, averages, empty-snapshot safety), inventory row builder
  (column shape + missing-optional-field fallback), Markdown report
  (header, summary, inventory table, empty case, topology links), JSON
  payload (round-trip, ISO timestamp), and backup-export payload
  consistency across calls.
- Total tests: **160 passing** (up from 146).

### Changed (v0.3.0a) — Navigation consolidation

The sidebar collapsed from 7 items to 3, so users never see an empty
placeholder tab. Risk findings now live next to the change that produced
them; blast radius lives next to the network it affects.

**Sidebar (before → after)**
- Before: Dashboard · Config Compare · Risk Findings · Blast Radius · Reports · Digital Twin · License & Account
- After:  **Config Compare** (default) · **Digital Twin** · **License & Account**

**What moved where**
- Risk Findings → inline inside **Config Compare** results.
- Blast Radius → new **Digital Twin → Impact** tab. Pulls findings from the
  most recent Config Compare run; shows asset count, severity rollup,
  exposure breakdown, and per-finding details.
- Reports / Export → inline at the bottom of Config Compare results
  (TXT + HTML for quick rule, TXT + HTML + JSON for backup compare).
- Dashboard summary cards → inline at the top of Config Compare results
  (overall risk, score, high-finding count, affected assets, added /
  modified / removed counts).

**New module: `twin/ui_impact.py`** — owns the Impact tab. Forward-compatible
with v0.3.0d's planned topology-driven blast radius (it already accepts the
twin snapshot it'll need then).

**Tests** — 9 new in `tests/test_ui_consolidation.py` covering backup TXT /
HTML / JSON exporters (including HTML escaping of unsafe hostnames), the
Impact-tab asset rollup, and a guard test asserting `app.py` no longer has
the deleted standalone render functions. Total tests: **146 passing**
(up from 137).

### Added (v0.3.0a) — Full firewall backup compare

The pivot from "paste a few rules" to **upload an entire firewall backup**. This
is the change that turns Config Compare from a demo into a business-grade tool.

**Vendor-aware backup ingestion**
- `parsers/backup_model.py` — canonical, vendor-agnostic section model
  (`BackupConfig`) with dataclasses for interfaces, NAT, static routes, local
  users, SNMP communities, AAA servers, VPN peers, object-groups, and
  hardening service flags. `is_public_ipv4()` helper for RFC1918 / loopback /
  link-local / multicast classification.
- `parsers/vendor_detect.py` — heuristic auto-detection across Cisco IOS,
  Cisco ASA, FortiGate, and Palo Alto XML.
- `parsers/cisco_ios_backup.py` — full-config IOS / IOS-XE parser:
  hostname, domain-name, version, interfaces (including `ip access-group`
  binding and public-IP marking), static routes (with default-route detection),
  NAT (static + dynamic + PAT), local users (privilege + secret type),
  SNMP communities (incl. default-community and ACL-binding awareness),
  RADIUS / TACACS+ servers (legacy + modern syntax), ISAKMP policies,
  service-hardening flags (`service password-encryption`, `ip http server`,
  `transport input telnet/ssh`, `ip ssh version`, `cdp run`, `ip source-route`,
  syslog destinations), object-groups.
- `parsers/cisco_asa_backup.py` — ASA / ASA-X parser that reuses IOS section
  parsers and adds: ASA-style flat ACLs (`access-list NAME extended permit ...`),
  object-NAT (`object network NAME / nat (...) static ...`), twice-NAT,
  enable-password as a synthetic privilege-15 user, nameif / security-level
  awareness on interfaces.

**Section-aware diff + risk**
- `diff_engine_backup.py` — section-by-section diff producing per-section
  added / removed / modified lists, plus a service-flags delta and a metadata
  delta (hostname / domain / version). ACL diff still flows through the existing
  `diff_engine.compare_rules` so v0.1.0 risk / blast-radius logic is unchanged.
- `risk_engine_backup.py` — cross-section risk findings with vendor-agnostic
  rules: new privilege-15 users, default SNMP communities (`public`, `private`),
  read-write SNMP, default-route changes, port-forwards on sensitive ports
  (22, 23, 3389, 445), new public-IP interfaces, removed inbound ACLs, weak
  VPN crypto (DES/3DES, MD5, DH 1/2/5), telnet enabled, SSHv1, plain HTTP
  management, password-encryption disabled, IP source-routing, AAA-server
  removed, cleartext (Cisco type 0) passwords. Severity-rolled-up
  Block / Review / Allow deploy decision.
- `backup_pipeline.py` — single entry point: detect vendor, parse both backups,
  diff sections, score risk, decide. `looks_like_backup()` heuristic auto-routes
  pasted full configs into backup mode.

**UI**
- `ui_backup_compare.py` — Streamlit renderer with executive-summary card
  (vendor + decision + severity counts + per-section change table), a
  flat risk-findings table, and per-section drill-down tabs covering
  Interfaces / ACLs / NAT / Static Routes / Users / SNMP / AAA / VPN Peers /
  Object Groups / Service Hardening / Metadata.
- `app.py` — Config Compare now offers two modes: **Backup compare (full
  config)** (default, recommended) and **Quick rule check (paste rules)**
  (the original v0.1.x flow, fully preserved). The mode auto-selects "Backup"
  when either pasted/uploaded blob looks like a full running-config.
  A "Backup support status" panel shows which vendors are deeply parsed today.

**Tests**
- `tests/test_backup_compare.py` — 38 new tests covering vendor detection,
  Cisco IOS section parsing (hostname, users, interfaces with public-flag,
  ACLs, default-route, SNMP, RADIUS, ISAKMP, service flags, NAT static),
  Cisco ASA section parsing (nameif + security-level, object NAT, named ACL,
  enable-password user), the diff engine (added users, added static NAT,
  default-route change, telnet flag flip, summary counts), the risk engine
  (priv-15 user, default SNMP, port-forward 3389, telnet, cleartext password,
  weak VPN crypto), full pipeline blocking on no-section input, and the
  `is_public_ipv4` helper.
- Total test count: **137 passing** (up from 99).

### Roadmap

- **v0.3.0b** — FortiGate `.conf` backup parser (block format).
- **v0.3.0c** — Palo Alto PAN-OS XML parser (security policies + addresses).
- **v0.3.0d** — Backup-compare report exporter (text + HTML) and backup
  history per tenant in the Digital Twin.

### Preserved
- v0.1.x Quick Rule Check is fully intact behind the mode toggle. Existing
  parser, diff, risk, blast-radius, and recommendation pipelines are reused
  unchanged — including all 99 prior tests.

---

## [Unreleased] — v0.2.2-dev

### Added (v0.2.2 in progress) — Cisco IOS depth
- **`parsers/cisco_ios.py`** — production-grade Cisco IOS / IOS-XE ACL parser:
  - Numbered standard ACLs (1-99, 1300-1999) and extended ACLs (100-199, 2000-2699)
  - Named ACLs (`ip access-list standard|extended NAME` blocks)
  - Wildcard mask → CIDR conversion (with non-contiguous fallback)
  - Port operators: `eq`, `gt`, `lt`, `neq`, `range`
  - Object-group references flagged with `unresolved_object_group=True`
  - Heuristic auto-detection (`_looks_like_cisco_ios`)
- **`parser_utils.parse_config_text`** now tries Cisco IOS first when markers
  are detected; falls back to legacy line-by-line for other formats.
- **`detect_format_type`** reports "Cisco IOS / IOS-XE".
- 26 new tests covering wildcard maths, ACE forms, named-block boundaries,
  object-group flagging, and integration with the existing pipeline.
- Total test count: **99 passing**.

### Updated
- Legacy `test_parse_cisco_acl` and `test_detect_mixed_format` now expect
  the richer `cisco_ios` format type. The new parser is a strict superset
  of the old `cisco_acl` subset — all v0.1.0 inputs continue to parse.

## [Unreleased] — v0.2.1-dev

### Added (v0.2.1 in progress)
- **License & Account page** in Streamlit. Shows current plan, tenants/seats
  used, plan comparison cards (Pilot / Starter / Pro), and contact CTA.
- **Add Client flow** in Digital Twin. Popover next to the tenant selector lets
  the operator create a new tenant with name, network range, and notes.
- **Delete tenant** (Danger Zone) in Digital Twin Settings, with name-confirm
  guard. Seed/demo tenants are protected.
- `licensing/` package — plan catalogue (`PlanDefinition`, `get_plan`, `list_plans`).
- `twin.storage.create_tenant` and `delete_tenant` with empty-snapshot
  bootstrapping for new tenants.
- Plan-aware tenant cap on Add Client (popover disables when at limit).
- Tests: 8 for tenant CRUD + 7 for licensing (full suite now **73 passing**).

## [Unreleased] — v0.2.0-dev

### Goal
Move from MVP to pilot-ready SaaS foundation **without disrupting v0.1.0 functionality**.

### Added
- Project structure for SaaS layer: `api/`, `auth/`, `db/`, `parsers/`, `collector/`, `frontend/`, `deploy/`.
- FastAPI backend skeleton with health, auth, and tenant routes.
- Supabase integration (Postgres + Auth) with mock-mode fallback for local dev.
- Database schema: organizations, tenants, devices, baselines, decisions, licenses.
- Streamlit login gate (auth required to access analyzer + twin tabs).
- Updated README with new setup flow and architecture overview.

### Architecture decisions
- **Hybrid stack**: FastAPI backend + Next.js public surface (landing, auth, billing) + Streamlit retained for operational UI.
- **Auth**: Supabase Auth.
- **Hosting (target)**: Render or Railway for SaaS, Docker for on-prem collector.
- **Scanning topology**: on-prem collector deployed at customer premises; SaaS pulls results.
- **Pilot scope**: 1–3 MSP early adopters.

### Constraints
- v0.1.0 must keep working through v0.2.0 development.
- New SaaS code is additive; no existing modules are moved or renamed in v0.2.0.

### Fixed
- README run commands now use the `py -m <tool>` form so commands work on
  Windows even when Python's `Scripts/` directory is not on PATH (the default
  state on most Windows installs). Verified API starts and `/health/`
  returns `200 OK`.

---

## [0.1.0] — 2026-04 (Baseline MVP)

### Tracks delivered
1. **Config Change Analyzer**: parse → diff → risk / blast radius / ACL sequence → recommendations → rollout decision → text/HTML reports.
2. **Digital Twin**: multi-tenant inventory with discovery (VMware mock + real, SNMP mock + real, SSH read-only enrichment), structured drift diff, change scoring, risk narratives, baselines (SHA-256 signed), per-device approvals, decision history, change reports.

### Stack
- Streamlit (UI)
- pandas, streamlit-agraph
- pyvmomi (optional), pysnmp (optional), paramiko (optional)
- File-based JSON persistence under `data/twin/`

### Tests
- 9 pytest files covering parser, network utils, blast radius, dashboard summary, decision engine + calibration, demo regression, service catalog. **48 tests passing** as of v0.1.0 freeze.

### Known limitations carried into v0.2.0
- No automated test coverage for `twin/` module.
- Tenant credentials stored in plain JSON (`data/twin/tenant_settings.json`).
- No authentication, multi-user isolation, or SaaS deployment.
- Generic parser only; no full vendor-specific config parsers yet.
- File-based storage (not multi-user safe).

### Stability fixes (April 2026)
- Fixed Config Compare jittering caused by `st.button("Analyze")` early-return pattern.
- Fixed file-uploader `.read()` consuming bytes on rerun, blanking text areas.
- Fixed `twin/ui.py` storing the `run_discovery_for_tenant()` dict where a `TwinSnapshot` was expected.
- Added defensive `None` check on snapshot loading.
