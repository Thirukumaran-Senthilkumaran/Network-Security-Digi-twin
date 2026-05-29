# VisiNet

**Configuration risk analysis + network digital twin for MSPs.**
**Current version: 0.4.1-dev** — see [CHANGELOG.md](./CHANGELOG.md).

VisiNet helps MSPs and SMB IT teams answer two questions:

1. **Before a change goes live** — *Is this firewall / ACL change risky? Should we block, review, or approve?*
2. **After deployment** — *Did anything drift from the approved baseline? Who approved what, when, and why?*

---

## What's in v0.4.1-dev

VisiNet is evolving from a single-machine MVP (v0.1.0) into a **pilot-ready SaaS** without disrupting the existing Streamlit demo flow.

| Layer | Purpose | Status |
|-------|---------|--------|
| **Streamlit UI** (`app.py`, `twin/`) | Operational pages — config compare, twin tabs | ✅ Stable from v0.1.0 |
| **Backup-aware Config Compare** (`parsers/`, `backup_pipeline.py`, `ui_backup_compare.py`) | Full Cisco IOS, Cisco ASA, Fortinet FortiGate, Sophos SFOS / XG, SonicWall (SonicOS), **and MikroTik RouterOS** backup ingestion, section diff, cross-section risk findings | ✅ v0.3.0e+ |
| **FastAPI backend** (`api/`) | REST — health, auth, tenants, connectors, **collector key lifecycle**, **heartbeat**, **idempotent snapshot ingest**, collector status | 🟡 v0.4.x |
| **Supabase Auth + Postgres** (`auth/`, `db/`) | Cloud auth + multi-tenant database | 🟡 Mock-mode fallback from v0.2.0 |
| **License & Account** (`licensing/`, `app.py`) | Plan catalogue + pricing cards | ✅ v0.2.1 |
| **Tenant CRUD** (`twin/storage.py`) | Add / delete client environments | ✅ v0.2.1 |
| **MikroTik RouterOS parser** | `/export` text ingestion | ✅ v0.3.0e |
| **API connector framework** (`connectors/` — Meraki preview; UniFi / Omada / Sophos Central planned) | Cloud dashboards → normalized inventory snapshots + **`POST .../meraki/inventory`** | 🟡 v0.4.1 |
| **On-prem collector** (`collector/`) | Customer-installed Docker scanner with mandatory **VMware + SNMP** cycle, retry, offline spool, API push | 🟡 Pilot v1 |
| **Public Next.js surface** (`frontend/`) | Landing, pricing, account, license pages | 🟦 Planned v0.5.0 |
| **Deploy** (`deploy/`) | `render.yaml` + API/Streamlit/collector Dockerfiles | 🟡 Pilot v1 |
| **AI Insights** (`ai/`) | OpenAI-powered streaming narrative on Config Compare (Backup + Quick) and Digital Twin per-device drift, with copy-markdown export for change tickets | 🟡 v0.4.2 Beta |

---

## Two product tracks

### 1. Config Compare (firewall / router backup risk)
Two complementary modes:

**Backup compare (recommended, v0.4.1)** — upload two **full** running-configs
and VisiNet parses every section that matters: interfaces (with public-IP
flagging), ACLs (Cisco IOS / ASA named-ACLs / FortiGate firewall policy /
Sophos `<FirewallRule>` / SonicOS `access-rule`), NAT (incl. ASA object-NAT,
twice-NAT, FortiGate VIPs / port-forwards, Sophos DNAT, SonicOS
`nat-policy`, MikroTik dst-nat / masquerade), static routes, local users, SNMP communities, RADIUS /
TACACS servers, ISAKMP / IPsec phase1 VPN
proposals, service-hardening flags (telnet, SSH version, password-encryption,
HTTP server, source-routing), and object-groups. It then diffs every section,
surfaces cross-section risk findings (new privilege-15 user, default SNMP
community, port-forward exposing 22/3389/445, weak VPN crypto, telnet
re-enabled, etc.), and rolls everything up into a Block / Review / Allow
deploy decision.

Backup-compare vendor support today:
| Vendor | Status |
|--------|--------|
| Cisco IOS / IOS-XE | Full backup compare |
| Cisco ASA | Full backup compare (object NAT, twice-NAT, named ACLs) |
| Fortinet FortiGate | Full backup compare (firewall policy, address objects, VIPs, admins, SNMP, IPsec phase1) |
| Sophos Firewall (SFOS / XG) | Full backup compare (FirewallRule with IPHost / Services resolution, DNAT, IPsec, SystemServices flags) |
| SonicWall (SonicOS) | Full backup compare (access-rule + address-object / service-object resolution, NAT policies, IPsec VPN, administration flags) |
| MikroTik RouterOS | Full backup compare (`/export`: firewall filter, NAT, routes, interfaces, users, SNMP, RADIUS, IPsec peers, services) |
| Palo Alto PAN-OS | Deprioritized (enterprise vendor, not SMB-relevant) |

**Quick rule check (v0.1.x)** — paste a handful of policy-style rules
(`rule 1 allow 10.0.0.0/24 192.168.1.10 443`, `access-list 100 permit ...`)
for a fast spot check. Diff + risk + blast-radius + recommendations + Block
/ Review / Allow decision. Same pipeline as the original MVP.

**Try Backup Compare:** copy `tests/test_backup_compare.py` fixtures
`cisco_ios_baseline` and `cisco_ios_changed` (or any pair of `running-config`
exports) into the two upload slots, leave the mode on **Backup compare**,
and click **Run Backup Compare** — you'll get a section-by-section view
with explicit Block reasoning.

You'll get a "new public-facing SSH exposure" risk finding and a "Review Before Rollout" decision.

### 2. Digital Twin (network state + drift)
Multi-tenant inventory with:
- Discovery (mock today; on-prem collector for SNMP / MAC / routing / SSH in v0.4.0)
- Topology graph
- **Impact** tab — topology-driven blast radius from live twin graph
  (components, articulation points, per-device impact tiers)
- Baselines (SHA-256 signed)
- Structured drift diff (interfaces, routes, services, OS, hostname)
- Risk narratives + per-device approvals
- Decision history (promote / reject / clear), append-only
- Per-device change report

### Navigation (v0.3.0a)

The sidebar is now three focused destinations — no empty-by-default tabs.

| Tab | Contains |
|-----|----------|
| **Config Compare** *(default)* | Mode toggle (backup vs quick rule) · executive summary · risk findings · ACL warnings · recommendations · TXT / HTML / JSON export |
| **Digital Twin** | Tenant selector · Overview · Topology · **Impact** · Reports · Settings (incl. Add Client / Danger zone) |
| **License & Account** | Plan, usage, pricing cards, upgrade contact |

Risk findings live next to the change that produced them. Blast radius lives
next to the network it affects.

---

## Quick start (Windows / PowerShell, no Supabase needed)

> All commands below use `py -m <tool>`.
> This is the **safe form** on Windows — it works whether or not Python's
> `Scripts/` folder is on your PATH. (If you've added Scripts to PATH you can
> drop the `py -m` prefix.)

```powershell
# 1. Clone
git clone <your-fork>
cd visinet-mvp

# 2. Install — minimal MVP install (fastest path)
py -m pip install -r requirements-mvp.txt

# 3. Run Streamlit (auth gate is OFF by default)
py -m streamlit run app.py
```

Open http://localhost:8501. The app behaves exactly like v0.1.0.

To install the **full stack including SaaS layer**:

```powershell
py -m pip install -r requirements.txt
```

To run the **API backend** (mock-mode, no Supabase needed):

```powershell
py -m uvicorn api.main:app --reload --port 8000
# Health check: http://localhost:8000/health/
```

### macOS / Linux

```bash
python3 -m pip install -r requirements.txt
python3 -m streamlit run app.py
python3 -m uvicorn api.main:app --reload --port 8000
```

---

## Enable login (mock or real)

VisiNet ships with a Streamlit login gate that respects an env flag.

```bash
# Copy the example env file
cp .env.example .env
```

In `.env`:

```env
STREAMLIT_REQUIRE_AUTH=true   # turn login on
# Leave Supabase keys blank for mock mode (any email/password works)
SUPABASE_URL=
SUPABASE_ANON_KEY=
```

Restart Streamlit. You'll now see a login screen.

To go from mock to real:

1. Create a Supabase project at https://supabase.com (free tier).
2. SQL Editor → paste `db/schema.sql` → run.
3. Copy `Project URL`, `anon key`, `service_role key` into `.env`.
4. Restart the API and Streamlit.

That's it — auth, RLS-protected multi-tenant DB, ready.

---

## Enable AI Insights (OpenAI)

VisiNet ships an opt-in AI panel that turns structured diffs + risk findings +
deploy decisions into a plain-English briefing for the on-call engineer. It
runs in **three places**:

1. **Config Compare → Backup compare** — narrative under the cross-section
   risk findings.
2. **Config Compare → Quick rule check** — narrative under the recommendations
   table.
3. **Digital Twin → Topology → device selector → Drift Analysis** — narrative
   for both *vs Previous Snapshot* and *vs Approved Baseline* drift.

The narrative **streams in live** (token-by-token) via `st.write_stream`, and a
**Copy markdown / Download .md** expander appears under each finished briefing
so you can paste it straight into a Jira / ServiceNow / Linear change ticket.

The feature is **opt-in**. When `OPENAI_API_KEY` is not set, the panel renders a
"How to enable" hint and nothing else changes.

```env
# In your .env
OPENAI_API_KEY=sk-...
OPENAI_MODEL=gpt-4o-mini      # optional; default is gpt-4o-mini (cost-effective)
VISINET_AI_ENABLED=true        # master switch (default: true)
```

Then:

```powershell
py -m pip install -r requirements.txt
py -m streamlit run app.py
```

**Privacy:** VisiNet sends only the **structured change summary** (vendor,
section counts, severity counts, finding titles + recommendations, deploy
decision, or per-device drift category counts and findings) to OpenAI. Raw
configuration text never leaves your machine. Each generated narrative is
cached per change pair / per device in `st.session_state` so reruns don't
re-bill the API; **Regenerate** and **Clear** controls are exposed, and the
exact payload sent to the model is viewable in a debug expander under every
panel.

---

## Project layout (v0.2.0-dev)

```
visinet-mvp/
├── app.py                       # Streamlit entry (operational UI)
├── analysis_pipeline.py         # Config compare orchestrator
├── parser_utils.py              # Generic rule parser (vendor parsers in parsers/)
├── diff_engine.py               # ACL rule diff
├── risk_engine.py               # Risk findings
├── decision_engine.py           # Rollout decision
├── twin/                        # Digital Twin module (discovery, drift, decisions)
├── api/                         # FastAPI backend (NEW v0.2.0)
│   ├── deps.py                  # Shared auth dependencies (v0.4.1)
│   ├── main.py
│   ├── config.py
│   └── routes/
│       ├── health.py
│       ├── auth.py
│       ├── tenants.py
│       └── connectors.py
├── connectors/                  # Cloud API adapters (v0.4.0 — Meraki preview)
├── auth/                        # Supabase auth wrapper (NEW v0.2.0)
│   ├── supabase_client.py
│   └── streamlit_gate.py
├── db/                          # Postgres schema + client (NEW v0.2.0)
│   ├── schema.sql
│   ├── client.py
│   └── README.md
├── ai/                          # AI Insights (NEW v0.4.2 — OpenAI narrative on Config Compare + Drift)
│   ├── __init__.py
│   ├── insights.py              # OpenAI client (sync + streaming) + payload summarizers
│   │                            # for backup compare / quick check / drift — no raw config sent
│   └── ui.py                    # Streamlit panel: streaming via st.write_stream,
│                                # copy-markdown + .md download, generate/regen/clear, cached
├── parsers/                     # Vendor parsers (NEW, populated in v0.3.0)
├── collector/                   # On-prem collector (NEW, populated in v0.3.0)
├── frontend/                    # Next.js public surface (NEW, populated in v0.4.0)
├── deploy/                      # Render + Docker (NEW, populated in v0.5.0)
├── tests/                       # 58 tests passing as of v0.2.0
├── data/twin/                   # Runtime JSON (gitignored)
├── requirements.txt             # Full stack
├── requirements-mvp.txt         # Minimal install (Streamlit only)
├── .env.example                 # Copy to .env
├── docs/
│   ├── config-compare-qa.md     # Manual QA checklist (Config Compare)
│   └── digital-twin-roadmap.md  # Digital Twin roadmap + LOI notes
├── VERSION
├── CHANGELOG.md
└── Readme.md                    # This file
```

---

## Run tests

```powershell
py -m pytest -q
```

Automated tests cover parsers, backup/quick pipelines, diff/risk engines, demo regression, service catalog, auth (mock), API health, and connectors. For **manual Config Compare** checks before demos or releases, use [docs/config-compare-qa.md](./docs/config-compare-qa.md).

---

## Troubleshooting

### "uvicorn / streamlit / pytest is not recognized"
Python's `Scripts/` folder is not on your PATH. Use the `py -m` form:

```powershell
py -m streamlit run app.py
py -m uvicorn api.main:app --reload --port 8000
py -m pytest -q
```

### "ModuleNotFoundError: No module named 'fastapi'"
You installed the minimal MVP requirements only. Install the full stack:

```powershell
py -m pip install -r requirements.txt
```

### Port already in use
Another instance is still running. Find and kill it:

```powershell
netstat -ano | findstr :8501
taskkill /PID <pid> /F
```

---

## Pilot deployment (target experience)

The pilot SaaS will run on **Render** (or **Railway**) with:
- FastAPI service: `api.main:app`
- Streamlit service: `streamlit run app.py`
- Supabase project: hosts auth + Postgres
- On-prem collector: a single Docker run on customer LAN, pushing to the SaaS

**Goal:** customer onboarding in under 30 minutes (sign up → install collector → first scan).

---

## Known limitations (v0.2.0-dev)

- Auth gate works in mock mode for offline demos; pair with a real Supabase project for actual deployments.
- Live tenant management still in JSON for now; v0.2.1 moves writes to Supabase.
- Vendor-aware config parsers begin in v0.3.0 (Cisco IOS first).
- Collector pipeline now supports tenant-scoped key auth, heartbeat, and idempotent ingest; vendor protocol depth is still expanding by rollout wave.
- Subscription billing is **not** wired in the pilot (per architecture decision); pricing + license page lands in v0.4.0 with manual invoicing.

---

## Contributing / day-to-day

- New SaaS code goes under `api/`, `auth/`, `db/`, `parsers/`, `collector/`, `frontend/`, `deploy/`.
- Existing v0.1.0 modules (`app.py`, `twin/`, root engines) stay untouched until they have a tested replacement.
- Every meaningful change goes in `CHANGELOG.md` under `[Unreleased]` until a version is cut.
