# Digital Twin — roadmap and status

This document aligns product intent with the current `twin/` implementation. Use it for **LOI (letter of intent / investor) demos**, sprint planning, and VMware/Docker lab work.

---

## What is already in good shape

| Area | What works today | Code touchpoints |
|------|------------------|------------------|
| **Tenant model** | Multi-client CRUD, plan limits, seed/bootstrap, JSON persistence under `data/twin/` | `twin/storage.py`, `tenant_registry.py`, `ui.py` |
| **Snapshot pipeline** | VMware (mock or “real”) → optional **SNMP** + **SSH** enrichment → stats → snapshot JSON → baseline history | `discovery_service.py`, `vmware_adapter.py`, `real_vmware_adapter.py`, `snmp_adapter.py`, `ssh_adapter.py` |
| **Graph topology** | Interactive `streamlit_agraph` map, node selection, inferred switch attachment | `ui_topology.py`, `topology_builder.py` |
| **Device governance** | Per-device baselines, promote/reject/clear approval, decisions store, markdown export | `baseline_store.py`, `ui_topology.py` (right rail) |
| **Overview / Reports / Settings** | Operational shells for KPI-style view, reporting hooks, discovery credentials | `ui_overview.py`, `ui_reports.py`, `ui_settings.py` |
| **Impact tab** | **Topology blast** from live graph (articulation, hub tiers, components) | `ui_impact.py`, `twin_impact_engine.py` |

---

## Gaps and bugs

1. **Impact is discovery-limited** — Topology blast reflects only devices/links in the current snapshot (mock, partial SNMP, or full VMware). It is not a full physical plant model until coverage improves.

2. **Default discovery is mock**  
   `discovery_mode` defaults to **`mock`** (`tenant_settings` / seed). The topology is **deterministic demo inventory**, not your LAN. That is fine for UX demos; it must be called out in LOI as **“representative twin”** until `discovery_mode: real` is proven in-lab.

3. **“Quick Actions” are placeholders**  
   Full Details / Metrics / SSH / GUI buttons are **disabled** in `ui_topology.py` — expect “coming soon” unless wired.

---

## Your priorities → concrete work

### 1. Real networks + Docker (later) and VMware (now for LOI)

| Milestone | Goal | Notes |
|-----------|------|--------|
| **LOI / local lab** | Prove **one refresh** against a real VMware (or vCenter) inventory and show devices + graph updating | Set tenant **Settings** → `discovery_mode` = **real**, fill VMware URL/creds, **Run Snapshot Refresh** on **Overview** header. Validate `real_vmware_adapter.py` against your lab; adjust `verify_ssl` if using self-signed certs. |
| **Docker** (next wave) | “Real network in Docker” usually means: **collector container** on-host + **API ingest** into twin snapshots, or **simulated topologies** (e.g. FRR/ VyOS containers + SNMP targets). | Not implemented as a first-class path today; `collector/README.md` targets push-to-API. Roadmap: define **minimal container lab** (1–3 nodes) + SNMP reachability from host running Streamlit. |

**Demo suggestion for LOI:** Short video or live: mock twin → switch settings to real VMware → refresh → same UI, real device names/IPs.

### 2. Device details panel feels long

**Today:** The right column in **Network Topology** stacks identity, utilization, notes, SSH block, baselines, approvals, diffs × (previous / approved / history), export — all expanded at once.

**Target UX:** Collapse into **Streamlit `st.expander`** (accordion-style) groups, for example:

- Summary (name, role, IP, status)
- Utilization
- Notes & interfaces
- Baseline & approval
- Drift vs previous / vs approved / history explorer (nested expanders)
- Export

Optional: **tabs** inside the panel for “Details | Drift | History”.

Implementation: refactor `render_twin_topology` in `ui_topology.py` only; no model changes required.

### 3. Cross-linking Twin and Config Compare (optional)

**Today:** Impact is **topology-only**. Config Compare holds **policy risk** and (for **Quick rule check**) **rule-level blast** in its own results.

**Optional UX:** Overview mini-card with link to Config Compare; or correlate a selected device IP with a finding from the last compare (session or stored run id) — **future**.

---

## Phased roadmap (suggested order)

| Phase | Focus | Outcome |
|-------|--------|--------|
| **P0 — Topology Impact v1** | **`twin_impact_engine`**: articulation + hub tiers + per-device table | Done — see `ui_impact.py` |
| **P1 — Topology UX** | Expanders / tabs for device panel; hide disabled actions or move to “Coming soon” footer | Cleaner LOI screenshots |
| **P2 — LOI lab** | VMware **real** discovery checklist; optional SNMP/SSH on one device | “Not mock” narrative with evidence |
| **P3 — Richer graph analytics** | Weighted edges, L3 paths, service dependencies | Beyond pure articulation |
| **P4 — Collector + Docker lab** | Containerized targets + collector push or pull; API route for ingest | Path to customer LAN without vCenter |

---

## References

- Discovery entry: `twin/discovery_service.py` (`run_discovery_for_tenant`)
- Impact: `twin/ui_impact.py`, `twin/twin_impact_engine.py`
- Topology UI: `twin/ui_topology.py`
- Collector vision: `collector/README.md`

---

## Sign-off (LOI / lab)

| Checkpoint | Done | Date / notes |
|------------|------|--------------|
| Mock twin demo | ☐ | |
| Real VMware refresh | ☐ | |
| Topology impact (live graph) | ☑ | `twin_impact_engine.py` |
| Device panel accordion | ☐ | After P1 |
