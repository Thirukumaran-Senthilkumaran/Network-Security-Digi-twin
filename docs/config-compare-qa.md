# Config Compare — manual QA checklist

Use this before demos, pilot cuts, or when touching `app.py`, `ui_backup_compare.py`, `backup_pipeline.py`, `analysis_pipeline.py`, or any `parsers/*_backup.py`.

**Environment:** `py -m streamlit run app.py` from the repo root, **Config Compare** sidebar tab. Use **Backup compare** unless the row says Quick mode.

---

## Preconditions

- [ ] App loads without traceback; sidebar **Config Compare** is default.
- [ ] Optional: `py -m pytest -q` passes (automated regression).

---

## A. Backup compare (full config)

For each row: paste or upload **baseline** and **changed**, select **Backup compare**, click **Run Backup Compare**. Confirm: no blocking errors, executive summary shows expected vendor, **Deploy decision** and **Risk findings** render, **TXT / HTML / JSON** downloads work from the top row (and from **Download again** expander).

| # | Vendor | Baseline / changed source | Expect |
|---|--------|---------------------------|--------|
| A1 | Cisco IOS / IOS-XE | Copy fixtures from `tests/test_backup_compare.py` (`cisco_ios_baseline`, `cisco_ios_changed`) | Parser confidence High; section counts non-zero; decision Block/Review/Allow consistent with findings |
| A2 | Cisco ASA | Fixtures `cisco_asa_baseline` / `cisco_asa_changed` in same file | ASA-specific sections; named ACL / NAT behavior sane |
| A3 | Fortinet FortiGate | `tests/test_fortigate_backup.py` fixtures | `fortigate` detection; policy / VIP style rows in drill-down |
| A4 | Sophos SFOS | `tests/test_sophos_backup.py` `sophos_baseline` + `sophos_changed` | XML path; FirewallRule / resolution smoke |
| A5 | SonicWall | Real or sanitized **SonicOS** `show current-config` export (no dedicated fixture in repo yet) | SonicOS markers; access-rule / nat-policy sections appear; not mis-detected as IOS |
| A6 | MikroTik RouterOS | `tests/test_mikrotik_backup.py` `mikrotik_baseline` + `mikrotik_changed` | `/export` style; filter/NAT tabs populated |

**Palo Alto:** pasting PAN-OS XML may hit the stub parser — expect **low confidence** and messaging; note behavior for support, do not mark as failure if documented.

---

## B. Quick rule check

- [ ] **B1:** Load **Low-Risk Demo** (or High/Medium); click **Analyze changes**; rollout banner + risk tables appear.
- [ ] **B2:** Paste only **access-list** / **rule** lines (no full config); analysis runs without “no rules” errors.
- [ ] **B3:** Paste **Sophos XML** or **FortiGate `config `** blob into Quick mode: expect **“no rules”** or warnings — acceptable; switch to **Backup compare** and confirm A4/A3.

---

## C. UI / state behavior

- [ ] **C1 (stale results):** Run backup compare; **edit** one text area; prior results **clear** until **Run Backup Compare** again.
- [ ] **C2:** Same for Quick mode after **Analyze changes** — edit text; must re-analyze.
- [ ] **C3:** **looks like backup** caption under inputs matches large vs compact paste.
- [ ] **C4:** With full-backup-shaped paste, select **Quick mode** — info callout suggests **Backup compare**; switch modes and confirm expected pipeline.

---

## D. Edge / negative

- [ ] **D1:** One side empty → **warning**, no crash.
- [ ] **D2:** Both sides empty → **info**, no crash.
- [ ] **D3:** Nonsense text (lorem ipsum) — graceful low signal; warnings or empty sections, no stack trace.
- [ ] **D4:** **Baseline vs changed** different vendors (paste IOS + FortiGate) — **vendor mismatch** warning if applicable; UI remains usable.

---

## E. Sign-off

| Date | Tester | Build / commit | Notes |
|------|--------|----------------|-------|
|      |        |                |       |
