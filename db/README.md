# Database Layer

Postgres schema and access helpers for VisiNet SaaS, hosted on Supabase.

## Apply schema

1. Create a free Supabase project at https://supabase.com.
2. Open Project → SQL Editor → New Query.
3. Paste the contents of `schema.sql` and run it.
4. Copy `Project URL`, `anon key`, and `service_role key` into your `.env`.

## Mock mode

If `SUPABASE_URL` / `SUPABASE_ANON_KEY` are blank, the API and Streamlit gate
run in **mock mode**: no real persistence, demo user accepted with any
credentials. Useful for offline pitches and CI.

## Tables (v0.2.0)

| Table | Purpose |
|-------|---------|
| organizations | One row per MSP customer. |
| organization_members | Links Supabase auth users to organizations with a role. |
| tenants | Downstream client environments owned by an organization. |
| collector_keys | API keys for on-prem collectors (hashed). |
| snapshots | Inventory snapshots produced by collectors or mock discovery. |
| baselines | Per-device structured state with hash signature. |
| approvals | Latest approved baseline per device. |
| decisions | Append-only decision history (promote/reject/clear). |
| config_analyses | History of firewall/config compare runs. |

## Migrations

For v0.2.x we apply schema changes manually via the SQL editor. We will adopt
`supabase db diff` based migrations in v0.3.0 once the schema stabilises.
