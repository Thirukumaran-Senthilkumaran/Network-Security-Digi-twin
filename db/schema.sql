-- VisiNet SaaS Schema (v0.2.0)
-- Apply via Supabase SQL Editor or `supabase db push`.
--
-- Multi-tenant model:
--   organization (MSP) -> tenants (their clients) -> devices/baselines/decisions
--
-- Row-level security (RLS) is enforced so a member of one organization can
-- never read another organization's data.

-- ---------------------------------------------------------------------------
-- Helper: updated_at trigger
-- ---------------------------------------------------------------------------
create or replace function public.set_updated_at()
returns trigger language plpgsql as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

-- ---------------------------------------------------------------------------
-- organizations
-- ---------------------------------------------------------------------------
create table if not exists public.organizations (
  id              uuid primary key default gen_random_uuid(),
  name            text not null,
  slug            text not null unique,
  plan            text not null default 'pilot',     -- pilot | starter | pro
  seats_allowed   integer not null default 3,
  tenants_allowed integer not null default 5,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now()
);

create trigger trg_organizations_updated
before update on public.organizations
for each row execute function public.set_updated_at();

-- ---------------------------------------------------------------------------
-- organization_members (links auth.users to organizations)
-- ---------------------------------------------------------------------------
create table if not exists public.organization_members (
  id              uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  user_id         uuid not null references auth.users(id) on delete cascade,
  role            text not null default 'operator', -- owner | admin | operator | viewer
  created_at      timestamptz not null default now(),
  unique (organization_id, user_id)
);

-- ---------------------------------------------------------------------------
-- tenants (each MSP's downstream client environment)
-- ---------------------------------------------------------------------------
create table if not exists public.tenants (
  id              uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  tenant_key      text not null,                    -- short slug used in URLs
  name            text not null,
  network_range   text not null default '',
  notes           text not null default '',
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now(),
  unique (organization_id, tenant_key)
);

create trigger trg_tenants_updated
before update on public.tenants
for each row execute function public.set_updated_at();

-- ---------------------------------------------------------------------------
-- collector_keys (one or more API keys per tenant for on-prem collectors)
-- ---------------------------------------------------------------------------
create table if not exists public.collector_keys (
  id              uuid primary key default gen_random_uuid(),
  tenant_id       uuid not null references public.tenants(id) on delete cascade,
  key_hash        text not null,                    -- never store the raw key
  label           text not null default 'default',
  last_seen_at    timestamptz,
  created_at      timestamptz not null default now()
);

-- ---------------------------------------------------------------------------
-- snapshots (per-tenant point-in-time inventory)
-- ---------------------------------------------------------------------------
create table if not exists public.snapshots (
  id              uuid primary key default gen_random_uuid(),
  tenant_id       uuid not null references public.tenants(id) on delete cascade,
  captured_at     timestamptz not null default now(),
  source          text not null default 'collector', -- collector | manual_upload | mock
  payload         jsonb not null,                    -- TwinSnapshot serialized
  signature       text                                -- SHA-256 of canonicalised payload
);

create index if not exists idx_snapshots_tenant_time on public.snapshots(tenant_id, captured_at desc);

-- ---------------------------------------------------------------------------
-- baselines (per-device structured state with hash signature)
-- ---------------------------------------------------------------------------
create table if not exists public.baselines (
  id              uuid primary key default gen_random_uuid(),
  tenant_id       uuid not null references public.tenants(id) on delete cascade,
  device_key      text not null,                     -- device_id from snapshot
  captured_at     timestamptz not null default now(),
  signature       text not null,
  payload         jsonb not null
);

create index if not exists idx_baselines_device_time on public.baselines(tenant_id, device_key, captured_at desc);

-- ---------------------------------------------------------------------------
-- approvals (latest approved baseline per device)
-- ---------------------------------------------------------------------------
create table if not exists public.approvals (
  id              uuid primary key default gen_random_uuid(),
  tenant_id       uuid not null references public.tenants(id) on delete cascade,
  device_key      text not null,
  baseline_id     uuid references public.baselines(id) on delete set null,
  signature       text,
  approved_by     uuid references auth.users(id) on delete set null,
  approved_at     timestamptz not null default now(),
  unique (tenant_id, device_key)
);

-- ---------------------------------------------------------------------------
-- decisions (append-only history per device)
-- ---------------------------------------------------------------------------
create table if not exists public.decisions (
  id              uuid primary key default gen_random_uuid(),
  tenant_id       uuid not null references public.tenants(id) on delete cascade,
  device_key      text not null,
  action          text not null,                     -- promote_current | reject_drift | clear_approval
  reason          text not null default '',
  baseline_id     uuid references public.baselines(id) on delete set null,
  signature       text,
  actor_user_id   uuid references auth.users(id) on delete set null,
  created_at      timestamptz not null default now()
);

create index if not exists idx_decisions_device_time on public.decisions(tenant_id, device_key, created_at desc);

-- ---------------------------------------------------------------------------
-- config_analyses (history of firewall/config compare runs)
-- ---------------------------------------------------------------------------
create table if not exists public.config_analyses (
  id              uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  tenant_id       uuid references public.tenants(id) on delete set null,
  created_by      uuid references auth.users(id) on delete set null,
  detected_format text,
  decision        text,                              -- Block / Review / Allow
  summary         jsonb,
  baseline_text   text,
  changed_text    text,
  created_at      timestamptz not null default now()
);

-- ---------------------------------------------------------------------------
-- Row level security
-- ---------------------------------------------------------------------------
alter table public.organizations enable row level security;
alter table public.organization_members enable row level security;
alter table public.tenants enable row level security;
alter table public.collector_keys enable row level security;
alter table public.snapshots enable row level security;
alter table public.baselines enable row level security;
alter table public.approvals enable row level security;
alter table public.decisions enable row level security;
alter table public.config_analyses enable row level security;

-- Membership helper: returns organization ids the current user belongs to.
create or replace function public.user_organizations(target_user uuid)
returns setof uuid language sql stable as $$
  select organization_id
  from public.organization_members
  where user_id = target_user;
$$;

-- Read access policy for org-scoped tables
do $$
declare
  t text;
  tables text[] := array[
    'organizations',
    'organization_members',
    'tenants',
    'collector_keys',
    'snapshots',
    'baselines',
    'approvals',
    'decisions',
    'config_analyses'
  ];
begin
  foreach t in array tables loop
    execute format(
      'drop policy if exists %I_select on public.%I',
      'tenant_scope_select', t
    );
  end loop;
end $$;

create policy tenant_scope_select on public.organizations
  for select using (id in (select user_organizations(auth.uid())));

create policy tenant_scope_select on public.organization_members
  for select using (organization_id in (select user_organizations(auth.uid())));

create policy tenant_scope_select on public.tenants
  for select using (organization_id in (select user_organizations(auth.uid())));

create policy tenant_scope_select on public.collector_keys
  for select using (
    tenant_id in (select id from public.tenants where organization_id in (select user_organizations(auth.uid())))
  );

create policy tenant_scope_select on public.snapshots
  for select using (
    tenant_id in (select id from public.tenants where organization_id in (select user_organizations(auth.uid())))
  );

create policy tenant_scope_select on public.baselines
  for select using (
    tenant_id in (select id from public.tenants where organization_id in (select user_organizations(auth.uid())))
  );

create policy tenant_scope_select on public.approvals
  for select using (
    tenant_id in (select id from public.tenants where organization_id in (select user_organizations(auth.uid())))
  );

create policy tenant_scope_select on public.decisions
  for select using (
    tenant_id in (select id from public.tenants where organization_id in (select user_organizations(auth.uid())))
  );

create policy tenant_scope_select on public.config_analyses
  for select using (organization_id in (select user_organizations(auth.uid())));

-- Insert/update policies are enforced by the API layer (service role key).
-- Pilot keeps writes server-side; broader RLS write rules will be added in v0.3.
