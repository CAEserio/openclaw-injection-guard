-- injection-guard: scan_events table (v0.2.0)
-- Run this in the Supabase SQL editor (Dashboard -> SQL Editor -> New query).
--
-- NEW PROJECT: run only the CREATE TABLE section below.
-- ALREADY RAN AN OLDER VERSION OF THIS FILE: run only the MIGRATION section
-- at the bottom instead (remove the leading "-- " from those lines first).
--
-- What the columns mean:
--   outcome      allowed | blocked | pending (pending = waiting for a human)
--   hook_stage   where the plugin made the decision
--   risk_score   0 to 100, signals = every signal behind that score
--   resolution   how a pending approval ended (allow-once, deny, timeout, ...)
--   tool_call_id lets you match the pre-read row and post-read row of one call

create table if not exists scan_events (
  id uuid primary key,
  event_timestamp timestamptz not null default now(),
  outcome text not null check (outcome in ('blocked', 'allowed', 'pending')),
  hook_stage text not null check (hook_stage in ('before_tool_call', 'after_tool_call', 'tool_result_persist', 'message_sending')),
  tool_name text,
  tool_call_id text,
  source_url text,
  payload text,
  requesting_agent text,
  rule_id text,
  rule_category text,
  rule_description text,
  risk_score integer,
  signals jsonb,
  resolution text check (resolution in ('allow-once', 'allow-always', 'deny', 'timeout', 'cancelled')),
  resolved_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists scan_events_event_timestamp_idx on scan_events (event_timestamp desc);
create index if not exists scan_events_outcome_idx on scan_events (outcome);
create index if not exists scan_events_tool_call_id_idx on scan_events (tool_call_id);

-- Row Level Security stays ON. The plugin writes with the service_role key,
-- which bypasses RLS, so the table stays locked to anything using the
-- anon/public key (for example a dashboard built on Supabase auth).
alter table scan_events enable row level security;

-- =========================================================================
-- OPTIONAL: let a dashboard read the logs
-- =========================================================================
-- With RLS on and no policy, ONLY the plugin (secret key) can touch this
-- table. A dashboard that signs users in with Supabase Auth and uses the
-- publishable key needs a read-only policy. Run this only when you build
-- the dashboard. It allows reading, never writing, and only for signed-in
-- users (not anonymous visitors).
--
-- create policy "signed-in users can read scan events"
--   on scan_events for select
--   to authenticated
--   using (true);

-- =========================================================================
-- MIGRATION (only if you created this table with an older version)
-- =========================================================================
-- alter table scan_events add column if not exists resolution text
--   check (resolution in ('allow-once', 'allow-always', 'deny', 'timeout', 'cancelled'));
-- alter table scan_events add column if not exists resolved_at timestamptz;
-- alter table scan_events add column if not exists risk_score integer;
-- alter table scan_events add column if not exists signals jsonb;
-- alter table scan_events add column if not exists tool_call_id text;
--
-- alter table scan_events drop constraint if exists scan_events_outcome_check;
-- alter table scan_events add constraint scan_events_outcome_check
--   check (outcome in ('blocked', 'allowed', 'pending'));
--
-- alter table scan_events drop constraint if exists scan_events_hook_stage_check;
-- alter table scan_events add constraint scan_events_hook_stage_check
--   check (hook_stage in ('before_tool_call', 'after_tool_call', 'tool_result_persist', 'message_sending'));
--
-- create index if not exists scan_events_tool_call_id_idx on scan_events (tool_call_id);

-- ============================================================================
-- Review queue (v0.4.0): dashboard approvals with no time limit.
-- Applied to the project as migrations review_queue and is_reviewer_invoker.
-- ============================================================================
alter table public.scan_events
  add column if not exists fingerprint text,
  add column if not exists queue_state text check (queue_state in ('prompting','pending','approved','denied','consumed','answered')),
  add column if not exists session_key text,
  add column if not exists reviewed_by uuid references auth.users(id) on delete set null,
  add column if not exists reviewed_at timestamptz,
  add column if not exists woken_at timestamptz,
  add column if not exists consumed_at timestamptz;

create index if not exists scan_events_fingerprint_idx on public.scan_events (fingerprint) where queue_state is not null;
create index if not exists scan_events_queue_idx on public.scan_events (queue_state, woken_at) where queue_state in ('pending','approved','denied');

-- Only accounts listed here can see events or decide queued calls.
-- Add one with: insert into public.reviewers (user_id, email) select id, email from auth.users where email = 'you@example.com';
create table if not exists public.reviewers (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email text,
  added_at timestamptz not null default now()
);
alter table public.reviewers enable row level security;
create policy "reviewers see themselves" on public.reviewers for select to authenticated using (user_id = (select auth.uid()));
revoke all on public.reviewers from anon;
revoke insert, update, delete on public.reviewers from authenticated;
grant select on public.reviewers to authenticated;

create or replace function public.is_reviewer() returns boolean
language sql stable security invoker set search_path = '' as $$
  select exists (select 1 from public.reviewers where user_id = (select auth.uid()));
$$;

revoke all on public.scan_events from anon;
revoke all on public.scan_events from authenticated;
grant select on public.scan_events to authenticated;
grant update (queue_state, resolution, resolved_at, reviewed_by, reviewed_at) on public.scan_events to authenticated;

create policy "reviewers read events" on public.scan_events for select to authenticated using ((select public.is_reviewer()));
create policy "reviewers decide pending" on public.scan_events for update to authenticated
  using ((select public.is_reviewer()) and queue_state = 'pending')
  with check ((select public.is_reviewer()) and queue_state in ('approved','denied') and reviewed_by = (select auth.uid()) and resolution in ('allow-once','deny'));
