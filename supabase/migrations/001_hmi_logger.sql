-- =====================================================================
-- HMI logger: Supabase schema (project laqlvqncpqfhxghlqgnu)
-- Run in Supabase -> SQL Editor. Safe to run again (also upgrades the
-- earlier EMQX version of this file).
--
--   ESP32 --HTTPS every few s--> Edge Function "device-sync"
--       -> inserts into public.telemetry, updates public.devices
--       <- returns pending rows of public.write_requests
--   The ESP32's answers (acks) come back on the next call and are stored
--   in write_requests.ack.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;   -- sha256 for device tokens

-- ---------------------------------------------------------------------
-- 0. Clean up the EMQX version (no-op on a fresh project)
-- ---------------------------------------------------------------------
do $$
begin
  if to_regclass('public.write_requests') is not null then
    drop trigger if exists write_requests_send on public.write_requests;
  end if;
end $$;
drop function if exists public.hmi_send_write_request();
drop view     if exists public.write_status;

-- ---------------------------------------------------------------------
-- 1. Devices: one row per ESP32, with a hashed secret token
-- ---------------------------------------------------------------------
create table if not exists public.devices (
  device      text primary key,              -- e.g. esp32-hmi-a1b2c3 (printed at boot)
  name        text,
  token_hash  text not null,                 -- sha256 hex of DEVICE_TOKEN in the sketch
  enabled     boolean not null default true,
  created_at  timestamptz not null default now(),
  last_seen   timestamptz,
  last_live   jsonb                          -- newest live readings, updated every sync
);
alter table public.devices enable row level security;

-- select public.register_device('esp32-hmi-a1b2c3', '<same token as DEVICE_TOKEN>', 'Furnace 1');
create or replace function public.register_device(p_device text, p_token text, p_name text default null)
returns void
language sql
security definer
set search_path = ''
as $$
  insert into public.devices (device, token_hash, name)
  values (p_device, encode(extensions.digest(p_token, 'sha256'), 'hex'), p_name)
  on conflict (device) do update
    set token_hash = excluded.token_hash,
        name       = coalesce(excluded.name, public.devices.name),
        enabled    = true;
$$;
revoke all on function public.register_device(text, text, text) from public, anon, authenticated;

-- ---------------------------------------------------------------------
-- 2. Log of everything the ESP32 sends
--    topic = pioneer/furnace/<device>/<kind>, kind = live | registers | ack | status
-- ---------------------------------------------------------------------
create table if not exists public.telemetry (
  id          bigint generated always as identity primary key,
  received_at timestamptz not null default now(),
  topic       text  not null,
  device      text  generated always as (split_part(topic, '/', 3)) stored,
  kind        text  generated always as (split_part(topic, '/', 4)) stored,
  payload     jsonb not null
);
create index if not exists telemetry_device_kind_time
  on public.telemetry (device, kind, received_at desc);
alter table public.telemetry enable row level security;

-- ---------------------------------------------------------------------
-- 3. Reads / writes / commands for the ESP32
--    insert into public.write_requests (device, request) values
--      ('esp32-hmi-a1b2c3', '{"reg":96,"value":2000}');
-- ---------------------------------------------------------------------
create table if not exists public.write_requests (
  id           bigint generated always as identity primary key,
  created_at   timestamptz not null default now(),
  device       text  not null,
  request      jsonb not null,
  status       text  not null default 'pending',   -- pending | sent | done | error
  attempts     int   not null default 0,
  delivered_at timestamptz,
  ack          jsonb,
  acked_at     timestamptz
);
-- upgrade from the EMQX version
alter table public.write_requests add column if not exists status       text not null default 'pending';
alter table public.write_requests add column if not exists attempts     int  not null default 0;
alter table public.write_requests add column if not exists delivered_at timestamptz;
alter table public.write_requests add column if not exists ack          jsonb;
alter table public.write_requests add column if not exists acked_at     timestamptz;
alter table public.write_requests drop column if exists sent_at;
alter table public.write_requests drop column if exists http_request_id;

alter table public.write_requests drop constraint if exists request_has_target;
alter table public.write_requests add  constraint request_has_target
  check (request ? 'reg' or request ? 'coil' or request ? 'cmd');
alter table public.write_requests drop constraint if exists write_requests_status_check;
alter table public.write_requests add  constraint write_requests_status_check
  check (status in ('pending', 'sent', 'done', 'error'));

create index if not exists write_requests_device_open
  on public.write_requests (device, id) where status in ('pending', 'sent');
alter table public.write_requests enable row level security;

-- Called by the Edge Function: hands out pending requests (and re-sends ones that were
-- not acknowledged within p_redeliver, up to 5 attempts). The row id is added as "id".
create or replace function public.claim_write_requests(
  p_device    text,
  p_limit     int      default 10,
  p_redeliver interval default '30 seconds')
returns table (id bigint, request jsonb)
language sql
security definer
set search_path = ''
as $$
  update public.write_requests w
     set status       = 'sent',
         delivered_at = now(),
         attempts     = w.attempts + 1
   where w.id in (
           select x.id
             from public.write_requests x
            where x.device = p_device
              and x.attempts < 5
              and (x.status = 'pending'
                   or (x.status = 'sent' and x.delivered_at < now() - p_redeliver))
            order by x.id
            limit p_limit
            for update skip locked)
  returning w.id, w.request || jsonb_build_object('id', w.id);
$$;
revoke all on function public.claim_write_requests(text, int, interval) from public, anon, authenticated;
grant execute on function public.claim_write_requests(text, int, interval) to service_role;

-- ---------------------------------------------------------------------
-- 4. Views for the dashboard / SQL editor
-- ---------------------------------------------------------------------
create or replace view public.device_status
with (security_invoker = on) as
select device, name, enabled, last_seen,
       coalesce(last_seen > now() - interval '30 seconds', false) as online,
       last_live
from public.devices;

create or replace view public.device_latest
with (security_invoker = on) as
select distinct on (device, kind)
       device, kind, received_at, payload
from public.telemetry
order by device, kind, received_at desc;

create or replace view public.live_readings
with (security_invoker = on) as
select received_at,
       device,
       (payload->>'idc')::int      as idc,
       (payload->>'idc1')::int     as idc1,
       (payload->>'idc2')::int     as idc2,
       (payload->>'vmf')::int      as vmf,
       (payload->>'imf')::int      as imf,
       (payload->>'imf1')::int     as imf1,
       (payload->>'imf2')::int     as imf2,
       (payload->>'power')::int    as power,
       (payload->>'freq')::int     as freq,
       (payload->>'tot')::int      as tot,
       (payload->>'prv')::int      as prv,
       (payload->>'sc_dc')::int    as sc_dc,
       (payload->>'el_x100')::int  as el_x100,
       (payload->>'trip')::int     as trip,
       (payload->>'ready')::int    as ready,
       (payload->>'mains_on')::int as mains_on,
       (payload->>'heat_on')::int  as heat_on,
       (payload->>'mb_last_s')::bigint as hmi_last_frame_s
from public.telemetry
where kind = 'live';

create or replace view public.write_status
with (security_invoker = on) as
select id, created_at, device, request, status, attempts, delivered_at, acked_at, ack
from public.write_requests;

-- ---------------------------------------------------------------------
-- 5. Optional retention (free plan = 500 MB; ~3 MB/day at the sketch defaults).
--    Enable pg_cron in Database -> Extensions, then run:
--
-- select cron.schedule('hmi-telemetry-retention', '15 3 * * *', $$
--   delete from public.telemetry
--   where (kind = 'registers' and received_at < now() - interval '30 days')
--      or (kind <> 'registers' and received_at < now() - interval '180 days');
--   delete from public.write_requests where created_at < now() - interval '90 days';
-- $$);
-- ---------------------------------------------------------------------
