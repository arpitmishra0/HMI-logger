-- =====================================================================
-- HMI logger: Supabase schema (project laqlvqncpqfhxghlqgnu)
-- Run once in Supabase -> SQL Editor.
--
--   EMQX Cloud  --(HTTP rule)-->  public.telemetry          (ESP32 -> Supabase)
--   public.write_requests --(pg_net -> EMQX publish API)--> ESP32  (Supabase -> ESP32)
--
-- Topic layout from the ESP32: pioneer/furnace/<device>/<kind>
--   kind = live | registers | ack | status
-- =====================================================================

create extension if not exists pg_net;     -- outgoing HTTP from Postgres

-- ---------------------------------------------------------------------
-- 1. Everything the ESP32 publishes (filled by the EMQX rule)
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

-- RLS on, no policies: only the secret/service key (used by EMQX) and the
-- Supabase dashboard can read or write. Add policies later if a web app needs access.
alter table public.telemetry enable row level security;

-- Latest message of each kind per device
create or replace view public.device_latest
with (security_invoker = on) as
select distinct on (device, kind)
       device, kind, received_at, payload
from public.telemetry
order by device, kind, received_at desc;

-- Live readings as columns (handy for charts / CSV export)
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

-- ---------------------------------------------------------------------
-- 2. Writes / reads from the server to the ESP32
--    insert into public.write_requests (device, request) values
--      ('esp32-hmi-a1b2c3', '{"reg":96,"value":2000}');
--    The row id is added as "id", so the ESP32's /ack can be matched back.
-- ---------------------------------------------------------------------
create table if not exists public.write_requests (
  id              bigint generated always as identity primary key,
  created_at      timestamptz not null default now(),
  device          text  not null,
  request         jsonb not null,
  sent_at         timestamptz,
  http_request_id bigint,
  constraint request_has_target check (request ? 'reg' or request ? 'coil')
);

alter table public.write_requests enable row level security;

-- Secrets for the EMQX REST API (set them in step 3 of README.md):
--   emqx_publish_url  e.g. https://<api-endpoint-from-EMQX-overview>/publish
--   emqx_app_id       EMQX console -> API Key -> App ID
--   emqx_app_secret   EMQX console -> API Key -> App Secret
create or replace function public.hmi_send_write_request()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_url  text;
  v_user text;
  v_pass text;
  v_auth text;
begin
  select decrypted_secret into v_url  from vault.decrypted_secrets where name = 'emqx_publish_url';
  select decrypted_secret into v_user from vault.decrypted_secrets where name = 'emqx_app_id';
  select decrypted_secret into v_pass from vault.decrypted_secrets where name = 'emqx_app_secret';
  if v_url is null or v_user is null or v_pass is null then
    raise exception 'Vault secrets emqx_publish_url / emqx_app_id / emqx_app_secret are not set';
  end if;

  v_auth := 'Basic ' || replace(encode(convert_to(v_user || ':' || v_pass, 'UTF8'), 'base64'), E'\n', '');

  -- pg_net sends after the transaction commits; the response lands in net._http_response.
  new.http_request_id := net.http_post(
    url     := v_url,
    body    := jsonb_build_object(
                 'topic',            'pioneer/furnace/' || new.device || '/write',
                 'payload',          (new.request || jsonb_build_object('id', new.id))::text,
                 'payload_encoding', 'plain',
                 'qos',              1,
                 'retain',           false),
    headers := jsonb_build_object('Content-Type', 'application/json',
                                  'Authorization', v_auth)
  );
  new.sent_at := now();
  return new;
end;
$$;

revoke all on function public.hmi_send_write_request() from public, anon, authenticated;

drop trigger if exists write_requests_send on public.write_requests;
create trigger write_requests_send
  before insert on public.write_requests
  for each row execute function public.hmi_send_write_request();

-- Each request with the EMQX API result and the ESP32's ack (ok / error / read values)
create or replace view public.write_status
with (security_invoker = on) as
select w.id, w.created_at, w.device, w.request,
       r.status_code as emqx_http_status,
       r.content     as emqx_response,
       a.received_at as ack_at,
       a.payload     as ack
from public.write_requests w
left join net._http_response r on r.id = w.http_request_id
left join lateral (
  select t.received_at, t.payload
  from public.telemetry t
  where t.kind = 'ack'
    and t.device = w.device
    and t.payload->>'id' = w.id::text
  order by t.received_at desc
  limit 1
) a on true;

-- ---------------------------------------------------------------------
-- 3. Optional retention (free plan = 500 MB). ~4 MB/day at the default rates.
--    Enable pg_cron in Database -> Extensions, then run:
--
-- select cron.schedule('hmi-telemetry-retention', '15 3 * * *', $$
--   delete from public.telemetry
--   where (kind = 'registers' and received_at < now() - interval '7 days')
--      or (kind <> 'registers' and received_at < now() - interval '90 days');
-- $$);
-- ---------------------------------------------------------------------
