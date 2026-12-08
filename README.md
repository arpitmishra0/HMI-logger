# HMI logger

ESP32 Modbus RTU slave for the furnace HMI (port of the Nios II `hello_world.c`), with
cloud logging and remote read/write through **Supabase** only. No MQTT broker, no web server
of your own.

```
HMI ──RS-485 (ISO1450DW)──► ESP32 ──HTTPS POST every 8 s──► Supabase Edge Function "device-sync"
                                   ◄── pending requests ────     │
                                                                 ├─► table telemetry    (log)
                                                                 ├─► table devices      (online + newest values)
                                                                 └─◄ table write_requests (your reads/writes)
```

| Folder | What |
|---|---|
| `ESP32_Modbus_RTU_MQTT/` | Arduino sketch (ESP32 core 3.x, no extra libraries). The folder name is historical; it no longer uses MQTT. |
| `supabase/migrations/001_hmi_logger.sql` | Tables, views and functions (safe to run again) |
| `supabase/functions/device-sync/index.ts` | Edge Function the ESP32 calls |

## Timing (sketch defaults)
| What | How often |
|---|---|
| ESP32 checks in (also the maximum delay for a server write) | every 8 s |
| ...while you are sending requests | every 1 s, for 60 s after the last request |
| Live readings stored in `devices.last_live` | every check-in |
| Live readings logged to `telemetry` | every 30 s |
| Full register dump logged to `telemetry` | every 5 min, and within ~5–8 s after the HMI writes |

About 330,000 Edge Function calls a month per ESP32 (the free plan includes 500,000) and about
3 MB of database growth a day.

## Setup

### 1. Database
Supabase → **SQL Editor** → paste and run `supabase/migrations/001_hmi_logger.sql`.

### 2. Edge Function
1. Supabase → **Edge Functions** → **Deploy a new function** → **Via Editor**.
2. Name it exactly `device-sync`, replace the sample code with
   `supabase/functions/device-sync/index.ts`, and **Deploy**.
3. Open the function's **Details / Settings** and turn **off** *Enforce JWT verification*
   (the ESP32 uses its own device token, not a Supabase key). Save.

`SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` are provided to the function automatically;
nothing else to configure.

### 3. ESP32
1. Make up a long random token (e.g. 32+ letters and digits) and put it in `DEVICE_TOKEN`
   in the sketch. Change `AP_PASSWORD` too.
2. Flash the ESP32. On the Serial Monitor (115200) note the **Device ID** line,
   e.g. `esp32-hmi-a1b2c3`.
3. Join the `ESP32-HMI-Setup` Wi-Fi and enter your router details.
4. Wire the ISO1450DW as described in the sketch header.

### 4. Register the device
SQL Editor:
```sql
select register_device('esp32-hmi-a1b2c3', '<same token as DEVICE_TOKEN>', 'Furnace 1');
```
Within 8 s `select * from device_status;` shows `online = true`. Until the device is registered,
the Serial Monitor shows `Cloud sync failed: HTTP 401`.

## Using it

```sql
-- is it online? newest values
select * from device_status;

-- logged readings
select * from live_readings where device = 'esp32-hmi-a1b2c3' order by received_at desc limit 100;
select * from device_latest;   -- newest live / registers / ack / status per device

-- write a register (reaches the HMI within 8 s, then 1 s for the next minute)
insert into write_requests (device, request) values ('esp32-hmi-a1b2c3', '{"reg":96,"value":2000}');

-- several registers / coils
insert into write_requests (device, request) values ('esp32-hmi-a1b2c3', '{"reg":96,"values":[2000,1000]}');
insert into write_requests (device, request) values ('esp32-hmi-a1b2c3', '{"coil":77,"value":1}');

-- read 10 registers (values come back in the ack)
insert into write_requests (device, request) values ('esp32-hmi-a1b2c3', '{"reg":120,"count":10}');

-- save parameters to the ESP32's flash (same as the HMI writing 22222 to reg 223)
insert into write_requests (device, request) values ('esp32-hmi-a1b2c3', '{"reg":223,"value":22222}');

-- commands: publish (log registers now) | restart (reconnect Wi-Fi) | resetwifi
insert into write_requests (device, request) values ('esp32-hmi-a1b2c3', '{"cmd":"publish"}');

-- result of each request
select * from write_status order by id desc limit 10;
```

`status` goes `pending` → `sent` → `done` (or `error`, with the reason in `ack`). A request
that is not acknowledged within 30 s is sent again, up to 5 times. Writes are safe to repeat.

## Security
- Every request from the ESP32 must carry its device ID and token; Supabase stores only the
  token's SHA-256. To revoke a device: `update devices set enabled = false where device = '...';`
- All tables have RLS on with no policies: only the Supabase dashboard and the Edge Function
  (service role) can read or write them. Add policies if you later build a web dashboard.
- Remote writes change what the HMI sees. Set `ALLOW_REMOTE_WRITE = false` in the sketch for a
  read-only logger.
- For production set `CLOUD_TLS_INSECURE = false` and paste the root CA of `supabase.co` into
  `CLOUD_ROOT_CA`.
