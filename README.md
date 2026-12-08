# HMI logger

ESP32 Modbus RTU slave for the furnace HMI (port of the Nios II `hello_world.c`), with
cloud logging and remote read/write through **EMQX Cloud** and **Supabase**.

```
HMI ──RS-485 (ISO1450DW)──► ESP32 ──MQTT/TLS 8883──► EMQX Cloud Serverless
                                                       │  rule + HTTP sink
                                                       ▼
                                   Supabase  public.telemetry   (all data from the ESP32)
                                   Supabase  public.write_requests ──pg_net──► EMQX publish API ──► ESP32
```

No web server of your own is needed: EMQX pushes data into Supabase, and Supabase pushes
writes to EMQX.

| Folder | What |
|---|---|
| `ESP32_Modbus_RTU_MQTT/` | Arduino sketch (ESP32 core 3.x, library ArduinoMqttClient) |
| `supabase/migrations/001_hmi_logger.sql` | Tables, views and the write trigger |

## MQTT topics (`pioneer/furnace/<deviceId>/...`)

The device ID (e.g. `esp32-hmi-a1b2c3`) is printed on the Serial Monitor at boot and shown on
the ESP32 status page.

| Topic | Direction | Content |
|---|---|---|
| `live` | ESP32 → | main readings every 5 s |
| `registers` | ESP32 → | all 224 registers + coil bits, every 30 s and after HMI writes |
| `status` | ESP32 → | `online` / `offline` (retained, last will) |
| `ack` | ESP32 → | answer to every `write` message |
| `write` | → ESP32 | `{"reg":96,"value":2000}`, `{"reg":96,"values":[..]}`, `{"coil":77,"value":1}`, `{"reg":120,"count":10}` (read) |
| `cmd` | → ESP32 | `status`, `publish`, `restart`, `resetwifi` |

## Setup

### 1. EMQX Cloud
1. Create a **Serverless** deployment at <https://cloud-intl.emqx.com>.
2. **Access Control → Authentication**: add a username/password for the ESP32.
3. **Overview**: note the *MQTT over TLS/SSL* address, download the **CA certificate**,
   and note the **API endpoint**.
4. **API Key**: create one, save the App ID and App Secret (the secret is shown only once).

### 2. Supabase (project `laqlvqncpqfhxghlqgnu`)
1. **SQL Editor**: run `supabase/migrations/001_hmi_logger.sql`.
2. **Project Settings → API Keys**: copy the **secret** key (`sb_secret_...`, or the legacy
   `service_role` key). It is used only inside EMQX; never put it in the ESP32 or a web page.

### 3. Supabase Vault secrets (lets Supabase publish to the ESP32)
Run in the SQL Editor with your values:
```sql
select vault.create_secret('https://<EMQX API endpoint>/publish', 'emqx_publish_url');
select vault.create_secret('<EMQX App ID>',                       'emqx_app_id');
select vault.create_secret('<EMQX App Secret>',                   'emqx_app_secret');
```

### 4. EMQX → Supabase rules (Data Integration)
1. **Connector**: type *HTTP Server* / *Webhook*, URL `https://laqlvqncpqfhxghlqgnu.supabase.co`.
2. **Rule A** (JSON messages):
   ```sql
   SELECT topic, payload
   FROM "pioneer/furnace/+/live", "pioneer/furnace/+/registers", "pioneer/furnace/+/ack"
   ```
   Action → HTTP: method `POST`, path `/rest/v1/telemetry`, headers:
   - `apikey: <secret key>`
   - `Authorization: Bearer <secret key>` (needed for the legacy `service_role` key;
     with a new `sb_secret_` key, `apikey` alone is enough)
   - `Content-Type: application/json`
   - `Prefer: return=minimal`

   Body:
   ```json
   {"topic":"${topic}","payload":${payload}}
   ```
3. **Rule B** (status is plain text, not JSON): same connector, path and headers,
   ```sql
   SELECT topic, payload FROM "pioneer/furnace/+/status"
   ```
   Body:
   ```json
   {"topic":"${topic}","payload":{"status":"${payload}"}}
   ```
4. Use **Test** on the connector, then check `select * from telemetry order by id desc limit 5;`.

### 5. ESP32
In the USER CONFIG of the sketch set `MQTT_HOST`, `MQTT_USER`, `MQTT_PASS`, `AP_PASSWORD`.
For production paste the EMQX CA certificate into `MQTT_ROOT_CA` and set
`MQTT_TLS_INSECURE = false`. Flash, join the `ESP32-HMI-Setup` Wi-Fi to enter your router
details, then wire the ISO1450DW (see the sketch header).

## Using it from Supabase

```sql
-- latest values
select * from device_latest;
select * from live_readings where device = 'esp32-hmi-a1b2c3' order by received_at desc limit 100;

-- write a register (goes to the HMI immediately)
insert into write_requests (device, request) values ('esp32-hmi-a1b2c3', '{"reg":96,"value":2000}');

-- save parameters to the ESP32's flash (same as the HMI writing 22222 to reg 223)
insert into write_requests (device, request) values ('esp32-hmi-a1b2c3', '{"reg":223,"value":22222}');

-- read 10 registers
insert into write_requests (device, request) values ('esp32-hmi-a1b2c3', '{"reg":120,"count":10}');

-- result of each request: EMQX HTTP status + the ESP32's ack
select * from write_status order by id desc limit 10;
```

## Security
- Anyone who can publish to `.../write` changes what the HMI sees. Keep the EMQX
  password strong and use EMQX authorization (ACL) so the ESP32 user can only use
  `pioneer/furnace/<its id>/#`.
- The Supabase secret key lives only in EMQX; the EMQX App Secret lives only in Supabase Vault.
- All Supabase tables have RLS on with no policies: only the dashboard and the secret key can
  access them.
