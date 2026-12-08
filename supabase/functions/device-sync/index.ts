// Supabase Edge Function: device-sync
// ---------------------------------------------------------------------------
// The ESP32 POSTs here every few seconds. One call does everything:
//   in : live readings, optional register dump, acks for earlier requests
//   out: pending write/read/command requests for this device
//
// Auth: headers x-device-id + x-device-token, checked against public.devices
// (sha256 of the token). Deploy with JWT verification OFF, because the ESP32
// uses its own token instead of a Supabase key.
//
// Request body (all fields optional except device):
//   { "device":"esp32-hmi-a1b2c3", "event":"boot",
//     "live":{...}, "log":true, "registers":{...}, "acks":[{...},...] }
// Response:
//   { "ok":true, "writes":[{"id":5,"reg":96,"value":2000}, ...] }
// ---------------------------------------------------------------------------

import { createClient } from "npm:@supabase/supabase-js@2";

const TOPIC_BASE = "pioneer/furnace";
const MAX_WRITES_PER_SYNC = 10;
const MAX_ACKS_PER_SYNC = 32;

const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
  { auth: { persistSession: false } },
);

function reply(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Constant-time string compare (both are 64-char hex digests)
function sameHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

Deno.serve(async (req) => {
  if (req.method !== "POST") return reply(405, { ok: false, error: "POST only" });

  // ---------- authenticate the device ----------
  const deviceId = req.headers.get("x-device-id") ?? "";
  const token = req.headers.get("x-device-token") ?? "";
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(deviceId) || token.length < 16) {
    return reply(401, { ok: false, error: "missing device id or token" });
  }

  const { data: dev, error: devErr } = await supabase
    .from("devices")
    .select("token_hash, enabled")
    .eq("device", deviceId)
    .maybeSingle();
  if (devErr) return reply(500, { ok: false, error: "db error" });
  if (!dev || !dev.enabled || !sameHex(dev.token_hash, await sha256Hex(token))) {
    return reply(401, { ok: false, error: "unknown device or wrong token" });
  }

  let body: Record<string, unknown>;
  try {
    const parsed = await req.json();
    if (!isObject(parsed)) throw new Error("not an object");
    body = parsed;
  } catch {
    return reply(400, { ok: false, error: "body must be a JSON object" });
  }

  const topic = (kind: string) => `${TOPIC_BASE}/${deviceId}/${kind}`;
  const now = new Date().toISOString();

  // ---------- store what the ESP32 sent ----------
  const rows: { topic: string; payload: unknown }[] = [];
  if (typeof body.event === "string") {
    rows.push({ topic: topic("status"), payload: { status: "online", event: body.event } });
  }
  if (isObject(body.live) && body.log === true) rows.push({ topic: topic("live"), payload: body.live });
  if (isObject(body.registers)) rows.push({ topic: topic("registers"), payload: body.registers });

  const acks = (Array.isArray(body.acks) ? body.acks : []).filter(isObject).slice(0, MAX_ACKS_PER_SYNC);
  for (const a of acks) rows.push({ topic: topic("ack"), payload: a });

  if (rows.length) {
    const { error } = await supabase.from("telemetry").insert(rows);
    if (error) return reply(500, { ok: false, error: "telemetry insert failed" });
  }

  // ---------- close the requests the ESP32 answered ----------
  for (const a of acks) {
    const id = Number(a.id);
    if (!Number.isSafeInteger(id)) continue;
    await supabase
      .from("write_requests")
      .update({ status: a.ok === true ? "done" : "error", ack: a, acked_at: now })
      .eq("id", id)
      .eq("device", deviceId);
  }

  // ---------- heartbeat + newest readings ----------
  const devUpdate: Record<string, unknown> = { last_seen: now };
  if (isObject(body.live)) devUpdate.last_live = body.live;
  await supabase.from("devices").update(devUpdate).eq("device", deviceId);

  // ---------- hand out pending requests ----------
  const { data: claimed, error: claimErr } = await supabase.rpc("claim_write_requests", {
    p_device: deviceId,
    p_limit: MAX_WRITES_PER_SYNC,
  });
  if (claimErr) return reply(500, { ok: false, error: "claim failed" });

  const writes = (claimed ?? [])
    .sort((a: { id: number }, b: { id: number }) => a.id - b.id)
    .map((r: { request: unknown }) => r.request);

  return reply(200, { ok: true, writes });
});
