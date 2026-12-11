// POST /transcribe -> Workers AI Whisper. Needs bindings: AI (Workers AI) and DB (D1, for rate limiting).
import { json, csrfOk, ip, limited } from "./_lib/util.js";

export async function onRequest({ request, env }) {
  try {
    if (request.method !== "POST") return json({ error: "method_not_allowed" }, 405);
    if (!env.AI || !env.DB) return json({ error: "server_not_configured" }, 500);
    if (!csrfOk(request)) return json({ error: "forbidden" }, 403);
    if (await limited(env, "tr:" + ip(request), 30, 600)) return json({ error: "rate" }, 429);
    const type = (request.headers.get("content-type") || "").toLowerCase();
    if (!/^(audio\/|video\/mp4|video\/webm)/.test(type)) return json({ error: "bad_type" }, 415);
    const len = +request.headers.get("content-length") || 0;
    if (len > 5000000) return json({ error: "too_large" }, 413);
    const buf = await request.arrayBuffer();
    if (buf.byteLength < 1000) return json({ text: "" });
    if (buf.byteLength > 5000000) return json({ error: "too_large" }, 413);
    const bytes = new Uint8Array(buf); let bin = "";
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    const o = await env.AI.run("@cf/openai/whisper-large-v3-turbo", { audio: btoa(bin), language: "en" });
    return json({ text: String((o && o.text) || "").trim() });
  } catch (e) { return json({ error: "transcription_failed" }, 500); }
}
