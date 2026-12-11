// Test history API (Cloudflare D1). Works for logged-in users and for guests (signed guest cookie).
import { json, csrfOk, ip, limited, sessionUser, guestId, newGuest, guestCount, GLIMIT, rand } from "./_lib/util.js";

const str = (s, n) => String(s == null ? "" : s).slice(0, n);
export function cleanEntry(e) {
  if (!e || typeof e !== "object") return null;
  const level = /^[A-Za-z0-9]{1,8}$/.test(String(e.level)) ? String(e.level) : null;
  const test = /^[A-Za-z0-9_-]{1,40}$/.test(String(e.test)) ? String(e.test) : null;
  const total = Number.isInteger(e.total) && e.total > 0 && e.total <= 500 ? e.total : null;
  const score = Number.isInteger(e.score) && total !== null && e.score >= 0 && e.score <= total ? e.score : null;
  if (!level || !test || total === null || score === null) return null;
  const topics = {};
  Object.entries(e.topics || {}).slice(0, 40).forEach(([h, v]) => { if (Array.isArray(v) && Number.isInteger(v[0]) && Number.isInteger(v[1])) topics[str(h, 200)] = [v[0], v[1]]; });
  const mistakes = (Array.isArray(e.mistakes) ? e.mistakes : []).slice(0, 100).map((m) => ({ q: str(m && m.q, 300), given: str(m && m.given, 200), right: str(m && m.right, 200), topic: str(m && m.topic, 200) }));
  const eid = /^[A-Za-z0-9_-]{1,40}$/.test(String(e.id)) ? String(e.id) : rand(9);
  return { eid, ts: Number.isFinite(e.ts) ? Math.floor(e.ts) : Date.now(), level, test, score, total, topics, mistakes };
}
const out = (r) => ({ id: r.eid, ts: r.ts, level: r.level, test: /^\d+$/.test(r.test) ? +r.test : r.test, score: r.score, total: r.total, topics: JSON.parse(r.topics), mistakes: JSON.parse(r.mistakes) });

export async function onRequest({ request, env }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) return json({ error: "server_not_configured" }, 500);
    const u = await sessionUser(env, request);
    let g = null, ck = [];
    if (!u) { g = await guestId(env, request); if (!g) { const n = await newGuest(env); g = n.id; ck = [n.cookie]; } }
    const col = u ? "user_id" : "guest_id", owner = u ? u.id : g, pre = u ? "u" + u.id : "g" + g;
    if (request.method === "GET") {
      const { results } = await env.DB.prepare(`SELECT * FROM history WHERE ${col}=? ORDER BY ts DESC LIMIT 500`).bind(owner).all();
      const body = { history: results.map(out) };
      if (u) body.user = u.username; else body.guest = { done: await guestCount(env, g), limit: GLIMIT };
      return json(body, 200, ck);
    }
    if (request.method === "POST") {
      if (!csrfOk(request)) return json({ error: "forbidden" }, 403);
      if (await limited(env, "hist:" + pre, 60, 3600)) return json({ error: "rate" }, 429);
      let b; try { b = await request.json(); } catch (e) { return json({ error: "bad_request" }, 400); }
      const e = cleanEntry(b && b.entry); if (!e) return json({ error: "bad_entry" }, 400);
      const id = pre + ":" + e.eid;
      const exists = await env.DB.prepare("SELECT 1 x FROM history WHERE id=?").bind(id).first();
      if (!u && !exists && (await guestCount(env, g)) >= GLIMIT) return json({ error: "guest_limit" }, 403, ck);
      if (!exists) await env.DB.prepare("INSERT INTO history(id,eid,user_id,guest_id,ts,level,test,score,total,topics,mistakes) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
        .bind(id, e.eid, u ? u.id : null, u ? null : g, e.ts, e.level, e.test, e.score, e.total, JSON.stringify(e.topics), JSON.stringify(e.mistakes)).run();
      const body = { ok: true }; if (!u) body.guest = { done: await guestCount(env, g), limit: GLIMIT };
      return json(body, 200, ck);
    }
    return json({ error: "method_not_allowed" }, 405);
  } catch (err) { return json({ error: "server_error" }, 500); }
}
