const enc = new TextEncoder();
export const GLIMIT = 3;
export const ITER = 100000; // Cloudflare Workers caps PBKDF2 at 100,000 iterations
export const json = (o, s = 200, cookies = []) => {
  const h = new Headers({ "content-type": "application/json", "cache-control": "no-store" });
  cookies.forEach((c) => h.append("set-cookie", c));
  return new Response(JSON.stringify(o), { status: s, headers: h });
};
export const b64u = (b) => { let s = ""; new Uint8Array(b).forEach((c) => (s += String.fromCharCode(c))); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
export const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
export const rand = (n = 32) => b64u(crypto.getRandomValues(new Uint8Array(n)));
export const sha = async (s) => b64u(await crypto.subtle.digest("SHA-256", enc.encode(s)));
export const same = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
export async function hashPw(pw, salt, iter) {
  const k = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return b64u(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unb64u(salt), iterations: iter }, k, 256));
}
const hmac = async (secret, msg) => {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64u(await crypto.subtle.sign("HMAC", k, enc.encode(msg)));
};
export const cookie = (req, n) => { const m = (req.headers.get("cookie") || "").split(/;\s*/).find((c) => c.startsWith(n + "=")); return m ? m.slice(n.length + 1) : null; };
export const setCk = (n, v, age) => `${n}=${v}; Path=/; Max-Age=${age}; HttpOnly; Secure; SameSite=Lax`;
export const clrCk = (n) => `${n}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
// CSRF: custom header (cannot be sent cross-site without CORS) + same-origin Origin check
export const csrfOk = (req) => { const o = req.headers.get("origin"); if (o && o !== new URL(req.url).origin) return false; return req.headers.get("x-csrf") === "1"; };
export const ip = (r) => r.headers.get("cf-connecting-ip") || "unknown";
export async function limited(env, key, max, win) {
  const w = Math.floor(Date.now() / 1000 / win), k = key + ":" + w;
  await env.DB.prepare("INSERT INTO rate_limits(k,n,exp) VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=n+1").bind(k, (w + 2) * win).run();
  const r = await env.DB.prepare("SELECT n FROM rate_limits WHERE k=?").bind(k).first();
  if (Math.random() < 0.02) await env.DB.batch([env.DB.prepare("DELETE FROM rate_limits WHERE exp<?").bind(Math.floor(Date.now() / 1000)), env.DB.prepare("DELETE FROM sessions WHERE expires_at<?").bind(Date.now())]);
  return r.n > max;
}
export async function sessionUser(env, req) {
  const t = cookie(req, "__Host-sid"); if (!t || t.length > 80) return null;
  return env.DB.prepare("SELECT u.id,u.username,u.email,s.token_hash FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?").bind(await sha(t), Date.now()).first();
}
export async function guestId(env, req) {
  const v = cookie(req, "__Host-gid"); if (!v) return null;
  const [i, sig] = v.split("."); if (!i || !sig || i.length > 40) return null;
  return same(sig, await hmac(env.SESSION_SECRET, "g:" + i)) ? i : null;
}
export async function newGuest(env) {
  const id = rand(18);
  return { id, cookie: setCk("__Host-gid", id + "." + (await hmac(env.SESSION_SECRET, "g:" + id)), 31536000) };
}
export const guestCount = async (env, g) => (await env.DB.prepare("SELECT COUNT(*) c FROM history WHERE guest_id=?").bind(g).first()).c;
