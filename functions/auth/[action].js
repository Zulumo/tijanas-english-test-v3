import { json, rand, sha, hashPw, ITER, same, cookie, setCk, clrCk, csrfOk, ip, limited, sessionUser, guestId, newGuest, guestCount, GLIMIT } from "../_lib/util.js";

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/, USER = /^[A-Za-z0-9_.-]{3,20}$/;
const pub = (u) => ({ username: u.username, email: u.email });
async function startSession(env, uid) {
  const t = rand(32), now = Date.now();
  await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,created_at,expires_at) VALUES(?,?,?,?)").bind(await sha(t), uid, now, now + 30 * 864e5).run();
  return setCk("__Host-sid", t, 30 * 86400);
}

export async function onRequest({ request, env, params }) {
  try {
    if (!env.DB || !env.SESSION_SECRET) return json({ error: "server_not_configured" }, 500);
    const a = params.action, m = request.method;
    if (a === "me" && m === "GET") {
      const u = await sessionUser(env, request);
      if (u) return json({ user: pub(u) });
      let g = await guestId(env, request), ck = [];
      if (!g) { const n = await newGuest(env); g = n.id; ck = [n.cookie]; }
      return json({ user: null, guest: { done: await guestCount(env, g), limit: GLIMIT } }, 200, ck);
    }
    if (m !== "POST") return json({ error: "not_found" }, 404);
    if (!csrfOk(request)) return json({ error: "forbidden" }, 403);
    let b = {}; try { b = await request.json(); } catch (e) { /* empty body is fine for logout */ }
    if (!b || typeof b !== "object") b = {};

    if (a === "register") {
      if (await limited(env, "reg:" + ip(request), 5, 3600)) return json({ error: "rate" }, 429);
      const email = String(b.email || "").trim(), username = String(b.username || "").trim(), pw = String(b.password || "");
      if (email.length > 254 || !EMAIL.test(email)) return json({ error: "invalid", msg: "Please enter a valid email address." }, 400);
      if (!USER.test(username)) return json({ error: "invalid", msg: "Username must be 3–20 characters: letters, numbers, dots, dashes or underscores." }, 400);
      if (pw.length < 8 || pw.length > 128) return json({ error: "invalid", msg: "Password must be 8–128 characters." }, 400);
      const salt = rand(16), h = await hashPw(pw, salt, ITER);
      let r;
      try { r = await env.DB.prepare("INSERT INTO users(email,username,pw_hash,pw_salt,pw_iter,created_at) VALUES(?,?,?,?,?,?)").bind(email, username, h, salt, ITER, Date.now()).run(); }
      catch (e) { if (/UNIQUE/i.test(String(e))) return json({ error: "exists" }, 409); throw e; }
      const uid = r.meta.last_row_id, g = await guestId(env, request);
      if (g) await env.DB.prepare("UPDATE history SET user_id=?,guest_id=NULL WHERE guest_id=?").bind(uid, g).run();
      const ck = [await startSession(env, uid)]; if (g) ck.push(clrCk("__Host-gid"));
      return json({ user: { username, email } }, 200, ck);
    }
    if (a === "login") {
      const id = String(b.id || "").trim().slice(0, 254), pw = String(b.password || "").slice(0, 128);
      if ((await limited(env, "lg:" + ip(request), 20, 900)) || (await limited(env, "lgu:" + id.toLowerCase(), 8, 900))) return json({ error: "rate" }, 429);
      const u = id ? await env.DB.prepare("SELECT * FROM users WHERE username=? OR email=?").bind(id, id).first() : null;
      const h = await hashPw(pw, u ? u.pw_salt : "AAAAAAAAAAAAAAAAAAAAAA", u ? u.pw_iter : ITER);
      if (!u || !same(h, u.pw_hash)) return json({ error: "invalid" }, 401);
      return json({ user: pub(u) }, 200, [await startSession(env, u.id)]);
    }
    if (a === "logout") {
      const t = cookie(request, "__Host-sid");
      if (t) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha(t)).run();
      return json({ ok: true }, 200, [clrCk("__Host-sid")]);
    }
    if (a === "password") {
      const u = await sessionUser(env, request); if (!u) return json({ error: "unauthorized" }, 401);
      if (await limited(env, "pw:" + u.id, 5, 900)) return json({ error: "rate" }, 429);
      const cur = String(b.current || "").slice(0, 128), nw = String(b.password || "");
      if (nw.length < 8 || nw.length > 128) return json({ error: "invalid", msg: "New password must be 8–128 characters." }, 400);
      const row = await env.DB.prepare("SELECT pw_hash,pw_salt,pw_iter FROM users WHERE id=?").bind(u.id).first();
      if (!same(await hashPw(cur, row.pw_salt, row.pw_iter), row.pw_hash)) return json({ error: "wrong_password", msg: "Your current password is incorrect." }, 403);
      const salt = rand(16);
      await env.DB.batch([
        env.DB.prepare("UPDATE users SET pw_hash=?,pw_salt=?,pw_iter=? WHERE id=?").bind(await hashPw(nw, salt, ITER), salt, ITER, u.id),
        env.DB.prepare("DELETE FROM sessions WHERE user_id=? AND token_hash<>?").bind(u.id, u.token_hash),
      ]);
      return json({ ok: true });
    }
    return json({ error: "not_found" }, 404);
  } catch (err) { return json({ error: "server_error" }, 500); }
}
