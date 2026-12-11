(() => {
  const el = (t, a = {}, ...k) => { const e = document.createElement(t); for (const [x, v] of Object.entries(a)) x === "class" ? (e.className = v) : x === "text" ? (e.textContent = v) : e.setAttribute(x, v); k.forEach((c) => e.append(c)); return e; };
  const post = async (u, b) => { try { const r = await fetch(u, { method: "POST", credentials: "same-origin", headers: { "content-type": "application/json", "x-csrf": "1" }, body: JSON.stringify(b || {}) }); return { ok: r.ok, s: r.status, d: await r.json().catch(() => ({})) }; } catch (e) { return { ok: false, s: 0, d: {} }; } };
  const GE = (window.GE = { me: { user: null, guest: null }, post, openSignup, openLogin });
  let ov = null;
  const close = () => { if (ov) { ov.remove(); ov = null; } };
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") close(); });

  function render() {
    const s = document.getElementById("sh-auth"); if (!s) return;
    s.replaceChildren();
    if (GE.me.user) { s.append(el("a", { class: "sh-btn", href: "/history", text: "Test History" }), el("a", { class: "sh-btn", href: "/profile", text: "Profile" })); }
    else {
      const a = el("button", { class: "sh-btn sh-pri", type: "button", text: "Create Free Account" }), b = el("button", { class: "sh-btn", type: "button", text: "Log In" });
      a.onclick = () => openSignup(); b.onclick = () => openLogin(); s.append(a, b);
    }
    s.hidden = false;
  }
  function done(d) {
    GE.me.user = d.user; close(); render();
    if (/^\/(tests|profile|history)/.test(location.pathname)) location.reload();
  }
  function open(title, note, fields, label, submit, footer) {
    close();
    const err = el("div", { class: "gm-err", role: "alert" });
    const x = el("button", { type: "button", class: "gm-x", "aria-label": "Close", text: "×" }); x.onclick = close;
    const form = el("form", { class: "gm-box", novalidate: "" }, x, el("h2", { text: title }));
    if (note) form.append(el("p", { class: "gm-note", text: note }));
    fields.forEach((f) => form.append(el("label", {}, f.label, el("input", { type: f.type, name: f.name, autocomplete: f.ac, maxlength: f.max || 128 }))));
    const btn = el("button", { class: "gm-go", type: "submit", text: label });
    form.append(err, btn); if (footer) form.append(footer);
    form.onsubmit = async (e) => { e.preventDefault(); err.replaceChildren(); btn.disabled = true; const v = {}; fields.forEach((f) => (v[f.name] = form.elements[f.name].value)); try { await submit(v, err); } finally { btn.disabled = false; } };
    ov = el("div", { class: "gm" }, form);
    ov.addEventListener("mousedown", (e) => { if (e.target === ov) close(); });
    document.body.append(ov); form.querySelector("input").focus();
  }
  const link = (t, fn) => { const b = el("button", { type: "button", class: "gm-link", text: t }); b.onclick = fn; return b; };
  function openSignup(note) {
    open("Create Free Account", note, [
      { label: "Email", type: "email", name: "email", ac: "email", max: 254 },
      { label: "Username", type: "text", name: "username", ac: "username", max: 20 },
      { label: "Password (min. 8 characters)", type: "password", name: "password", ac: "new-password" },
    ], "Create account", async (v, err) => {
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v.email)) return err.append("Please enter a valid email address.");
      if (!/^[A-Za-z0-9_.-]{3,20}$/.test(v.username)) return err.append("Username must be 3–20 characters: letters, numbers, dots, dashes or underscores.");
      if (v.password.length < 8) return err.append("Password must be at least 8 characters.");
      const r = await post("/auth/register", v);
      if (r.ok) return done(r.d);
      err.append(r.s === 409 ? "That email or username is already in use." : r.s === 429 ? "Too many attempts. Please try again later." : r.d.msg || "Something went wrong. Please try again.");
    }, el("p", { class: "gm-foot" }, "Already have an account? ", link("Log in", () => openLogin())));
  }
  function openLogin(note) {
    open("Log In", note, [
      { label: "Username or email", type: "text", name: "id", ac: "username", max: 254 },
      { label: "Password", type: "password", name: "password", ac: "current-password" },
    ], "Log in", async (v, err) => {
      const r = await post("/auth/login", v);
      if (r.ok) return done(r.d);
      if (r.s === 429) return err.append("Too many attempts. Please try again later.");
      if (r.s === 401) return err.append("Account doesn’t exist or password is incorrect. Don’t have an account? ", link("Create one for free!", () => openSignup()));
      err.append("Something went wrong. Please try again.");
    });
  }
  GE.ready = fetch("/auth/me", { credentials: "same-origin" }).then((r) => r.json()).then((d) => { GE.me = { user: d.user || null, guest: d.guest || null }; }).catch(() => {}).then(render);
})();
