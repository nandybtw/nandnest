// NandNest content script: offers to fill logins on login pages and to save logins you type.
// It never sees your vault; it asks the background for the logins that fit this site, and gets a password
// only after you pick one. Its buttons live in a closed shadow DOM so the page can't read or click them, and a
// click only counts if the box was really visible on screen (see "seen" below), so a page can't hide it under something else.
(() => {
  if (window.__nandnest) return; window.__nandnest = true;
  const send = (m) => chrome.runtime.sendMessage(m).catch(() => ({}));
  const visible = (el) => !!el && el.isConnected && !el.disabled && el.getClientRects().length > 0 && getComputedStyle(el).visibility !== "hidden";
  const isPw = (el) => el instanceof HTMLInputElement && el.type === "password";
  const TEXTY = ["text", "email", "tel", ""];
  const userish = (el) => el instanceof HTMLInputElement && TEXTY.includes(el.type) &&
    (/username|email/.test(el.autocomplete) || /user|e-?mail|login|account|phone|mobile|identifier|\bid\b/i.test([el.name, el.id, el.placeholder, el.getAttribute("aria-label")].join(" ")));
  const scope = (el) => (el && el.form) || document;
  const pwFields = (root) => [...root.querySelectorAll("input[type=password]")].filter(visible);
  function userFieldFor(pw) {
    const inputs = [...scope(pw).querySelectorAll("input")].filter(visible);
    for (let i = inputs.indexOf(pw) - 1; i >= 0; i--) if (TEXTY.includes(inputs[i].type)) return inputs[i];
    return document.querySelector('input[autocomplete~="username"]');
  }
  function setVal(el, v) {
    el.focus();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, v);
    el.dispatchEvent(new Event("input", { bubbles: true })); el.dispatchEvent(new Event("change", { bubbles: true }));
  }
  function fill(user, pw, anchor) {
    const pwEl = isPw(anchor) ? anchor : pwFields(scope(anchor))[0] || pwFields(document)[0];
    const userEl = pwEl ? userFieldFor(pwEl) : (anchor instanceof HTMLInputElement ? anchor : null);
    if (userEl && user) setVal(userEl, user);
    if (pwEl && pw) setVal(pwEl, pw);
    lastSent = (user || "") + "\0" + (pw || ""); // don't offer to save what we just filled
  }

  // ---------- UI (closed shadow DOM) ----------
  const host = document.createElement("nandnest-ui");
  host.style.cssText = "all:initial;position:fixed;z-index:2147483647;top:0;left:0;width:0;height:0";
  const root = host.attachShadow({ mode: "closed" });
  root.innerHTML = `<style>
    :host { all: initial; }
    .box { position: fixed; font: 14px/1.4 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: #2a1214; background: #fff;
      border: 1px solid #ebdcd8; border-radius: 12px; box-shadow: 0 8px 28px rgba(0,0,0,.18); overflow: hidden; }
    .hd { display: flex; align-items: center; gap: 8px; padding: 8px 12px; font-weight: 600; background: #800404; color: #fff; font-size: 13px; }
    .hex { position: relative; width: 16px; height: 16px; border-radius: 4px; background: #fbf3ea; flex: none; } .hex::before { content: ""; position: absolute; left: 5px; top: 3px; width: 6px; height: 6px; border-radius: 50%; background: #800404; } .hex::after { content: ""; position: absolute; left: 6px; top: 7px; width: 4px; height: 6px; background: #800404; clip-path: polygon(20% 0, 80% 0, 100% 100%, 0 100%); }
    .it { display: block; width: 100%; text-align: left; border: 0; background: none; padding: 9px 12px; cursor: pointer; font: inherit; color: inherit; border-top: 1px solid #eef0f5; }
    .it:hover, .it:focus { background: #f1f5ff; outline: none; }
    .it small { display: block; color: #66708a; }
    .msg { padding: 10px 12px; }
    .row { display: flex; gap: 6px; padding: 0 12px 12px; flex-wrap: wrap; }
    button.b { font: inherit; border-radius: 8px; border: 1px solid #ebdcd8; background: #fff; padding: 6px 12px; cursor: pointer; color: #2a1214; }
    button.p { background: #800404; border-color: #800404; color: #fff; }
    .x { margin-left: auto; background: none; border: 0; color: #fff; font-size: 16px; cursor: pointer; }
    @media (prefers-color-scheme: dark) { .box { background: #221315; color: #f4e9e7; border-color: #3b2427; } .it { border-color: #3b2427; } .it:hover { background: #33191c; } button.b { background: #221315; color: #f4e9e7; border-color: #3b2427; } button.p { background: #b3262b; border-color: #b3262b; color: #fff; } }
  </style><div class="box" id="dd" hidden></div><div class="box" id="bar" hidden style="top:16px;right:16px;width:320px"></div>`;
  const dd = root.getElementById("dd"), bar = root.getElementById("bar");
  const mount = () => { if (!host.isConnected) document.documentElement.appendChild(host); };
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const header = (onClose) => { const h = el("div", "hd"); h.append(el("span", "hex"), el("span", null, "NandNest")); if (onClose) { const x = el("button", "x", "×"); x.title = "Close"; x.onclick = onClose; h.append(x); } return h; };
  dd.addEventListener("mousedown", (e) => e.preventDefault()); // keep focus in the field

  // ---------- is the box really visible? ----------
  // Chrome reports whether the box is fully on screen, not see-through, and not covered by anything on the page.
  // A click counts only if that was true for a moment before it and stays true just after.
  const SEEN_MS = 300, HOLD_MS = 250;
  const since = new Map([[dd, 0], [bar, 0]]);
  const watcher = new IntersectionObserver((list) => {
    for (const x of list) { const ok = x.isVisible === true && x.intersectionRatio >= 0.98; since.set(x.target, ok ? since.get(x.target) || performance.now() : 0); }
  }, { trackVisibility: true, delay: 100, threshold: [0, 0.5, 0.98, 1] });
  watcher.observe(dd); watcher.observe(bar);
  const seen = (box) => { const t = since.get(box); return !!t && performance.now() - t >= SEEN_MS; };
  async function honest(e, box) { // a real click by a person, on a box they could see
    if (!e.isTrusted || !seen(box)) return false;
    await new Promise(r => setTimeout(r, HOLD_MS));
    return seen(box);
  }
  async function useNandNest() { // can't be sure on this page: use NandNest's own window instead, which pages can't touch
    const o = await send({ type: "openPopup" });
    if (!o || !o.ok) showNote("Something on this page is covering NandNest. Click the NandNest icon in your toolbar to fill.");
  }

  // ---------- fill dropdown ----------
  let ddFor = null, lockedShown = false;
  function hideDd() { dd.hidden = true; ddFor = null; }
  function placeDd(input) {
    const r = input.getBoundingClientRect();
    dd.style.left = Math.max(8, Math.min(r.left, innerWidth - 300)) + "px";
    dd.style.top = Math.min(r.bottom + 4, innerHeight - 60) + "px";
    dd.style.width = Math.max(240, Math.min(r.width, 320)) + "px";
  }
  async function offer(input) {
    const r = await send({ type: "lookup" });
    if (document.activeElement !== input) return;
    dd.innerHTML = "";
    if (r.locked) {
      if (!r.hasVault || lockedShown || !isPw(input)) return;
      lockedShown = true;
      dd.append(header(hideDd)); dd.append(el("div", "msg", "NandNest is locked."));
      const row = el("div", "row"), b = el("button", "b p", "Unlock"); b.onclick = async () => { const o = await send({ type: "openPopup" }); hideDd(); if (!o.ok) showNote("Click the NandNest icon in your toolbar to unlock."); };
      row.append(b); dd.append(row);
    } else if (r.items && r.items.length) {
      dd.append(header(null));
      for (const it of r.items) {
        const b = el("button", "it", it.user || "(no username)"); b.append(el("small", null, it.site));
        b.onclick = async (e) => { if (!e.isTrusted) return; const ok = await honest(e, dd); hideDd(); if (!ok) return useNandNest(); const f = await send({ type: "fill", id: it.id }); if (f.pw != null) fill(f.user, f.pw, input); };
        dd.append(b);
      }
    } else return;
    mount(); placeDd(input); dd.hidden = false; ddFor = input;
  }
  document.addEventListener("focusin", (e) => {
    const t = e.target;
    if (!(t instanceof HTMLInputElement) || !visible(t)) return;
    if (isPw(t) || (userish(t) || (TEXTY.includes(t.type) && pwFields(scope(t)).length && userFieldFor(pwFields(scope(t))[0]) === t))) offer(t);
  }, true);
  document.addEventListener("focusout", () => setTimeout(() => { if (ddFor && document.activeElement !== ddFor) hideDd(); }, 150), true);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") hideDd(); }, true);
  addEventListener("scroll", () => { if (ddFor) placeDd(ddFor); }, true);
  addEventListener("resize", () => { if (ddFor) placeDd(ddFor); });

  // ---------- capture logins you type ----------
  let lastSent = "";
  function capture(from) {
    let pws = pwFields(scope(from)).filter(p => p.value);
    if (!pws.length) pws = pwFields(document).filter(p => p.value);
    if (!pws.length) return;
    const pw = pws.length >= 3 ? pws[1] : pws[0]; // "change password" forms: old, new, confirm
    const u = userFieldFor(pws[0]); const username = u && !isPw(u) ? u.value.trim() : "";
    const key = username + "\0" + pw.value; if (key === lastSent) return; lastSent = key;
    send({ type: "captured", username, password: pw.value }).then(r => { if (r && r.ok) setTimeout(checkPending, 1200); });
  }
  const SUBMITTY = /log ?in|sign ?(in|up|on)|continue|next|submit|register|create|join|save|enter|confirm/i;
  document.addEventListener("submit", (e) => capture(e.target), true);
  document.addEventListener("click", (e) => {
    const b = e.target instanceof Element && e.target.closest("button, input[type=submit], input[type=button], [role=button]");
    if (!b || !pwFields(document).some(p => p.value)) return;
    if (b.type === "submit" || SUBMITTY.test([b.textContent, b.value, b.getAttribute("aria-label")].join(" "))) capture(b);
  }, true);
  document.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target instanceof HTMLInputElement && pwFields(document).some(p => p.value)) capture(e.target); }, true);
  document.addEventListener("change", (e) => { // username typed on a page with no password box (two-step logins)
    const t = e.target;
    if (t instanceof HTMLInputElement && userish(t) && t.value.trim() && !pwFields(document).length) send({ type: "hint", username: t.value.trim() });
  }, true);

  // ---------- "Save login?" bar ----------
  function closeBar() { bar.hidden = true; bar.innerHTML = ""; }
  function showNote(text) { bar.innerHTML = ""; bar.append(header(closeBar), el("div", "msg", text)); mount(); bar.hidden = false; setTimeout(closeBar, 6000); }
  async function checkPending() {
    if (!bar.hidden) return;
    const r = await send({ type: "pending" });
    if (!r || !r.show) return;
    bar.innerHTML = "";
    bar.append(header(async () => { closeBar(); await send({ type: "dismiss" }); }));
    const m = el("div", "msg"); m.append(el("div", null, (r.mode === "update" ? "Update password for " : "Save login for ") + r.host + "?"));
    m.append(el("small", null, r.username ? "Username: " + r.username : "No username found. You can add it later in NandNest."));
    m.lastChild.style.color = "#66708a";
    const row = el("div", "row");
    const save = el("button", "b p", r.mode === "update" ? "Update" : "Save");
    save.onclick = async (e) => {
      if (!(await honest(e, bar))) return;
      const s = await send({ type: "save" });
      if (s.locked) showNote(s.opened ? "Unlock NandNest to finish saving." : "Click the NandNest icon in your toolbar and unlock. Your login will be saved then.");
      else if (s.result) showNote(s.result === "updated" ? "Password updated ✓" : "Saved to NandNest ✓");
      else closeBar();
    };
    const later = el("button", "b", "Not now"); later.onclick = async () => { closeBar(); await send({ type: "dismiss" }); };
    const never = el("button", "b", "Never for this site"); never.onclick = async () => { closeBar(); await send({ type: "dismiss", never: true }); };
    row.append(save, later, never); bar.append(m, row); mount(); bar.hidden = false;
  }
  checkPending();

  // ---------- fill requested from the NandNest popup ----------
  chrome.runtime.onMessage.addListener((msg, sender, reply) => {
    if (msg.type !== "doFill" || sender.id !== chrome.runtime.id) return;
    const here = location.hostname.replace(/^www\./, "");
    if (here !== msg.host || location.protocol !== msg.proto) return reply({ ok: false }); // the page changed since you opened NandNest
    const a = document.activeElement instanceof HTMLInputElement ? document.activeElement : null;
    fill(msg.user, msg.pw, a); reply({ ok: true });
  });
})();
