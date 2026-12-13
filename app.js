"use strict";
// ---------- password generator ----------
const SETS = { upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", lower: "abcdefghijklmnopqrstuvwxyz", digits: "0123456789", symbols: "!@#$%^&*()-_=+[]{};:,.?/~" };
const AMBIG = /[O0lI1|]/g;
function randInt(n) { // unbiased, rejection sampling
  const max = Math.floor(0x100000000 / n) * n, buf = new Uint32Array(1);
  do { crypto.getRandomValues(buf); } while (buf[0] >= max);
  return buf[0] % n;
}
function generatePassword(len, opts) {
  let sets = Object.keys(SETS).filter(k => opts[k]).map(k => opts.noAmbig ? SETS[k].replace(AMBIG, "") : SETS[k]);
  if (!sets.length) sets = [SETS.lower];
  const all = sets.join("");
  const out = sets.map(s => s[randInt(s.length)]); // at least one from each chosen set
  while (out.length < len) out.push(all[randInt(all.length)]);
  for (let i = out.length - 1; i > 0; i--) { const j = randInt(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
  return { pw: out.slice(0, len).join(""), bits: Math.round(len * Math.log2(all.length)) };
}
function estimateBits(pw) { // rough guide only
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26; if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10; if (/[^a-zA-Z0-9]/.test(pw)) pool += 30;
  const unique = new Set(pw).size;
  return Math.round(Math.min(pw.length, unique * 1.5) * Math.log2(Math.max(pool, 2)));
}
function paintStrength(el, pw) {
  const bits = estimateBits(pw), pct = Math.min(100, bits / 100 * 100);
  el.style.width = pct + "%";
  el.style.background = bits < 45 ? "var(--danger)" : bits < 70 ? "#d99a1e" : "var(--ok)";
}

// ---------- state ----------
let session = null; // { key, salt, iter, data: { entries: [] } }
let lockTimer = null, clipTimer = null, editingId = null, genTarget = null;
const $ = (id) => document.getElementById(id);
function loadBlob() { return store.get(); }
async function saveLocal() {
  const blob = await encryptVault(session.key, session.salt, session.iter, session.data);
  await store.set(blob);
  return blob;
}
async function persist() { await saveLocal(); scheduleSync(); }
function show(view) {
  for (const v of ["setupView", "unlockView", "vaultView"]) $(v).classList.toggle("hidden", v !== view);
  const focus = { setupView: "setupPw", unlockView: "unlockPw", vaultView: null }[view];
  if (focus) setTimeout(() => $(focus).focus(), 50);
}
function toast(msg) { const t = $("toast"); t.textContent = msg; t.classList.add("show"); clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove("show"), 2200); }
function confirmBox(title, text, yesLabel = "Yes") {
  return new Promise(res => {
    $("confirmTitle").textContent = title; $("confirmText").textContent = text; $("confirmYes").textContent = yesLabel;
    const d = $("confirmDlg");
    const done = (v) => { d.close(); $("confirmYes").onclick = $("confirmNo").onclick = null; res(v); };
    $("confirmYes").onclick = () => done(true); $("confirmNo").onclick = () => done(false);
    d.showModal();
  });
}

// ---------- lock / unlock ----------
function lock() {
  session = null; editingId = null;
  document.querySelectorAll("dialog[open]").forEach(d => d.close());
  $("list").innerHTML = ""; $("search").value = ""; $("unlockPw").value = ""; $("unlockErr").textContent = "";
  clearTimeout(lockTimer); clearTimeout(otpTimer); clearTimeout(syncTimer); clearInterval(syncInterval); rekeyAsked = false;
  setSyncBadge("off");
  if (IS_EXT) chrome.storage.session.remove("khSession");
  if (IS_ANDROID) NandNestAndroid.locked();
  $("bioUnlockBtn").classList.toggle("hidden", !bioUsable());
  show(loadBlob() ? "unlockView" : "setupView");
}
function bumpLock() { if (!session) return; clearTimeout(lockTimer); lockTimer = setTimeout(() => { lock(); toast("Locked after 5 minutes idle"); }, AUTO_LOCK_MS); }
["pointerdown", "keydown", "scroll", "touchstart"].forEach(e => document.addEventListener(e, bumpLock, { passive: true }));

$("setupPw").addEventListener("input", e => paintStrength($("setupStrength"), e.target.value));
$("setupForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const a = $("setupPw").value, b = $("setupPw2").value;
  if (a.length < 12) return $("setupErr").textContent = "Use at least 12 characters.";
  if (a !== b) return $("setupErr").textContent = "The two passwords don't match.";
  const hint = $("setupHint").value.trim();
  if (hint && hint.toLowerCase().includes(a.toLowerCase())) return $("setupErr").textContent = "Your hint contains the password itself. Use a clue instead.";
  $("setupErr").textContent = "Creating…";
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const raw = await deriveRaw(a, salt, KDF_ITERATIONS);
  const secret = newRecoverySecret();
  const keyMeta = { hint, secret, rk: await wrapForRecovery(secret, raw), updated: new Date().toISOString() };
  session = { key: await keyFromRaw(raw), salt, iter: KDF_ITERATIONS, data: { entries: [], keyMeta } };
  raw.fill(0);
  await persist();
  $("setupPw").value = $("setupPw2").value = $("setupHint").value = ""; $("setupErr").textContent = "";
  await openVault();
  showKit(secret);
});
$("unlockForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("unlockBtn").disabled = true; $("unlockErr").textContent = "Unlocking…";
  try {
    session = await decryptVault($("unlockPw").value, loadBlob());
    if (!Array.isArray(session.data.entries)) session.data.entries = [];
    $("unlockPw").value = ""; $("unlockErr").textContent = "";
    openVault();
  } catch {
    session = null; $("unlockErr").textContent = "That vault password didn't work."; $("unlockPw").select();
  } finally { $("unlockBtn").disabled = false; }
});
async function openVault() {
  if (pendingJoinToken) { // came here through "Get my vault from sync"
    session.data.sync = { ...(session.data.sync || {}), token: pendingJoinToken.token, gistId: pendingJoinToken.gistId };
    pendingJoinToken = null; await saveLocal();
  }
  if (IS_EXT) await extOpened();
  if (IS_ANDROID) await androidOpened();
  show("vaultView"); render(); bumpLock();
  setSyncBadge(session.data.sync?.token ? "idle" : "off");
  syncInterval = setInterval(() => syncNow(), 2 * 60 * 1000);
  syncNow();
}
$("lockBtn").onclick = () => lock();

// ---------- icons (static SVG, no user data) ----------
const ICON = {
  user: '<svg viewBox="0 0 24 24"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4.4 3.6-7 8-7s8 2.6 8 7"/></svg>',
  key: '<svg viewBox="0 0 24 24"><circle cx="8" cy="15" r="4.5"/><path d="M11.2 11.8 20 3M16 7l3 3M14 9l2 2"/></svg>',
  code: '<svg viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="M7 12h.01M10.5 12h.01M14 12h.01M17.5 12h.01"/></svg>',
  eye: '<svg viewBox="0 0 24 24"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>',
  eyeOff: '<svg viewBox="0 0 24 24"><path d="M3 3l18 18M10.6 5.1A10.8 10.8 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3.2 4M6.6 6.6A17 17 0 0 0 2 12s3.6 7 10 7a10 10 0 0 0 5.4-1.6M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>',
  edit: '<svg viewBox="0 0 24 24"><path d="M4 20h4L19 9l-4-4L4 16v4zM13.5 6.5l4 4"/></svg>',
  fill: '<svg viewBox="0 0 24 24"><path d="M5 12h12M13 6l6 6-6 6"/></svg>',
  wand: '<svg viewBox="0 0 24 24"><path d="M4 20 16 8M14 4v3M18.5 5.5l-2 2M20 10h-3M9 3l.8 1.7L11.5 5.5 9.8 6.3 9 8l-.8-1.7L6.5 5.5l1.7-.8z"/></svg>',
  more: '<svg viewBox="0 0 24 24"><circle cx="5" cy="12" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="19" cy="12" r="1.6"/></svg>',
  lock: '<svg viewBox="0 0 24 24"><rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/></svg>',
  tab: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="3"/><path d="M3 9h18"/></svg>',
  health: '<svg viewBox="0 0 24 24"><path d="M12 21s-8-4.6-8-11a4.5 4.5 0 0 1 8-2.8A4.5 4.5 0 0 1 20 10c0 6.4-8 11-8 11z"/><path d="M7 12h3l1.5-3 2 6 1.5-3h2"/></svg>',
  sync: '<svg viewBox="0 0 24 24"><path d="M20 11a8 8 0 0 0-14.3-4.9L4 8M4 4v4h4M4 13a8 8 0 0 0 14.3 4.9L20 16M20 20v-4h-4"/></svg>',
  apps: '<svg viewBox="0 0 24 24"><rect x="4" y="4" width="6.5" height="6.5" rx="1.5"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1.5"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1.5"/><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1.5"/></svg>',
  finger: '<svg viewBox="0 0 24 24"><path d="M12 11v3a8 8 0 0 1-1.5 4.6M8.5 7.5A4.5 4.5 0 0 1 16.5 10v3a12 12 0 0 1-.8 4.3M7.5 11v2a6 6 0 0 1-1.2 3.6M5 7.5a8 8 0 0 1 14 2.5v2"/></svg>',
  life: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M5.6 5.6l3.6 3.6M14.8 14.8l3.6 3.6M18.4 5.6l-3.6 3.6M9.2 14.8l-3.6 3.6"/></svg>',
  backup: '<svg viewBox="0 0 24 24"><path d="M12 4v11M7.5 10.5 12 15l4.5-4.5M4 17v2a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-2"/></svg>',
  theme: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"/></svg>',
  moon: '<svg viewBox="0 0 24 24"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/></svg>',
  shield: '<svg viewBox="0 0 24 24"><path d="M12 3 5 6v5c0 4.5 3 8 7 10 4-2 7-5.5 7-10V6z"/></svg>',
  back: '<svg viewBox="0 0 24 24"><path d="M15 5l-7 7 7 7"/></svg>',
  close: '<svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6 6 18"/></svg>',
};
function iconButton(el, icon, label, shortLabel) { el.innerHTML = ICON[icon] + '<span class="lbl"></span>'; el.querySelector(".lbl").textContent = shortLabel || label; el.title = label; el.setAttribute("aria-label", label); }


// ---------- recovery key & hint ----------
let kitSecret = null, nudgeHidden = false;
function showKit(secret) {
  kitSecret = secret; $("kitCode").textContent = formatRecovery(secret); $("kitOk").checked = false; $("kitDone").disabled = true;
  if (IS_ANDROID && NandNestAndroid.allowScreenshots) NandNestAndroid.allowScreenshots(true);
  $("kitDlg").showModal();
}
$("kitDlg").addEventListener("close", () => { if (IS_ANDROID && NandNestAndroid.allowScreenshots) NandNestAndroid.allowScreenshots(false); });
$("kitOk").onchange = () => { $("kitDone").disabled = !$("kitOk").checked; };
$("kitDone").onclick = () => { kitSecret = null; $("kitCode").textContent = ""; $("kitDlg").close(); render(); rkRefresh(); };
$("kitDlg").addEventListener("cancel", (e) => { if (!$("kitOk").checked) e.preventDefault(); });
$("kitCopy").onclick = () => copy(formatRecovery(kitSecret), "Recovery key copied", true);
$("kitSave").onclick = () => {
  const text = "NandNest recovery key\n\n" + formatRecovery(kitSecret) + "\n\nIf you forget your vault password, open NandNest, tap \"Forgot your vault password?\" and enter this key.\nKeep it private: with this key and your device or sync, someone could open your vault.\nCreated " + new Date().toLocaleDateString() + "\n";
  const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" })); a.download = "NandNest-recovery-key.txt"; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
};
function rkRefresh() {
  if (!session) return;
  const km = session.data.keyMeta || {};
  $("rkInfo").textContent = km.rk
    ? "Your recovery key is set up" + (km.hint ? " and you have a hint." : ". You haven't added a hint.")
    : "No recovery key yet. Set one up so you can get back in if you ever forget your vault password.";
  $("rkBtn").textContent = km.rk ? "Make a new recovery key" : "Set up recovery key";
  $("rkRowSub").textContent = km.rk ? (km.hint ? "Recovery key and hint are set up" : "Recovery key is set up") : "Not set up yet: tap to set up";
  $("hintBtn").textContent = km.hint ? "Change hint" : "Add a hint";
}
function openRk(mode) {
  if ($("menuDlg").open) $("menuDlg").close();
  const km = session.data.keyMeta || {};
  $("rkForm").reset(); $("rkErr").textContent = ""; $("rkForm").dataset.mode = mode;
  $("rkHint").value = km.hint || "";
  $("rkTitle").textContent = mode === "hint" ? "Password hint" : (km.rk ? "Make a new recovery key" : "Set up a recovery key");
  $("rkText").textContent = mode === "hint" ? "A short clue shown on the unlock screen when you tap \"Forgot your vault password?\"."
    : (km.rk ? "Your old recovery key will stop working. Type your vault password to get a new one." : "Type your vault password and NandNest will give you a recovery key to save.");
  $("rkHintWrap").classList.toggle("hidden", mode !== "hint");
  $("rkGo").textContent = mode === "hint" ? "Save hint" : "Show my recovery key";
  $("rkDlg").showModal();
}
$("rkBtn").onclick = () => openRk("key");
$("hintBtn").onclick = () => openRk("hint");
$("rkCancel").onclick = () => $("rkDlg").close();
$("rkForm").addEventListener("submit", async (e) => {
  e.preventDefault(); $("rkErr").textContent = "Checking…";
  const pw = $("rkPw").value, blob = loadBlob();
  let raw; try { raw = await deriveRaw(pw, b64.from(blob.salt), blob.iter); await decryptWithKey(await keyFromRaw(raw), blob); }
  catch { return $("rkErr").textContent = "That vault password didn't work."; }
  const km = { ...(session.data.keyMeta || {}) };
  if ($("rkForm").dataset.mode === "hint") {
    const hint = $("rkHint").value.trim();
    if (hint && hint.toLowerCase().includes(pw.toLowerCase())) { raw.fill(0); return $("rkErr").textContent = "Your hint contains the password itself. Use a clue instead."; }
    km.hint = hint; km.updated = new Date().toISOString(); session.data.keyMeta = km;
    raw.fill(0); await persist(); $("rkDlg").close(); rkRefresh(); toast(hint ? "Hint saved" : "Hint removed");
  } else {
    const secret = newRecoverySecret();
    session.data.keyMeta = { ...km, secret, rk: await wrapForRecovery(secret, raw), updated: new Date().toISOString() };
    raw.fill(0); await persist(); $("rkDlg").close(); showKit(secret);
  }
});
// unlock screen: forgot password
$("forgotBtn").onclick = () => {
  const blob = loadBlob() || {}, box = $("forgotBox"), open = box.classList.toggle("hidden") === false;
  if (!open) return;
  $("hintBox").classList.add("hidden"); $("hintText").textContent = blob.hint || "";
  $("showHintBtn").classList.toggle("hidden", !blob.hint);
  $("useRecoveryBtn").classList.toggle("hidden", !blob.rk);
  $("forgotText").textContent = blob.rk ? "Still stuck? Use the recovery key you saved when you set up NandNest."
    : (blob.hint ? "This vault has no recovery key, so the hint is the only clue. " : "This vault has no hint or recovery key. ") + "If it was synced, or you have a backup file, you'll still need this vault password to open it. That's what keeps it private.";
};
$("showHintBtn").onclick = () => { $("showHintBtn").classList.add("hidden"); $("hintBox").classList.remove("hidden"); $("hintBox").classList.add("revealed"); };
$("useRecoveryBtn").onclick = () => { $("recoverForm").reset(); $("recErr").textContent = ""; paintStrength($("recStrength"), ""); $("recoverDlg").showModal(); };
$("recCancel").onclick = () => $("recoverDlg").close();
$("recNew").addEventListener("input", e => paintStrength($("recStrength"), e.target.value));
$("recoverForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const n = $("recNew").value, hint = $("recHint").value.trim();
  if (n.length < 12) return $("recErr").textContent = "Use at least 12 characters.";
  if (n !== $("recNew2").value) return $("recErr").textContent = "The new passwords don't match.";
  if (hint && hint.toLowerCase().includes(n.toLowerCase())) return $("recErr").textContent = "Your hint contains the password itself. Use a clue instead.";
  $("recGo").disabled = true; $("recErr").textContent = "Checking your recovery key…";
  try {
    const blob = loadBlob();
    let data;
    try { const old = await unwrapRecovery($("recCode").value, blob.rk); data = await decryptWithKey(await keyFromRaw(old), blob); old.fill(0); }
    catch { return $("recErr").textContent = "That recovery key didn't work. Check it and try again."; }
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const raw = await deriveRaw(n, salt, KDF_ITERATIONS);
    if (!data.keyMeta?.secret) data.keyMeta = { ...(data.keyMeta || {}), secret: normRecovery($("recCode").value) };
    data.keyMeta.hint = hint;
    await rewrapRecovery(data, raw);
    if (!Array.isArray(data.entries)) data.entries = [];
    session = { key: await keyFromRaw(raw), salt, iter: KDF_ITERATIONS, data }; raw.fill(0);
    const nb = await saveLocal();
    if (data.sync?.gistId) { try { await gist.write(data.sync.token, data.sync.gistId, nb); } catch {} }
    $("recoverDlg").close(); $("forgotBox").classList.add("hidden");
    await openVault(); toast("Welcome back! Your new vault password is set.");
  } finally { $("recGo").disabled = false; }
});


// ---------- menu: short list, each item opens its own page ----------
function buildMenu() {
  $("menuBack").innerHTML = ICON.back; $("menuClose").innerHTML = ICON.close;
  document.querySelectorAll(".mrow").forEach(r => {
    const t = document.createElement("span"); t.className = "mtxt"; while (r.firstChild) t.appendChild(r.firstChild);
    const ic = document.createElement("span"); ic.className = "mic"; ic.innerHTML = ICON[r.dataset.icon] || "";
    r.append(ic, t);
    if (r.dataset.panel) { const ch = document.createElement("span"); ch.className = "chev"; ch.textContent = "›"; r.appendChild(ch); r.onclick = () => menuShow(r.dataset.panel); }
  });
}
function menuShow(panel) {
  document.querySelectorAll(".mpanel").forEach(p => p.classList.toggle("hidden", p.id !== panel));
  $("menuHome").classList.toggle("hidden", !!panel);
  $("menuBack").classList.toggle("hidden", !panel);
  $("menuTitle").textContent = panel ? $(panel).dataset.title : "Menu";
  if (panel === "rkSection") rkRefresh();
  if (panel === "themePanel") paintThemeSeg();
}
function openMenu(panel) { rkRefresh(); paintThemeSeg(); menuShow(panel || null); if (!$("menuDlg").open) $("menuDlg").showModal(); }
$("menuBack").onclick = () => menuShow(null);
// ---------- light / dark ----------
function paintThemeBtn() { const dark = document.documentElement.dataset.theme === "dark"; iconButton($("themeBtn"), dark ? "theme" : "moon", dark ? "Switch to light mode" : "Switch to dark mode"); }
function paintThemeSeg() {
  const pref = themePref();
  document.querySelectorAll("#themeSeg button").forEach(b => b.classList.toggle("on", b.dataset.themeChoice === pref));
  $("themeRowSub").textContent = { light: "Light", dark: "Dark", system: "Matches your phone" }[pref];
}
function setTheme(pref) { setThemePref(pref); paintThemeBtn(); paintThemeSeg(); }
$("themeBtn").onclick = () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
document.querySelectorAll("#themeSeg button").forEach(b => b.onclick = () => setTheme(b.dataset.themeChoice));
window.addEventListener("nandnest-theme", () => { paintThemeBtn(); });

// ---------- list ----------
let filter = "all"; // "all", "fav", or a folder name
const SUGGESTED_FOLDERS = ["Social", "Email", "Banking", "Shopping", "Work", "Games", "Streaming"];
function folders() { return [...new Set(session.data.entries.map(x => (x.folder || "").trim()).filter(Boolean))].sort((a, b) => a.localeCompare(b)); }
function avatarColor(name) { let h = 0; for (const c of name.toLowerCase()) h = (h * 31 + c.charCodeAt(0)) >>> 0; return `hsl(${h % 360} 55% 45%)`; }
function renderChips() {
  const chips = $("chips"); chips.innerHTML = "";
  const list = folders();
  const hasFav = session.data.entries.some(x => x.fav);
  if (!list.length && !hasFav) { chips.classList.add("hidden"); if (filter !== "all") filter = "all"; return; }
  chips.classList.remove("hidden");
  if (filter !== "all" && filter !== "fav" && !list.includes(filter)) filter = "all";
  const chip = (label, value) => { const b = document.createElement("button"); b.type = "button"; b.textContent = label; b.className = filter === value ? "on" : ""; b.onclick = () => { filter = value; render(); }; chips.appendChild(b); };
  chip("All", "all"); if (hasFav) chip("★ Favourites", "fav");
  for (const f of list) chip(f, f);
}
function render() {
  renderChips();
  const q = $("search").value.trim().toLowerCase();
  const here = (x) => currentHost && entryMatchesHost(x, currentHost) ? 1 : 0;
  const entries = session.data.entries
    .filter(x => filter === "all" || (filter === "fav" ? x.fav : (x.folder || "").trim() === filter))
    .filter(x => !q || [x.site, x.url, x.user, x.notes, x.folder].some(f => (f || "").toLowerCase().includes(q)))
    .sort((a, b) => here(b) - here(a) || (b.fav ? 1 : 0) - (a.fav ? 1 : 0) || a.site.localeCompare(b.site, undefined, { sensitivity: "base" }));
  const list = $("list"); list.innerHTML = "";
  if (!session.data.keyMeta?.rk && !nudgeHidden && !IS_EXT) {
    const n = document.createElement("div"); n.className = "nudge";
    n.innerHTML = '<p><strong>Never get locked out.</strong> Set up a recovery key in case you forget your vault password.</p><button type="button" class="primary">Set up</button><button type="button">Later</button>';
    const [go, later] = n.querySelectorAll("button"); go.onclick = () => openRk("key"); later.onclick = () => { nudgeHidden = true; render(); };
    list.appendChild(n);
  }
  if (!entries.length) {
    const e = document.createElement("div"); e.className = "empty";
    if (session.data.entries.length) e.textContent = "No logins match.";
    else { e.innerHTML = '<img src="icon.svg" alt=""><strong>Your nest is empty</strong><span></span>'; e.querySelector("span").textContent = "Tap + Add to save your first login, or import them from Chrome under More."; }
    list.appendChild(e); return;
  }
  for (const x of entries) {
    const el = document.createElement("div"); el.className = "item";
    const head = document.createElement("div"); head.className = "head";
    const av = document.createElement("div"); av.className = "avatar"; av.textContent = (x.site.trim()[0] || "?").toUpperCase(); av.style.background = avatarColor(x.site);
    const info = document.createElement("div"); info.style.flex = "1"; info.style.minWidth = "0";
    const site = document.createElement("div"); site.className = "site"; site.textContent = x.site;
    if (x.folder) { const t = document.createElement("span"); t.className = "tag"; t.textContent = x.folder; site.appendChild(t); }
    const user = document.createElement("div"); user.className = "user"; user.textContent = x.user || "(no username)";
    info.append(site, user);
    const star = document.createElement("button"); star.type = "button"; star.className = "star" + (x.fav ? " on" : "");
    star.textContent = x.fav ? "★" : "☆"; star.title = x.fav ? "Remove from favourites" : "Add to favourites"; star.setAttribute("aria-label", star.title);
    star.onclick = async () => { x.fav = !x.fav; x.updated = new Date().toISOString(); await persist(); render(); };
    const hbtn = (label, icon, fn) => { const b = document.createElement("button"); b.type = "button"; b.className = "small act icon"; iconButton(b, icon, label); b.onclick = fn; return b; };
    const headBtns = [];
    if (x.pw) { const sb = hbtn("Show password", "eye", () => {
      const showing = user.dataset.pw === "1";
      user.textContent = showing ? (x.user || "(no username)") : (x.user ? x.user + "  ·  " : "") + x.pw;
      user.dataset.pw = showing ? "0" : "1"; iconButton(sb, showing ? "eye" : "eyeOff", showing ? "Show password" : "Hide password");
    }); headBtns.push(sb); }
    headBtns.push(hbtn("Edit", "edit", () => openEditor(x.id)));
    head.append(av, info, ...headBtns, star);
    el.appendChild(head);
    let otpEl = null;
    if (x.totp) { otpEl = document.createElement("div"); otpEl.className = "otp"; otpEl.dataset.id = x.id; el.appendChild(otpEl); }
    const act = document.createElement("div"); act.className = "actions";
    const btn = (label, icon, fn, cls = "", short) => { const b = document.createElement("button"); b.type = "button"; b.className = "small act " + cls; iconButton(b, icon, label, short); b.onclick = fn; act.appendChild(b); return b; };
    if (here(x) && x.pw) btn("Fill on this site", "fill", () => extFill(x), "primary", "Fill");
    if (x.user) btn("Copy username", "user", () => copy(x.user, "Username copied"));
    if (x.pw) btn("Copy password", "key", () => copy(x.pw, "Password copied, clears in 30s", true), here(x) ? "" : "primary");
    if (x.totp) btn("Copy 2FA code", "code", async () => copy((await totpNow(x.totp)).code, "2FA code copied", true), "", "Copy 2FA");

    el.appendChild(act); list.appendChild(el);
  }
  tickOtp();
}
// ---------- 2FA codes (TOTP, RFC 6238) ----------
function parseTotp(input) {
  let secret = input.trim(), digits = 6, period = 30, algo = "SHA-1";
  if (/^otpauth:\/\//i.test(secret)) {
    const u = new URL(secret);
    secret = u.searchParams.get("secret") || "";
    digits = +(u.searchParams.get("digits") || 6); period = +(u.searchParams.get("period") || 30);
    const a = (u.searchParams.get("algorithm") || "SHA1").toUpperCase(); algo = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" }[a] || "SHA-1";
  }
  secret = secret.replace(/[\s-]/g, "").replace(/=+$/, "").toUpperCase();
  if (!secret || /[^A-Z2-7]/.test(secret) || ![6, 7, 8].includes(digits) || !(period > 0)) throw new Error("bad totp");
  const bytes = []; let bits = 0, val = 0;
  for (const c of secret) { val = (val << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c); bits += 5; if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8; } }
  if (bytes.length < 5) throw new Error("bad totp");
  return { key: new Uint8Array(bytes), digits, period, algo };
}
async function totpAt(input, timeMs) {
  const t = parseTotp(input);
  const counter = Math.floor(timeMs / 1000 / t.period);
  const msg = new Uint8Array(8); let c = counter;
  for (let i = 7; i >= 0; i--) { msg[i] = c & 255; c = Math.floor(c / 256); }
  const k = await crypto.subtle.importKey("raw", t.key, { name: "HMAC", hash: t.algo }, false, ["sign"]);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", k, msg));
  const o = h[h.length - 1] & 15;
  const bin = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return { code: String(bin % 10 ** t.digits).padStart(t.digits, "0"), left: t.period - Math.floor(timeMs / 1000) % t.period };
}
const totpNow = (input) => totpAt(input, Date.now());
let otpTimer = null;
async function tickOtp() {
  clearTimeout(otpTimer);
  const els = document.querySelectorAll(".otp[data-id]");
  if (!session || !els.length) return;
  for (const el of els) {
    const x = session.data.entries.find(e => e.id === el.dataset.id); if (!x) continue;
    try { const { code, left } = await totpNow(x.totp); const half = Math.ceil(code.length / 2);
      el.textContent = code.slice(0, half) + " " + code.slice(half);
      const s = document.createElement("small"); s.textContent = `2FA code · ${left}s`; el.appendChild(s);
    } catch { el.textContent = "2FA key looks wrong. Edit this login to fix it."; }
  }
  otpTimer = setTimeout(tickOtp, 1000);
}
$("search").addEventListener("input", render);

async function copy(text, msg, sensitive = false) {
  if (IS_ANDROID) { NandNestAndroid.copy(text, sensitive); toast(msg); return; }
  try { await navigator.clipboard.writeText(text); }
  catch { // fallback for older browsers / file:// pages
    const t = document.createElement("textarea"); t.value = text; t.style.position = "fixed"; t.style.opacity = "0";
    document.body.appendChild(t); t.select(); document.execCommand("copy"); t.remove();
  }
  toast(msg);
  if (sensitive) {
    clearTimeout(clipTimer);
    clipTimer = setTimeout(async () => { try { if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText(""); } catch { try { await navigator.clipboard.writeText(""); } catch {} } }, CLIPBOARD_CLEAR_MS);
  }
}

// ---------- editor ----------
function openEditor(id) {
  editingId = id || null;
  const x = id ? session.data.entries.find(e => e.id === id) : { site: "", url: "", user: "", pw: "", notes: "", folder: filter !== "all" && filter !== "fav" ? filter : "", fav: filter === "fav" };
  $("entryTitle").textContent = id ? "Edit login" : "Add login";
  $("fSite").value = x.site; $("fUrl").value = x.url || ""; $("fUser").value = x.user; $("fPw").value = x.pw; $("fNotes").value = x.notes;
  $("fFolder").value = x.folder || ""; $("fTotp").value = x.totp || ""; $("fFav").checked = !!x.fav; $("entryErr").textContent = "";
  $("folderList").innerHTML = ""; for (const f of [...new Set([...folders(), ...SUGGESTED_FOLDERS])]) { const o = document.createElement("option"); o.value = f; $("folderList").appendChild(o); }
  $("fPw").type = "password"; $("fPwShow").textContent = "Show";
  $("entryDelete").classList.toggle("hidden", !id);
  paintStrength($("fStrength"), x.pw);
  $("entryDlg").showModal(); $("fSite").focus();
}
$("addBtn").onclick = () => openEditor(null);
$("entryCancel").onclick = () => $("entryDlg").close();
$("fPw").addEventListener("input", e => paintStrength($("fStrength"), e.target.value));
$("fPwShow").onclick = () => { const p = $("fPw"); p.type = p.type === "password" ? "text" : "password"; $("fPwShow").textContent = p.type === "password" ? "Show" : "Hide"; };
$("fPwGen").onclick = () => openGenerator(true);
$("entryForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const site = $("fSite").value.trim(); if (!site) return;
  const now = new Date().toISOString();
  const totp = $("fTotp").value.trim();
  if (totp) { try { parseTotp(totp); } catch { $("entryErr").textContent = "That 2FA setup key doesn't look right. It should be letters A-Z and numbers 2-7."; $("fTotp").focus(); return; } }
  $("entryErr").textContent = "";
  const fields = { site, url: $("fUrl").value.trim(), user: $("fUser").value.trim(), pw: $("fPw").value, notes: $("fNotes").value,
    folder: $("fFolder").value.trim(), totp, fav: $("fFav").checked, updated: now };
  if (editingId) {
    const x = session.data.entries.find(e => e.id === editingId);
    if (x.pw !== fields.pw) { if (x.pw) (x.history ||= []).unshift({ pw: x.pw, until: now }), x.history.splice(5); fields.pwChanged = now; delete x.leaked; }
    Object.assign(x, fields);
  } else session.data.entries.push({ id: uid(), created: now, pwChanged: now, ...fields });
  await persist(); $("entryDlg").close(); render(); toast("Saved");
});
$("entryDelete").onclick = async () => {
  const x = session.data.entries.find(e => e.id === editingId);
  if (!(await confirmBox("Delete this login?", `"${x.site}" will be removed from your vault.`, "Delete"))) return;
  session.data.entries = session.data.entries.filter(e => e.id !== editingId);
  (session.data.deleted ||= {})[editingId] = new Date().toISOString();
  await persist(); $("entryDlg").close(); render(); toast("Deleted");
};

// ---------- generator ----------
function genOpts() { return { upper: $("gUpper").checked, lower: $("gLower").checked, digits: $("gDigits").checked, symbols: $("gSymbols").checked, noAmbig: $("gAmbig").checked }; }
function regen() {
  const len = +$("genLen").value; $("genLenVal").textContent = len;
  const { pw, bits } = generatePassword(len, genOpts());
  $("genOut").textContent = pw; $("genBits").textContent = `About ${bits} bits of strength`;
}
function openGenerator(forEntry) {
  genTarget = forEntry ? "entry" : null;
  $("genUse").classList.toggle("hidden", !forEntry);
  regen(); $("genDlg").showModal();
}
["genLen", "gUpper", "gLower", "gDigits", "gSymbols", "gAmbig"].forEach(id => $(id).addEventListener("input", regen));
$("genRegen").onclick = regen;
$("genCopy").onclick = () => copy($("genOut").textContent, "Copied, clears in 30s", true);
$("genUse").onclick = () => { $("fPw").value = $("genOut").textContent; paintStrength($("fStrength"), $("fPw").value); $("genDlg").close(); };
$("genClose").onclick = () => $("genDlg").close();
$("genBtn").onclick = () => openGenerator(false);

// ---------- backup / settings ----------
$("menuBtn").onclick = () => openMenu();
$("menuClose").onclick = () => $("menuDlg").close();
$("exportBtn").onclick = () => {
  if (IS_ANDROID) { NandNestAndroid.saveBackup(JSON.stringify(store.get())); return; }
  const raw = JSON.stringify(store.get());
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([raw], { type: "application/json" }));
  a.download = `vault-backup-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  toast("Backup downloaded (encrypted)");
};
const IN_POPUP = IS_EXT && new URLSearchParams(location.search).has("popup");
function openFullPage() { chrome.tabs.create({ url: chrome.runtime.getURL("index.html") }); window.close(); }
const startImport = () => IN_POPUP ? openFullPage() : $("importFile").click();
$("importBtn").onclick = startImport; $("importFromSetup").onclick = startImport;
$("importFile").addEventListener("change", async (e) => {
  const file = e.target.files[0]; e.target.value = ""; if (!file) return;
  let blob; try { blob = JSON.parse(await file.text()); } catch { return toast("That file isn't a vault backup"); }
  if (!blob || blob.app !== "myvault" || !blob.ct) return toast("That file isn't a vault backup");
  if (loadBlob() && !(await confirmBox("Replace this vault?", "Restoring replaces the vault on this device with the backup. You'll unlock it with the vault password the backup was made with.", "Replace"))) return;
  await store.set(blob);
  lock(); toast("Backup restored. Unlock with its vault password.");
});
$("changePwBtn").onclick = () => { $("menuDlg").close(); $("pwForm").reset(); $("pwErr").textContent = ""; paintStrength($("pwStrength"), ""); $("pwDlg").showModal(); };
$("pwCancel").onclick = () => $("pwDlg").close();
$("pwNew").addEventListener("input", e => paintStrength($("pwStrength"), e.target.value));
$("pwForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const n = $("pwNew").value;
  if (n.length < 12) return $("pwErr").textContent = "Use at least 12 characters.";
  if (n !== $("pwNew2").value) return $("pwErr").textContent = "The new passwords don't match.";
  $("pwErr").textContent = "Checking…";
  try { await decryptVault($("pwOld").value, loadBlob()); } catch { return $("pwErr").textContent = "Current vault password is wrong."; }
  await syncNow(); // pick up changes from other devices before switching keys
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const raw = await deriveRaw(n, salt, KDF_ITERATIONS);
  await rewrapRecovery(session.data, raw);
  session.key = await keyFromRaw(raw); session.salt = salt; session.iter = KDF_ITERATIONS; raw.fill(0);
  if (IS_EXT) extPublish();
  if (IS_ANDROID) androidPublish();
  const blob = await saveLocal();
  if (session.data.sync?.gistId) { try { await gist.write(session.data.sync.token, session.data.sync.gistId, blob); setSyncBadge("ok"); } catch { setSyncBadge("error", "Couldn't upload the new vault password. Try Sync now."); } } $("pwDlg").close(); toast("Vault password changed. Download a fresh backup.");
});
$("wipeBtn").onclick = async () => {
  if (!(await confirmBox("Erase the vault?", "This deletes every saved login from this device. Without a backup file or sync they are gone for good. A synced copy on GitHub is not touched.", "Erase"))) return;
  await store.remove(); lock(); toast("Vault erased");
};

// ---------- fingerprint / face unlock (WebAuthn PRF) ----------
// A passkey on this device produces a secret (PRF) only after your fingerprint/face/screen lock.
// That secret encrypts a copy of the vault key, kept on this device only (never synced).
const BIO_KEY = "myvault.bio";
const bioLoad = () => { try { return JSON.parse(localStorage.getItem(BIO_KEY)); } catch { return null; } };
function bioUsable() {
  if (IS_ANDROID) { const b = loadBlob(); return !!b && NandNestAndroid.bioEnrolled(b.salt); }
  const bio = bioLoad(), blob = loadBlob();
  if (!bio || !blob) return false;
  if (bio.vaultSalt !== blob.salt || bio.iter !== blob.iter) { localStorage.removeItem(BIO_KEY); return false; } // vault password changed
  return true;
}
async function prfKey(prfOut) {
  const base = await crypto.subtle.importKey("raw", prfOut, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: enc.encode("myvault-bio-v1"), info: new Uint8Array() }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function prfEval(credId, prfSalt) {
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: location.hostname, timeout: 60000,
    allowCredentials: [{ type: "public-key", id: credId }], userVerification: "required",
    extensions: { prf: { eval: { first: prfSalt } } } } });
  const out = cred.getClientExtensionResults().prf?.results?.first;
  if (!out) throw new Error("noprf");
  return out;
}
function bioRefreshMenu() {
  const on = bioUsable();
  if (IS_ANDROID) {
    const avail = NandNestAndroid.bioAvailable();
    $("bioInfo").textContent = !avail ? "This phone has no fingerprint or face unlock set up in Android settings." :
      on ? "On. Unlock with your fingerprint." : "Unlock with your fingerprint instead of typing your vault password.";
    $("bioSetupBtn").classList.toggle("hidden", on || !avail); $("bioOffBtn").classList.toggle("hidden", !on);
    return;
  }
  $("bioInfo").textContent = !window.PublicKeyCredential ? "This browser doesn't support fingerprint/face unlock." :
    on ? "On. You can unlock this device with your fingerprint, face or screen lock." : "Unlock with your fingerprint, face or screen lock instead of typing your vault password on this device.";
  $("bioSetupBtn").classList.toggle("hidden", on || !window.PublicKeyCredential);
  $("bioOffBtn").classList.toggle("hidden", !on);
}
$("menuBtn").addEventListener("click", bioRefreshMenu);
$("syncBadge").addEventListener("click", bioRefreshMenu);
$("bioSetupBtn").onclick = () => { $("menuDlg").close(); $("bioForm").reset(); $("bioErr").textContent = ""; $("bioDlg").showModal(); };
$("bioCancel").onclick = () => $("bioDlg").close();
$("bioOffBtn").onclick = () => { if (IS_ANDROID) NandNestAndroid.bioOff(); localStorage.removeItem(BIO_KEY); bioRefreshMenu(); toast("Fingerprint/face unlock turned off here"); };
$("bioForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pw = $("bioPw").value, blob = loadBlob();
  $("bioErr").textContent = "Checking…"; $("bioGo").disabled = true;
  try {
    let check; try { check = await decryptVault(pw, blob); } catch { $("bioErr").textContent = "That vault password is wrong."; return; }
    if (IS_ANDROID) { $("bioErr").textContent = "Touch the fingerprint sensor…"; NandNestAndroid.bioEnroll(b64.to(RAW.get(check.key)), blob.salt); return; }
    $("bioErr").textContent = "Follow your device's prompt…";
    const prfSalt = crypto.getRandomValues(new Uint8Array(32));
    let cred;
    try {
      cred = await navigator.credentials.create({ publicKey: {
        rp: { name: "NandNest", id: location.hostname },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "NandNest unlock", displayName: "NandNest unlock" },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
        authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required", residentKey: "preferred" },
        timeout: 60000, extensions: { prf: { eval: { first: prfSalt } } } } });
    } catch (err) { $("bioErr").textContent = err.name === "NotAllowedError" ? "Cancelled. Try again when you're ready." : "This device couldn't set it up (" + err.name + ")."; return; }
    const ext = cred.getClientExtensionResults().prf;
    if (!ext || ext.enabled === false) { $("bioErr").textContent = "Sorry, this device or browser can't do fingerprint/face unlock for web apps yet. On iPhone it needs iOS 18 or newer in Safari; on Android, Chrome."; return; }
    const credId = new Uint8Array(cred.rawId);
    const out = ext.results?.first || await prfEval(credId, prfSalt);
    const wrap = await prfKey(out);
    const base = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
    const raw = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: b64.from(blob.salt), iterations: blob.iter }, base, 256);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrap, raw);
    localStorage.setItem(BIO_KEY, JSON.stringify({ v: 1, credId: b64.to(credId), prfSalt: b64.to(prfSalt), iv: b64.to(iv), ct: b64.to(ct), vaultSalt: blob.salt, iter: blob.iter }));
    $("bioDlg").close(); toast("Done! Next time, unlock with your fingerprint or face.");
  } catch (err) { $("bioErr").textContent = err.message === "noprf" ? "Sorry, this device can't do fingerprint/face unlock for web apps yet." : "Something went wrong (" + (err.name || err.message) + ")."; }
  finally { $("bioGo").disabled = false; $("bioPw").value = ""; }
});
$("bioUnlockBtn").onclick = async () => {
  if (IS_ANDROID) { $("unlockErr").textContent = ""; NandNestAndroid.bioUnlock(); return; }
  const bio = bioLoad(), blob = loadBlob();
  $("unlockErr").textContent = "Follow your device's prompt…";
  try {
    const out = await prfEval(b64.from(bio.credId), b64.from(bio.prfSalt));
    const raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64.from(bio.iv) }, await prfKey(out), b64.from(bio.ct));
    const key = await keyFromRaw(raw);
    const data = await decryptWithKey(key, blob);
    session = { key, salt: b64.from(blob.salt), iter: blob.iter, data };
    if (!Array.isArray(session.data.entries)) session.data.entries = [];
    $("unlockErr").textContent = ""; openVault();
  } catch (err) {
    session = null;
    $("unlockErr").textContent = err.name === "NotAllowedError" ? "Cancelled. Use your vault password, or try again." : "Fingerprint/face unlock didn't work. Use your vault password.";
  }
};

// ---------- password health ----------
const OLD_DAYS = 365;
function healthReport() {
  const es = session.data.entries.filter(x => x.pw);
  const count = {}; for (const x of es) count[x.pw] = (count[x.pw] || 0) + 1;
  const now = Date.now();
  const issues = es.map(x => {
    const list = [];
    if (x.leaked) list.push(["leaked", `Found in ${x.leaked.toLocaleString()} leaked passwords. Change it now.`]);
    if (count[x.pw] > 1) list.push(["reused", `Same password used on ${count[x.pw] - 1} other login${count[x.pw] > 2 ? "s" : ""}.`]);
    if (x.pw.length < 10 || estimateBits(x.pw) < 50) list.push(["weak", "Weak: short or easy to guess."]);
    const changed = Date.parse(x.pwChanged || x.created || "");
    if (changed && now - changed > OLD_DAYS * 864e5) list.push(["old", `Not changed in over ${Math.floor((now - changed) / 864e5 / 365)} year(s).`]);
    return { x, list };
  }).filter(r => r.list.length);
  const rank = { leaked: 0, reused: 1, weak: 2, old: 3 };
  issues.sort((a, b) => rank[a.list[0][0]] - rank[b.list[0][0]] || a.x.site.localeCompare(b.x.site));
  const bad = issues.filter(r => r.list.some(([k]) => k !== "old")).length;
  const score = es.length ? Math.round(100 * (es.length - bad) / es.length) : 100;
  const n = (k) => issues.filter(r => r.list.some(([t]) => t === k)).length;
  return { total: es.length, issues, score, counts: { leaked: n("leaked"), reused: n("reused"), weak: n("weak"), old: n("old") } };
}
function renderHealth() {
  const r = healthReport();
  $("healthScore").textContent = r.total ? `${r.score} / 100` : "No passwords yet";
  $("healthScore").style.color = r.score >= 90 ? "var(--ok)" : r.score >= 60 ? "#d99a1e" : "var(--danger)";
  const c = r.counts, parts = [];
  if (c.leaked) parts.push(`${c.leaked} leaked`); if (c.reused) parts.push(`${c.reused} reused`); if (c.weak) parts.push(`${c.weak} weak`); if (c.old) parts.push(`${c.old} old`);
  $("healthSummary").textContent = !r.total ? "" : parts.length ? `${r.total} passwords checked: ${parts.join(", ")}. Tap a login to fix it. The Generate button makes a strong new one.` : `All ${r.total} passwords look good.`;
  const list = $("healthList"); list.innerHTML = "";
  for (const { x, list: probs } of r.issues) {
    const el = document.createElement("button"); el.type = "button"; el.className = "item"; el.style.cssText = "display:block;width:100%;text-align:left;margin-top:8px";
    const t = document.createElement("div"); t.className = "site"; t.textContent = x.site + (x.user ? ` (${x.user})` : "");
    el.appendChild(t);
    for (const [kind, msg] of probs) { const m = document.createElement("div"); m.className = "user"; m.style.color = kind === "old" ? "" : "var(--danger)"; m.textContent = msg; el.appendChild(m); }
    el.onclick = () => { $("healthDlg").close(); openEditor(x.id); };
    list.appendChild(el);
  }
}
async function sha1Hex(text) { const h = await crypto.subtle.digest("SHA-1", enc.encode(text)); return [...new Uint8Array(h)].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase(); }
async function leakCount(pw) {
  const hash = await sha1Hex(pw), prefix = hash.slice(0, 5), suffix = hash.slice(5);
  const res = await fetch("https://api.pwnedpasswords.com/range/" + prefix, { headers: { "Add-Padding": "true" }, cache: "no-store", referrerPolicy: "no-referrer" });
  if (!res.ok) throw new Error("http " + res.status);
  for (const line of (await res.text()).split("\n")) { const [suf, n] = line.trim().split(":"); if (suf === suffix) return +n; }
  return 0;
}
$("healthBtn").onclick = () => { $("menuDlg").close(); $("leakStatus").textContent = ""; renderHealth(); $("healthDlg").showModal(); };
$("healthClose").onclick = () => $("healthDlg").close();
$("leakBtn").onclick = async () => {
  const pws = [...new Set(session.data.entries.filter(x => x.pw).map(x => x.pw))];
  if (!pws.length) return;
  $("leakBtn").disabled = true; let done = 0, hits = 0;
  try {
    const found = new Map();
    for (const pw of pws) { $("leakStatus").textContent = `Checking ${++done} of ${pws.length}…`; const n = await leakCount(pw); if (n) { found.set(pw, n); hits++; } }
    let changed = false;
    for (const x of session.data.entries) { const n = found.get(x.pw) || 0; if ((x.leaked || 0) !== n) { if (n) x.leaked = n; else delete x.leaked; changed = true; } }
    if (changed) await persist();
    $("leakStatus").textContent = hits ? `${hits} password${hits > 1 ? "s were" : " was"} found in leaks.` : "None of your passwords were found in leaks. 🎉";
    renderHealth(); render();
  } catch { $("leakStatus").textContent = "Couldn't reach the leak checker. Check your internet and try again."; }
  finally { $("leakBtn").disabled = false; }
};

// ---------- import from Chrome / other password managers (CSV) ----------
function parseCSV(text) {
  text = text.replace(/^﻿/, "");
  const rows = []; let row = [], field = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { field += '"'; i++; } else q = false; } else field += c; }
    else if (c === '"') q = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") { if (c === "\r" && text[i + 1] === "\n") i++; row.push(field); rows.push(row); row = []; field = ""; }
    else field += c;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  return rows.filter(r => r.some(f => f.trim()));
}
const CSV_MAP = {
  site: ["name", "title", "site", "account", "service"],
  url: ["url", "login_uri", "website", "web site", "web address", "login url", "uri"],
  user: ["username", "login_username", "login", "user", "email", "user name", "e-mail"],
  pw: ["password", "login_password", "pass"],
  notes: ["note", "notes", "extra", "comments"],
  totp: ["totp", "login_totp", "otpauth", "otp", "one-time password", "2fa"],
  folder: ["folder", "grouping", "group", "category", "vault", "tags"],
  fav: ["favorite", "favourite", "fav"],
};
function csvToEntries(text) {
  const rows = parseCSV(text); if (rows.length < 2) return [];
  const head = rows[0].map(h => h.trim().toLowerCase());
  const col = {}; for (const [k, names] of Object.entries(CSV_MAP)) { const i = head.findIndex(h => names.includes(h)); if (i >= 0) col[k] = i; }
  if (col.pw === undefined || (col.site === undefined && col.url === undefined)) throw new Error("columns");
  const now = new Date().toISOString(), out = [];
  for (const r of rows.slice(1)) {
    const g = (k) => col[k] === undefined ? "" : (r[col[k]] || "").trim();
    let site = g("site"), url = g("url");
    if (!site && url) { try { site = new URL(/^\w+:\/\//.test(url) ? url : "https://" + url).hostname.replace(/^www\./, ""); } catch { site = url; } }
    if (!site && !g("pw")) continue;
    let totp = g("totp"); try { if (totp) parseTotp(totp); } catch { totp = ""; }
    out.push({ id: uid(), created: now, updated: now, site: site || "(no name)", url, user: g("user"), pw: col.pw === undefined ? "" : (r[col.pw] || ""),
      notes: col.notes === undefined ? "" : (r[col.notes] || ""), folder: g("folder").replace(/[\\/].*$/, ""), totp, fav: /^(1|true|yes|x)$/i.test(g("fav")) });
  }
  return out;
}
$("csvBtn").onclick = () => IN_POPUP ? openFullPage() : $("csvFile").click();
$("csvFile").addEventListener("change", async (e) => {
  const file = e.target.files[0]; e.target.value = ""; if (!file) return;
  let found; try { found = csvToEntries(await file.text()); } catch { return toast("Couldn't read that file. Export a CSV of passwords from your browser or app."); }
  if (!found.length) return toast("No logins found in that file");
  const key = (x) => [x.site.toLowerCase(), x.user.toLowerCase(), x.pw].join("\u0000");
  const have = new Set(session.data.entries.map(key));
  const fresh = found.filter(x => !have.has(key(x)) && (have.add(key(x)), true));
  $("menuDlg").close();
  if (!fresh.length) return toast(`All ${found.length} logins are already in your vault`);
  const dup = found.length - fresh.length;
  if (!(await confirmBox(`Import ${fresh.length} logins?`, `Found ${found.length} logins in "${file.name}"${dup ? `, ${dup} already in your vault` : ""}. After importing, delete that file: it holds your passwords unencrypted.`, "Import"))) return;
  session.data.entries.push(...fresh); await persist(); filter = "all"; render();
  toast(`Imported ${fresh.length} logins. Now delete the CSV file.`);
});

// ---------- sync (GitHub secret gist) ----------
let syncTimer = null, syncInterval = null, syncing = null, syncAgain = false, rekeyAsked = false, pendingJoinToken = null;
function setSyncBadge(state, detail) {
  const b = $("syncBadge");
  const t = { off: "Sync off", idle: "Sync on", busy: "Syncing…", ok: "Synced", error: "Sync problem", offline: "Offline" }[state];
  b.textContent = t; b.dataset.state = state; if ($("syncRowSub")) $("syncRowSub").textContent = state === "off" ? "Off. Use the same vault on phone and computer" : t;
  b.style.color = state === "error" ? "var(--danger)" : state === "ok" ? "var(--ok)" : "";
  const when = state === "ok" ? ` Last synced at ${new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}.` : "";
  $("syncInfo").textContent = state === "off"
    ? "Sync is off. Turn it on to use the same vault on your phone and computer."
    : (detail || "Sync is on. Changes go to your other devices automatically.") + when;
  $("syncSetupBtn").classList.toggle("hidden", state !== "off");
  $("syncNowBtn").classList.toggle("hidden", state === "off");
  $("syncOffBtn").classList.toggle("hidden", state === "off");
}
function scheduleSync() { if (!session?.data.sync?.token) return; clearTimeout(syncTimer); syncTimer = setTimeout(() => syncNow(), 1200); }
async function syncNow() {
  if (!session?.data.sync?.token) return;
  if (syncing) { syncAgain = true; return syncing; }
  syncing = (async () => {
    const me = session; setSyncBadge("busy");
    try {
      const s = me.data.sync;
      if (!s.gistId) { s.gistId = await gist.find(s.token); }
      const remote = s.gistId ? await gist.read(s.token, s.gistId) : null;
      if (!remote) {
        const blob = await saveLocal();
        s.gistId = s.gistId ? (await gist.write(s.token, s.gistId, blob), s.gistId) : await gist.create(s.token, blob);
        await saveLocal();
      } else if (!sameKdf(remote, me)) {
        setSyncBadge("error", "Your synced vault uses a different vault password.");
        if (!rekeyAsked) { rekeyAsked = true; pendingRemote = remote; $("rekeyForm").reset(); $("rekeyErr").textContent = ""; if ($("menuDlg").open) $("menuDlg").close(); $("rekeyDlg").showModal(); }
        return;
      } else {
        await applyRemote(me, remote);
      }
      if (session === me) setSyncBadge("ok");
    } catch (err) {
      if (session !== me) return;
      if (err.message === "auth") setSyncBadge("error", "GitHub didn't accept the sync code. It may have expired. Turn sync off and set it up again with a new code.");
      else if (err.message === "offline") setSyncBadge("offline", "You're offline. Your changes are saved here and will sync when you're back online.");
      else setSyncBadge("error", "Sync failed (" + err.message + "). It will try again.");
    } finally {
      syncing = null;
      if (syncAgain && session === me) { syncAgain = false; syncNow(); }
    }
  })();
  return syncing;
}
async function applyRemote(me, remote) {
  const remoteData = await decryptWithKey(me.key, remote);
  const { merged, localChanged, remoteChanged } = mergeData(me.data, remoteData);
  if (session !== me) return;
  me.data = merged;
  const blob = await saveLocal();
  if (localChanged) { render(); }
  if (remoteChanged) await gist.write(me.data.sync.token, me.data.sync.gistId, blob);
}
let pendingRemote = null;
$("rekeyCancel").onclick = () => $("rekeyDlg").close();
$("rekeyForm").addEventListener("submit", async (e) => {
  e.preventDefault(); $("rekeyErr").textContent = "Checking…";
  let r; try { r = await decryptVault($("rekeyPw").value, pendingRemote); } catch { return $("rekeyErr").textContent = "That password didn't open the synced vault."; }
  const me = session;
  me.key = r.key; me.salt = r.salt; me.iter = r.iter;
  if (IS_EXT) extPublish();
  if (IS_ANDROID) androidPublish();
  const { merged, remoteChanged } = mergeData(me.data, r.data);
  me.data = merged; const blob = await saveLocal(); render();
  try { if (remoteChanged) await gist.write(me.data.sync.token, me.data.sync.gistId, blob); setSyncBadge("ok"); } catch { setSyncBadge("error", "Couldn't upload. It will try again."); }
  $("rekeyDlg").close(); rekeyAsked = false; toast("Using the new vault password");
});
$("syncBadge").onclick = () => openMenu("syncPanel");
$("syncNowBtn").onclick = async () => { await syncNow(); if ($("syncBadge").dataset.state === "ok") toast("Synced"); };
$("syncSetupBtn").onclick = () => { $("menuDlg").close(); $("syncForm").reset(); $("syncErr").textContent = ""; $("syncDlg").showModal(); };
$("syncCancel").onclick = () => $("syncDlg").close();
$("syncForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const token = $("syncToken").value.trim(); $("syncErr").textContent = "Connecting to GitHub…"; $("syncSave").disabled = true;
  try {
    const gistId = await gist.find(token);
    session.data.sync = { token, gistId };
    await saveLocal(); $("syncDlg").close(); setSyncBadge("idle");
    await syncNow();
    if ($("syncBadge").dataset.state === "ok") toast(gistId ? "Sync on. Combined with your synced vault." : "Sync on");
  } catch (err) {
    $("syncErr").textContent = err.message === "auth" ? "GitHub didn't accept that code. Check you copied all of it and ticked \"gist\"." :
      err.message === "offline" ? "Couldn't reach GitHub. Check your internet connection." : "Something went wrong (" + err.message + ").";
  } finally { $("syncSave").disabled = false; }
});
$("syncOffBtn").onclick = async () => {
  if (!(await confirmBox("Turn off sync here?", "This device stops syncing. Your logins stay here, and the synced copy stays on GitHub for your other devices.", "Turn off"))) return;
  delete session.data.sync; await saveLocal(); setSyncBadge("off"); toast("Sync off on this device");
};
$("joinBtn").onclick = () => { $("joinForm").reset(); $("joinErr").textContent = ""; $("joinDlg").showModal(); };
$("joinCancel").onclick = () => $("joinDlg").close();
$("joinForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const token = $("joinToken").value.trim(); $("joinErr").textContent = "Looking for your vault…"; $("joinGo").disabled = true;
  try {
    const gistId = await gist.find(token);
    const blob = gistId && await gist.read(token, gistId);
    if (!blob || blob.app !== "myvault") { $("joinErr").textContent = "No synced vault found for this code. Turn on sync on your other device first."; return; }
    await store.set(blob);
    $("joinDlg").close(); lock(); pendingJoinToken = { token, gistId };
    toast("Found it. Unlock with your vault password.");
  } catch (err) {
    $("joinErr").textContent = err.message === "auth" ? "GitHub didn't accept that code." :
      err.message === "offline" ? "Couldn't reach GitHub. Check your internet connection." : "Something went wrong (" + err.message + ").";
  } finally { $("joinGo").disabled = false; }
});
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible" && session) syncNow(); });
window.addEventListener("online", () => { if (session) syncNow(); });

// ---------- install / offline ----------
if (!IS_ANDROID && "serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost")) {
  navigator.serviceWorker.register("sw.js").catch(() => {});
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
}

// ---------- Chrome extension bridge ----------
// Unlocking in the popup hands the key to the background worker (memory only) so it can fill and save
// logins on websites. It forgets the key when you press Lock, after 15 minutes idle, or when Chrome closes.
let currentHost = "", currentTabId = null;
async function extPublish() {
  const raw = RAW.get(session.key); if (!raw) return;
  await chrome.storage.session.set({ khSession: { raw: b64.to(raw), salt: b64.to(session.salt), iter: session.iter } });
  chrome.runtime.sendMessage({ type: "activity" }).catch(() => {});
}
async function extOpened() {
  await extPublish();
  const p = (await chrome.storage.session.get("khPending")).khPending || [];
  if (p.length) {
    const done = p.map(item => applySave(session.data, item)).filter(r => r !== "same").length;
    await chrome.storage.session.remove("khPending");
    if (done) { await saveLocal(); scheduleSync(); toast(`Saved ${done} login${done > 1 ? "s" : ""} from websites`); }
  }
}
async function extFill(x) {
  try {
    await chrome.tabs.sendMessage(currentTabId, { type: "doFill", user: x.user, pw: x.pw, host: currentHost }, { frameId: 0 });
    window.close();
  } catch { toast("Couldn't fill this page. Reload it and try again."); }
}
async function extStart() {
  document.body.classList.toggle("popup", IN_POPUP);
  document.querySelector('[data-panel="bioSection"]').classList.add("hidden"); // passkeys for extensions: not yet
  if (IN_POPUP) {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab && /^https?:/.test(tab.url || "")) { currentHost = hostOf(tab.url); currentTabId = tab.id; }
  } else $("openTabBtn").classList.add("hidden");
  // Background saved a login while this page is open: reload it.
  chrome.storage.onChanged.addListener(async (changes, area) => {
    if (area !== "local" || !changes[STORE_KEY]) return;
    store.cache = changes[STORE_KEY].newValue || null;
    if (session && store.cache && sameKdf(store.cache, session)) { try { session.data = await decryptWithKey(session.key, store.cache); render(); } catch {} }
  });
  // Already unlocked (key held by the background)? Open straight away.
  const s = (await chrome.storage.session.get("khSession")).khSession, blob = loadBlob();
  if (s && blob && s.salt === blob.salt && s.iter === blob.iter) {
    try {
      const key = await keyFromRaw(b64.from(s.raw));
      session = { key, salt: b64.from(s.salt), iter: s.iter, data: await decryptWithKey(key, blob) };
      if (!Array.isArray(session.data.entries)) session.data.entries = [];
      return openVault();
    } catch {}
  }
  lock();
}

// ---------- Android app bridge ----------
function androidPublish() { const raw = RAW.get(session.key); if (raw) NandNestAndroid.unlocked(b64.to(raw), b64.to(session.salt), session.iter); }
async function androidOpened() {
  androidPublish();
  let p = []; try { p = JSON.parse(NandNestAndroid.takePending() || "[]"); } catch {}
  if (p.length) {
    const results = p.map(item => applySave(session.data, item));
    const n = results.filter(r => r !== "same").length;
    if (n) { await saveLocal(); scheduleSync(); }
    toast(n ? (results.includes("updated") && n === 1 ? "Password updated ✓" : `Saved ${n} login${n > 1 ? "s" : ""} ✓`) : "Already saved ✓");
  }
  if (NandNestAndroid.isSaveFlow()) NandNestAndroid.saveDone();
}
async function androidOpenWithRaw(rawB64) {
  const blob = loadBlob(); if (!blob) return false;
  try {
    const key = await keyFromRaw(b64.from(rawB64));
    session = { key, salt: b64.from(blob.salt), iter: blob.iter, data: await decryptWithKey(key, blob) };
    if (!Array.isArray(session.data.entries)) session.data.entries = [];
    await openVault(); return true;
  } catch { session = null; return false; }
}
window.khAndroidBioResult = async (raw) => {
  if (!raw || !(await androidOpenWithRaw(raw))) $("unlockErr").textContent = "Fingerprint didn't work. Use your vault password.";
};
window.khAndroidBioDone = (ok, msg) => {
  $("bioGo").disabled = false;
  if (ok) { $("bioDlg").close(); toast("Done! Next time, unlock with your fingerprint."); }
  else $("bioErr").textContent = "Not turned on: " + msg;
};
function androidAutofillRefresh() {
  const on = NandNestAndroid.autofillEnabled();
  $("afInfo").textContent = on ? "On. NandNest offers your logins in apps and in Chrome, and asks to save new ones." :
    "Turn this on so NandNest can fill in and save logins in other apps (Instagram, banking apps…) and in Chrome.";
  $("afBtn").textContent = on ? "Autofill settings" : "Turn on NandNest autofill";
}
window.khAndroidResume = () => { if (IS_ANDROID) androidAutofillRefresh(); };
async function androidStart() {
  document.querySelector('[data-panel="afSection"]').classList.remove("hidden");
  $("afBtn").onclick = () => NandNestAndroid.enableAutofill();
  $("menuBtn").addEventListener("click", androidAutofillRefresh);
  $("syncBadge").addEventListener("click", androidAutofillRefresh);
  $("bioUnlockBtn").textContent = "Unlock with fingerprint";
  let s = null; try { s = JSON.parse(NandNestAndroid.session() || "null"); } catch {}
  const blob = loadBlob();
  if (s && blob && s.salt === blob.salt && s.iter === blob.iter && await androidOpenWithRaw(s.raw)) return;
  lock();
  // Opened by Android to fill or save: go straight to fingerprint if it's set up.
  if (bioUsable()) NandNestAndroid.bioUnlock();
}

// ---------- start ----------
(async () => {
  if (!window.crypto || !crypto.subtle) {
    document.body.innerHTML = '<div class="wrap"><div class="card">This browser can\'t run the vault securely. Open it in an up-to-date Chrome, Safari, Edge or Firefox.</div></div>';
    return;
  }
  await store.init();
  iconButton($("genBtn"), "wand", "Generator"); iconButton($("menuBtn"), "more", "Menu"); paintThemeBtn(); buildMenu();
  if (IS_EXT) { $("openTabBtn").onclick = openFullPage; await extStart(); }
  else if (IS_ANDROID) { $("openTabBtn").classList.add("hidden"); await androidStart(); }
  else { $("openTabBtn").classList.add("hidden"); lock(); }
})();

// Exposed for the automated tests only.
window.__vaultTest = { entryMatchesHost, baseDomain, applySave, healthReport: () => healthReport(), sha1Hex, deriveKey, encryptVault, decryptVault, generatePassword, mergeData, totpAt, csvToEntries, parseCSV };

// Frosted-glass header once the list scrolls under it.
(() => { const t = document.querySelector("#vaultView .top"); if (!t) return;
  const f = () => t.classList.toggle("glassy", window.scrollY > 8);
  window.addEventListener("scroll", f, { passive: true }); f(); })();
