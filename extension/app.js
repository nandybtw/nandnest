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
  if (el.id === "fStrength") { // a cheeky nudge under the login editor's meter
    let n = $("weakLine"); if (!n) { n = document.createElement("p"); n.id = "weakLine"; n.className = "weakline funline"; el.parentElement.after(n); }
    const lvl = !pw ? "" : bits < 45 ? "weak" : bits < 70 ? "okay" : bits < 100 ? "strong" : "great";
    if (n.dataset.lvl !== lvl) { n.dataset.lvl = lvl; n.textContent = lvl ? pick(STRENGTH_LINES[lvl]) : ""; }
  }
}

// ---------- state ----------
let session = null; // { key, salt, iter, data: { entries: [] } }
let lockTimer = null, clipTimer = null, editingId = null, genTarget = null;
const $ = (id) => document.getElementById(id);
function loadBlob() { return store.get(); }
async function saveLocal() {
  const me = session;
  await pickUpChanges();
  const blob = await encryptVault(session.key, session.salt, session.iter, session.data);
  if (me?.erased) throw new Error("erased"); // locked down from another device while saving: don't bring the vault back
  await store.set(blob); session.seen = blob.iv;
  return blob;
}
// Another NandNest window on this device (a second tab, the autofill or passkey screen) may have saved something
// since this one last did. Take it in, so an older window never overwrites a login or passkey. Returns true if it did.
async function pickUpChanges() {
  const me = session, now = await store.init();
  if (!me?.seen || !now || now.iv === me.seen || !sameKdf(now, me)) return false;
  let other; try { other = await decryptWithKey(me.key, now); } catch { return false; }
  me.data = mergeData(me.data, other).merged; me.seen = now.iv;
  return true;
}
async function refreshFromDevice() { if (session && await pickUpChanges()) render(); }
async function persist() { await saveLocal(); scheduleSync(); }
function show(view) {
  for (const v of ["setupView", "unlockView", "pkView", "vaultView"]) $(v).classList.toggle("hidden", v !== view);
  const sv = $(view); sv.classList.remove("enter"); void sv.offsetWidth; sv.classList.add("enter");
  if (view === "unlockView" && $("unlockLine")) try { $("unlockLine").textContent = pick(UNLOCK_LINES, $("unlockLine").textContent); } catch {}
  const focus = { setupView: "setupPw", unlockView: "unlockPw", pkView: null, vaultView: null }[view];
  if (focus) setTimeout(() => $(focus).focus(), 50);
}
function haptic(ms = 12) { try { if (navigator.vibrate) navigator.vibrate(ms); } catch {} }
function toast(msg, action) { const t = $("toast"); const [a, b] = String(msg).split("\n"); t.textContent = ""; const m = document.createElement("span"); m.className = "tmsg"; m.textContent = a; if (b) { const sm = document.createElement("small"); sm.textContent = b; m.appendChild(sm); } t.appendChild(m);
  t.classList.toggle("hasact", !!action);
  if (action) { const u = document.createElement("button"); u.type = "button"; u.className = "tact"; u.textContent = action.label; u.onclick = () => { clearTimeout(toast.t); t.classList.remove("show"); action.fn(); }; t.appendChild(u); }
  t.classList.add("show"); clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove("show"), action ? 5000 : 2200); }
function confirmBox(title, text, yesLabel = "Yes", noLabel = "Cancel") {
  return new Promise(res => {
    $("confirmTitle").textContent = title; $("confirmText").textContent = text; $("confirmYes").textContent = yesLabel; $("confirmNo").textContent = noLabel;
    const d = $("confirmDlg");
    let settled = false;
    const done = (v) => { if (settled) return; settled = true; d.close(); $("confirmYes").onclick = $("confirmNo").onclick = null; res(v); };
    $("confirmYes").onclick = () => done(true); $("confirmNo").onclick = () => done(false);
    d.addEventListener("close", () => done(false), { once: true });
    d.showModal();
  });
}

// ---------- lock / unlock ----------
function lock() {
  window.endTour?.();
  session = null; editingId = null; easyCache.clear();
  document.querySelectorAll("dialog[open]").forEach(d => d.close());
  $("list").innerHTML = ""; $("search").value = ""; $("unlockPw").value = ""; $("unlockErr").textContent = ""; $("skJoinBtn").classList.add("hidden");
  clearTimeout(lockTimer); clearTimeout(otpTimer); clearTimeout(syncTimer); clearInterval(syncInterval); rekeyAsked = false;
  setSyncBadge("off");
  if (IS_EXT) chrome.storage.session.remove("khSession");
  if (IS_ANDROID) NandNestAndroid.locked();
  $("bioUnlockBtn").classList.toggle("hidden", !bioUsable());
  show(loadBlob() ? "unlockView" : "setupView");
}
function bumpLock() { if (!session) return; clearTimeout(lockTimer); lockTimer = setTimeout(() => { lock(); toast(pick(LOCK_LINES) + "\nLocked after 5 minutes idle"); }, AUTO_LOCK_MS); }
["pointerdown", "keydown", "scroll", "touchstart"].forEach(e => document.addEventListener(e, bumpLock, { passive: true }));

// ---------- a vault password nobody can guess ----------
// Everything rests on this one password, so easy ones are refused. zxcvbn estimates how many guesses a real
// attacker needs (common passwords, names, dates, keyboard patterns). It runs on this device only.
const GUESSES_OK = 12; // 10^12 guesses, on top of 600,000 rounds for each guess
let vaultPwTools = null;
function loadVaultPwTools() { return vaultPwTools ||= Promise.all([window.zxcvbn || loadScript("lib/zxcvbn.js"), window.NN_WORDS || loadScript("lib/words.js")]).catch(() => { vaultPwTools = null; }); }
function vaultPwScore(pw) { return window.zxcvbn ? zxcvbn(pw.slice(0, 80), ["nandnest", "vault", "password"]).guesses_log10 : estimateBits(pw) / 5; }
async function vaultPwProblem(pw) {
  if (pw.length < 12) return "Use at least 12 characters.";
  await loadVaultPwTools();
  return vaultPwScore(pw) < GUESSES_OK ? "That one is too easy to guess. Try four or five random words, or let NandNest suggest one." : "";
}
function suggestVaultPw() { const w = window.NN_WORDS; return Array.from({ length: 5 }, () => w[randInt(w.length)]).join("-"); }
function vaultPwField(inputId, againId, meterId) {
  const input = $(inputId), again = $(againId), meter = $(meterId);
  const paint = () => { const p = Math.min(100, vaultPwScore(input.value) / 16 * 100); meter.style.width = (input.value ? p : 0) + "%"; meter.style.background = vaultPwScore(input.value) < 8 ? "var(--danger)" : vaultPwScore(input.value) < GUESSES_OK || input.value.length < 12 ? "#d99a1e" : "var(--ok)"; };
  input.addEventListener("focus", loadVaultPwTools, { once: true });
  input.addEventListener("input", () => { paint(); loadVaultPwTools().then(paint); });
  const btn = document.createElement("button"); btn.type = "button"; btn.className = "linkish suggestbtn"; btn.textContent = "Suggest a strong one";
  const box = document.createElement("div"); box.className = "suggest hidden";
  const words = document.createElement("div"); words.className = "gen-out";
  const row = document.createElement("div"); row.className = "row";
  const mk = (t, c, fn) => { const b = document.createElement("button"); b.type = "button"; b.className = "small " + c; b.textContent = t; b.onclick = fn; row.append(b); };
  mk("Another", "", () => { words.textContent = suggestVaultPw(); });
  mk("Use this", "primary", () => { input.value = again.value = words.textContent; paint(); note.textContent = "Filled in twice for you. Write it down before you go on."; });
  const note = document.createElement("p"); note.className = "muted small-note"; note.textContent = "Five random words: hard to guess, easier to remember.";
  box.append(words, row, note);
  btn.onclick = async () => { await loadVaultPwTools(); if (!window.NN_WORDS) return toast("Couldn't load the word list. Try again."); words.textContent = suggestVaultPw(); note.textContent = "Five random words: hard to guess, easier to remember."; btn.classList.add("hidden"); box.classList.remove("hidden"); };
  meter.parentElement.after(btn, box);
  input.form.addEventListener("reset", () => { btn.classList.remove("hidden"); box.classList.add("hidden"); words.textContent = ""; });
}
let weakVaultPw = false; // an older, easy vault password: suggest changing it
vaultPwField("setupPw", "setupPw2", "setupStrength");
$("setupForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const a = $("setupPw").value, b = $("setupPw2").value;
  $("setupErr").textContent = "Checking…";
  const weak = await vaultPwProblem(a); if (weak) return $("setupErr").textContent = weak;
  if (a !== b) return $("setupErr").textContent = "The two passwords don't match.";
  $("setupErr").textContent = "Creating…";
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const raw = await deriveRaw(a, salt, KDF_ITERATIONS);
  const secret = newRecoverySecret();
  const keyMeta = { secret, rk: await wrapForRecovery(secret, raw), updated: new Date().toISOString() };
  session = { key: await keyFromRaw(raw), salt, iter: KDF_ITERATIONS, data: { entries: [], keyMeta } };
  raw.fill(0);
  await persist();
  $("setupPw").value = $("setupPw2").value = ""; $("setupErr").textContent = "";
  await openVault();
  showKit(secret);
});
$("unlockForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("unlockBtn").disabled = true; $("unlockErr").textContent = "Unlocking…";
  try {
    session = await decryptVault($("unlockPw").value, loadBlob());
    if (!Array.isArray(session.data.entries)) session.data.entries = [];
    const typed = $("unlockPw").value, me = session;
    $("unlockPw").value = ""; $("unlockErr").textContent = "";
    openVault();
    vaultPwProblem(typed).then(p => { weakVaultPw = !!p; if (p && session === me) render(); });
  } catch (err) {
    const noKey = err.message === "secondkey";
    session = null; $("unlockErr").textContent = noKey ? "This vault has the second lock on, and this device doesn't have its key. Link it from a device that works, or use your recovery key." : "That vault password didn't work.";
    $("skJoinBtn").classList.toggle("hidden", !noKey); if (!noKey) $("unlockPw").select();
  } finally { $("unlockBtn").disabled = false; }
});
async function openVault() {
  session.seen = store.get()?.iv; // the saved copy this window was opened from
  if (session.data.sk) await skStore.put(session.data.sk); // e.g. after opening with the recovery key
  if (pendingJoin) { // came here through "Get my vault from sync"
    session.data.sync = pendingJoin; pendingJoin = null; await saveLocal();
  }
  if (IS_EXT) await extOpened();
  if (IS_ANDROID) await androidOpened();
  if (pkAsk) return pkShow(); // a website or app is waiting for a passkey: only that question, not the whole vault
  if (expireBin(session.data)) persist();
  try { localStorage.removeItem(LOST_NOTE_KEY); } catch {} $("lostNote").classList.add("hidden");
  if (sharedWaiting) { session.data.entries.push(sharedWaiting); sharedWaiting = null; await persist(); setTimeout(() => toast("The shared login is saved"), 900); }
  show("vaultView"); render(); bumpLock(); haptic(20); scheduleNestBubble(); window.startGameFlip?.();
  if (!IS_EXT) setTimeout(loadVaultPwTools, 2500); // ready for the health check
  if (!IS_EXT && !document.body.classList.contains("popup") && !localStorage.getItem(TOUR_KEY)) setTimeout(() => startTour(), 700);
  setSyncBadge(syncIsOn(session.data) ? "idle" : "off");
  syncInterval = setInterval(() => syncNow(), 2 * 60 * 1000);
  syncNow();
  setTimeout(quietLeakCheck, 4000); checkUpdate();
}
$("lockBtn").onclick = () => { lock(); toast(pick(LOCK_LINES)); };

// ---------- icons (static SVG, no user data) ----------
const ICON = {
  card: '<svg viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M3 10h18M7 15h3"/></svg>',
  idcard: '<svg viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="2.5"/><circle cx="8.7" cy="10.8" r="1.9"/><path d="M5.8 16c.4-1.7 1.5-2.5 2.9-2.5s2.5.8 2.9 2.5M14.5 10H18M14.5 14H18"/></svg>',
  wifi: '<svg viewBox="0 0 24 24"><path d="M2.5 9.5a14 14 0 0 1 19 0M5.7 13a9.3 9.3 0 0 1 12.6 0M8.9 16.3a4.6 4.6 0 0 1 6.2 0M12 19.5h.01"/></svg>',
  share: '<svg viewBox="0 0 24 24"><path d="M12 15V4M8 7.5 12 3.5l4 4M6 11.5H5v8a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-8h-1"/></svg>',
  nest: '<svg viewBox="0 0 24 24"><path d="M3 13h18a9 7.5 0 0 1-18 0z"/><path d="M8 13c0-4 1.6-7 4-7s4 3 4 7"/></svg>',
  help: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M9.5 9.3a2.6 2.6 0 0 1 5 .9c0 1.8-2.5 2.2-2.5 3.8M12 17.2h.01"/></svg>',
  user: '<svg viewBox="0 0 24 24"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4.4 3.6-7 8-7s8 2.6 8 7"/></svg>',
  key: '<svg viewBox="0 0 24 24"><circle cx="8" cy="15" r="4.5"/><path d="M11.2 11.8 20 3M16 7l3 3M14 9l2 2"/></svg>',
  code: '<svg viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="M7 12h.01M10.5 12h.01M14 12h.01M17.5 12h.01"/></svg>',
  eye: '<svg viewBox="0 0 24 24"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>',
  eyeOff: '<svg viewBox="0 0 24 24"><path d="M3 3l18 18M10.6 5.1A10.8 10.8 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3.2 4M6.6 6.6A17 17 0 0 0 2 12s3.6 7 10 7a10 10 0 0 0 5.4-1.6M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>',
  edit: '<svg viewBox="0 0 24 24"><path d="M4 20h4L19 9l-4-4L4 16v4zM13.5 6.5l4 4"/></svg>',
  fill: '<svg viewBox="0 0 24 24"><path d="M5 12h12M13 6l6 6-6 6"/></svg>',
  dice: '<svg viewBox="0 0 24 24"><rect x="3.5" y="3.5" width="17" height="17" rx="4"/><circle cx="8.5" cy="8.5" r="1.2" fill="currentColor"/><circle cx="15.5" cy="8.5" r="1.2" fill="currentColor"/><circle cx="12" cy="12" r="1.2" fill="currentColor"/><circle cx="8.5" cy="15.5" r="1.2" fill="currentColor"/><circle cx="15.5" cy="15.5" r="1.2" fill="currentColor"/></svg>',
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
  heart: '<svg viewBox="0 0 24 24"><path d="M12 20s-7-4.4-7-10a4 4 0 0 1 7-2.6A4 4 0 0 1 19 10c0 5.6-7 10-7 10z"/></svg>',
  trash: '<svg viewBox="0 0 24 24"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6"/></svg>',
  close: '<svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6 6 18"/></svg>',
};
function iconButton(el, icon, label, shortLabel) { el.innerHTML = ICON[icon] + '<span class="lbl"></span>'; el.querySelector(".lbl").textContent = shortLabel || label; el.title = label; el.setAttribute("aria-label", label); }


// ---------- recovery key ----------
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
    ? "Your recovery key is set up. Keep it somewhere safe, away from this device."
    : "No recovery key yet. Set one up so you can get back in if you ever forget your vault password.";
  $("rkBtn").textContent = km.rk ? "Make a new recovery key" : "Set up recovery key";
  $("rkRowSub").textContent = km.rk ? "Recovery key is set up" : "Not set up yet: tap to set up";
}
function openRk(mode) {
  if ($("menuDlg").open) $("menuDlg").close();
  const km = session.data.keyMeta || {};
  $("rkForm").reset(); $("rkErr").textContent = ""; $("rkForm").dataset.mode = mode;
  $("rkTitle").textContent = km.rk ? "Make a new recovery key" : "Set up a recovery key";
  $("rkText").textContent = (km.rk ? "Your old recovery key will stop working. Type your vault password to get a new one." : "Type your vault password and NandNest will give you a recovery key to save.");
  $("rkGo").textContent = "Show my recovery key";
  $("rkDlg").showModal();
}
$("rkBtn").onclick = () => openRk("key");
$("rkCancel").onclick = () => $("rkDlg").close();
$("rkForm").addEventListener("submit", async (e) => {
  e.preventDefault(); $("rkErr").textContent = "Checking…";
  const pw = $("rkPw").value, blob = loadBlob();
  let raw; try { raw = await rawFor(pw, blob); await decryptWithKey(await keyFromRaw(raw), blob); }
  catch { return $("rkErr").textContent = "That vault password didn't work."; }
  const km = { ...(session.data.keyMeta || {}) };
  delete km.hint;
  const secret = newRecoverySecret();
  session.data.keyMeta = { ...km, secret, rk: await wrapForRecovery(secret, raw), updated: new Date().toISOString() };
  raw.fill(0); await persist(); $("rkDlg").close(); showKit(secret);
});
// unlock screen: forgot password
$("forgotBtn").onclick = () => {
  const blob = loadBlob() || {}, box = $("forgotBox"), open = box.classList.toggle("hidden") === false;
  if (!open) return;
  $("useRecoveryBtn").classList.toggle("hidden", !blob.rk);
  $("forgotText").textContent = blob.rk ? "Still stuck? Use the recovery key you saved when you set up NandNest."
    : "This vault has no recovery key. " + "If it was synced, or you have a backup file, you'll still need this vault password to open it. That's what keeps it private.";
};
$("useRecoveryBtn").onclick = () => { $("recoverForm").reset(); $("recErr").textContent = ""; paintStrength($("recStrength"), ""); $("recoverDlg").showModal(); };
$("recCancel").onclick = () => $("recoverDlg").close();
vaultPwField("recNew", "recNew2", "recStrength");
$("recoverForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const n = $("recNew").value;
  $("recErr").textContent = "Checking…";
  const weak = await vaultPwProblem(n); if (weak) return $("recErr").textContent = weak;
  if (n !== $("recNew2").value) return $("recErr").textContent = "The new passwords don't match.";
  $("recGo").disabled = true; $("recErr").textContent = "Checking your recovery key…";
  try {
    const blob = loadBlob();
    let data, old;
    try { old = await unwrapRecovery($("recCode").value, blob.rk); data = await decryptWithKey(await keyFromRaw(old), blob); }
    catch { return $("recErr").textContent = "That recovery key didn't work. Check it and try again."; }
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const raw = await vaultRaw(n, salt, KDF_ITERATIONS, data.sk?.secret);
    if (!data.keyMeta?.secret) data.keyMeta = { ...(data.keyMeta || {}), secret: normRecovery($("recCode").value) };
    delete data.keyMeta.hint;
    await rewrapRecovery(data, raw);
    if (!Array.isArray(data.entries)) data.entries = [];
    startRekey(data, old, b64.from(blob.salt), blob.iter); old.fill(0);
    session = { key: await keyFromRaw(raw), salt, iter: KDF_ITERATIONS, data }; raw.fill(0);
    await saveLocal(); weakVaultPw = false;
    $("recoverDlg").close(); $("forgotBox").classList.add("hidden");
    await openVault(); await syncNow();
    toast(session?.data.rekey ? "Your new vault password is set here\nYour other devices get it when sync works again" : "Welcome back! Your new vault password is set.");
  } finally { $("recGo").disabled = false; }
});


// ---------- menu: short list, each item opens its own page ----------
function buildMenu() {
  $("menuBack").innerHTML = ICON.back; $("menuClose").innerHTML = ICON.close;
  document.querySelectorAll(".mrow").forEach(r => {
    const t = document.createElement("span"); t.className = "mtxt"; while (r.firstChild) t.appendChild(r.firstChild);
    const ic = document.createElement("span"); ic.className = "mic"; ic.innerHTML = ICON[r.dataset.icon] || "";
    r.append(ic, t);
    if (r.dataset.panel) { r.onclick = () => menuShow(r.dataset.panel); const ch = document.createElement("span"); ch.className = "chev"; ch.textContent = "›"; r.appendChild(ch); }
  });
  document.querySelectorAll(".mtile").forEach(r => {
    r.insertAdjacentHTML("afterbegin", ICON[r.dataset.icon] || "");
    if (r.dataset.panel) r.onclick = () => menuShow(r.dataset.panel);
  });
  $("devGroupSub").textContent = IS_ANDROID ? "Sync, autofill, passkeys, fingerprint" : IS_EXT ? "Use the same vault everywhere" : "Sync and fingerprint";
}
function menuShow(panel) {
  document.querySelectorAll(".mpanel").forEach(p => p.classList.toggle("hidden", p.id !== panel));
  $("menuHome").classList.toggle("hidden", !!panel);
  $("menuBack").classList.toggle("hidden", !panel);
  $("menuTitle").textContent = panel ? $(panel).dataset.title : "Menu";
  const shown = panel ? $(panel) : $("menuHome"); shown.classList.remove("slide"); void shown.offsetWidth; shown.classList.add("slide");
  if (panel === "rkSection") rkRefresh();
  if (panel === "themePanel") paintThemeSeg();
  if (panel === "binPanel") renderBin();
  if (panel === "syncPanel") { renderDevices(); checkErased(); }
  if (!panel) paintHealthBadge();
}
const menuUp = () => { const p = [...document.querySelectorAll(".mpanel")].find(x => !x.classList.contains("hidden")); menuShow(p?.dataset.parent || null); }; // one page back
function paintHealthBadge() {
  const n = session ? fixQueue(healthReport()).length : 0;
  $("healthBadge").classList.toggle("hidden", !n); $("healthBadge").textContent = n + " to fix";
}
function openMenu(panel) { rkRefresh(); skRefresh(); paintThemeSeg(); paintBinRow(); menuShow(panel || null); if (!$("menuDlg").open) $("menuDlg").showModal(); }
$("menuBack").onclick = menuUp;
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
  const kinds = Object.keys(KINDS).filter(k => session.data.entries.some(x => x.type === k));
  if (filter.startsWith("type:") && !kinds.includes(filter.slice(5))) filter = "all";
  if (!list.length && !hasFav && !kinds.length) { chips.classList.add("hidden"); if (filter !== "all") filter = "all"; return; }
  chips.classList.remove("hidden");
  if (filter !== "all" && filter !== "fav" && !filter.startsWith("type:") && !list.includes(filter)) filter = "all";
  const chip = (label, value) => { const b = document.createElement("button"); b.type = "button"; b.textContent = label; b.className = filter === value ? "on" : ""; b.onclick = () => { filter = value; render(); }; chips.appendChild(b); };
  chip("All", "all"); if (hasFav) chip("★ Favourites", "fav");
  for (const k of kinds) chip(KINDS[k].chip, "type:" + k);
  for (const f of list) chip(f, f);
}
// A light line for empty screens, picked once per visit so it doesn't flicker while typing.
const pick = (a, not) => { const b = a.length > 1 ? a.filter(x => x !== not) : a; return b[Math.floor(Math.random() * b.length)]; };
const EMPTY_JOKES = [
  "Wow. Such security. Much empty.",
  "Nothing here. Your passwords must be living in your head rent-free.",
  "Zero passwords saved. Bold strategy.",
  "Still using \"password123\" everywhere? We won't tell. Yet.",
  "This nest is emptier than your promises to \"remember it next time.\"",
  "Nothing to protect. The lock is just here for the vibes. 🔒",
  "Congrats, you've achieved peak minimalism. Now add something.",
  "Even your browser remembers more than this.",
  "Empty. Like your memory when you hit \"Forgot password?\"",
  "No eggs, no stress. Well, until you forget a password.",
  "A password manager with no passwords. Iconic.",
  "Even your ex left more behind than this.",
  "Commitment issues? Save just one password.",
];
let EMPTY_JOKE = pick(EMPTY_JOKES);
const EMPTY_SEARCHES = [
  "That one flew the nest. Or never existed.",
  "Nope. Did you make that account up?",
  "Searched everywhere. Even under the couch.",
  "404: login not found. Neither is your memory.",
  "Like your ex, it's not coming back.",
  "Stop searching for things that aren't there. Like closure.",
];
let EMPTY_SEARCH = pick(EMPTY_SEARCHES);
const LIST_LINES = [
  "Look at you, being responsible.",
  "Your memory called. It says thanks.",
  "A nest full of eggs. You'd never crack. 🥚",
  "Unlike some people, we remember everything.",
];
let LIST_LINE = pick(LIST_LINES);
const SAVED_LINES = ["Saved. One less thing to forget.", "Into the nest it goes. 🪺", "Your future self says thanks.", "Saved. No more \"Forgot password?\" for this one.", "Finally, something you didn't forget. Unlike their birthday.", "Saved. More loyal than your last relationship."];
const COPIED_LINES = ["Copied. Go be smart somewhere.", "Copied. Paste responsibly.", "Pasting time. We won't look. 👀", "Copied. Try not to type it wrong this time.", "Copied. That's what she said."];
const freshLines = () => { BACKUP_LINE = pick(BACKUP_LINES, BACKUP_LINE); EMPTY_JOKE = pick(EMPTY_JOKES, EMPTY_JOKE); EMPTY_SEARCH = pick(EMPTY_SEARCHES, EMPTY_SEARCH); LIST_LINE = pick(LIST_LINES, LIST_LINE); };
const GEN_LINES = ["Fresh password. Stronger than your last situationship.", "Even you won't remember this one. That's the point.", "Good luck typing this with your thumbs.", "Random enough to confuse your ex AND a hacker.", "Unhackable. Unlike your heart.",
  "Hard to get. Just like you. 😏", "This password is a 10. Shame nobody gets to see it.", "So random it would leave a hacker on read.", "Commitment level: long, strong, zero red flags.", "Mysterious, strong, unpredictable. Hackers hate that type."];
const STRENGTH_LINES = {
  weak: ["This password is weaker than your excuses. That's why they left.", "Your password has trust issues. Mostly with itself.", "My grandma could guess this. And she's not even trying.", "This password gives the ick. Big ick.", "Red flag. Like, a really big one. 🚩", "Even a first date could guess this."],
  okay: ["Not bad. You're not my type yet, but I'm listening. 😏", "Cute, but a hacker could still slide in.", "Getting warmer. Add a few more characters and we'll talk.", "Almost my type. Maybe throw in a symbol? 😉"],
  strong: ["Strong, independent password. Doesn't need you.", "Now that's attractive. Hackers can only dream.", "Strong and mysterious. We love to see it.", "Look at you, all protected and grown up."],
  great: ["This password has its life together. Unlike some of us.", "Marry this password. Seriously. 💍", "Main character password. Untouchable.", "Way out of every hacker's league."],
};
const UNLOCK_LINES = ["Welcome back. We kept everything safe.", "Oh look, you remembered a password. Proud of you.", "Missed you. Your passwords did too. 😏", "Unlike your ex, we kept every secret."];
const LOCK_LINES = ["Locked tight. See you soon. 🔒", "Locked. Try not to forget the password this time.", "Locked up, like my heart until you come back.", "Locked. Tighter than your ex's grip on your Netflix."];
const HEALTH_GOOD_LINES = ["Zero weak passwords. Who even are you? 😎", "No problems found. Suspicious, but okay.", "All strong. Just like your type.", "Healthier than your last relationship."];
const BACKUP_LINES = ["Your passwords miss having a backup. Just saying.", "No backup? Living dangerously, I see.", "Back me up. I'd do the same for you. 😉", "Back up your passwords. You never backed up your ex's texts, and look how that ended."];
const DELETED_LINES = ["Gone. Like it never happened.", "Deleted. Hope you didn't need that.", "Deleted. Someone's playing hard to get.", "Deleted faster than your ex's number."];
const TOUR_END_LINES = ["That's it. You're officially smarter than your browser.", "Tour over. Try not to forget all of it at once.", "You've seen it all. Now make me yours. 😉", "Now you know NandNest better than your ex knew you."];
let BACKUP_LINE = pick(BACKUP_LINES);
const copiedMsg = () => pick(COPIED_LINES) + "\nClears in 100 seconds";
const DAY = 86400000;
// Recently used logins float up (within favourites and within the rest). Saved on this device only, not synced.
const recent = x => { const t = Date.parse(x.used || ""); return t && Date.now() - t < 30 * DAY ? t : 0; };
function markUsed(x) { x.used = new Date().toISOString(); if (session) saveLocal(); }
let backupNudgeHidden = false, leakNudgeHidden = false;
function withLine(text, el) { const f = el.querySelector(".funline"); if (f) f.textContent = " " + text; return el; }
function nudgeCard(html, actions) {
  const n = document.createElement("div"); n.className = "nudge"; n.innerHTML = html;
  for (const [label, cls, fn] of actions) { const b = document.createElement("button"); b.type = "button"; b.textContent = label; if (cls) b.className = cls; b.onclick = fn; n.appendChild(b); }
  return n;
}
function safetyNudges() {
  const out = [];
  if (newDevices.length) {
    const n = nudgeCard("<p><strong>New device linked.</strong> <span></span> If that wasn't you, remove it and change your vault password.</p>",
      [["It was me", "primary", () => { newDevices = []; render(); }], ["See devices", "", () => { newDevices = []; render(); openMenu("syncPanel"); }]]);
    n.querySelector("span").textContent = newDevices.map(id => session.data.devices?.[id]?.name || "A device").join(", ") + " can now open your vault."; out.push(n);
  }
  if (droppedNote) out.push(nudgeCard("<p><strong>Sync was turned off here</strong> from another of your devices. Your logins are still on this one. To sync again, link it from that device.</p>", [["OK", "", () => { droppedNote = false; render(); }]]));
  out.push(...expiryNudges());
  if (updateReady && !updateHidden) out.push(nudgeCard("<p><strong>A new version of NandNest is ready.</strong> Updates keep your logins safe.</p>",
    [["Get it", "primary", () => { if (IS_EXT) chrome.tabs.create({ url: EXT_URL }); else location.href = APK_URL; }], ["Later", "", () => { updateHidden = true; render(); }]]));
  if (weakVaultPw && !weakHidden) out.push(nudgeCard("<p><strong>Your vault password is easy to guess.</strong> It protects everything else, so pick a stronger one.</p>",
    [["Change it", "primary", () => $("changePwBtn").onclick()], ["Later", "", () => { weakHidden = true; render(); }]]));
  return out;
}
let weakHidden = false;
function render() {
  renderChips();
  const q = $("search").value.trim().toLowerCase();
  const here = (x) => currentHost && matchKind(x, currentHost, currentProto) ? 1 : 0;
  const entries = session.data.entries
    .filter(x => filter === "all" || (filter === "fav" ? x.fav : filter.startsWith("type:") ? x.type === filter.slice(5) : (x.folder || "").trim() === filter))
    .filter(x => !q || [x.site, x.url, x.user, x.notes, x.folder, x.ssid, x.name, x.type && KINDS[x.type]?.chip, x.kind].some(f => (f || "").toLowerCase().includes(q)))
    .sort((a, b) => here(b) - here(a) || (b.fav ? 1 : 0) - (a.fav ? 1 : 0) || recent(b) - recent(a) || a.site.localeCompare(b.site, undefined, { sensitivity: "base" }));
  const list = $("list"); list.innerHTML = "";
  if (entries.length && !q && filter === "all") { const l = document.createElement("p"); l.className = "listline funline"; l.textContent = LIST_LINE; list.appendChild(l); }
  if (!session.data.keyMeta?.rk && !nudgeHidden && !IS_EXT) {
    const n = document.createElement("div"); n.className = "nudge";
    n.innerHTML = '<p><strong>Never get locked out.</strong> Set up a recovery key in case you forget your vault password.</p><button type="button" class="primary">Set up</button><button type="button">Later</button>';
    const [go, later] = n.querySelectorAll("button"); go.onclick = () => openRk("key"); later.onclick = () => { nudgeHidden = true; render(); };
    list.appendChild(n);
  }
  if (!q) for (const n of safetyNudges()) list.appendChild(n);
  const leaked = session.data.entries.filter(x => x.leaked).length;
  if (leaked && !leakNudgeHidden && !q) list.appendChild(nudgeCard(`<p><strong>Heads up!</strong> ${leaked > 1 ? `${leaked} of your passwords` : "One of your passwords"} showed up in a data leak. Change ${leaked > 1 ? "them" : "it"} soon.</p>`,
    [["Show me", "primary", openHealth], ["Later", "", () => { leakNudgeHidden = true; render(); }]]));
  const bAge = backupAge();
  if (bAge != null && !backupNudgeHidden && !q && !IS_EXT) list.appendChild(withLine(BACKUP_LINE, nudgeCard(`<p><strong>${session.data.lastBackup ? `Last backup: ${bAge} days ago.` : "No backup yet."}</strong> <span class="funline"></span></p>`,
    [["Save one now", "primary", () => $("exportBtn").click()], ["Later", "", () => { backupNudgeHidden = true; session.data.backupSnooze = new Date(Date.now() + 7 * DAY).toISOString(); saveLocal(); render(); }]])));
  if (!entries.length) {
    const e = document.createElement("div"); e.className = "empty";
    if (session.data.entries.length) { e.innerHTML = '<strong></strong><span class="funline"></span>'; e.querySelector("strong").textContent = "Nothing matches"; e.querySelector("span").textContent = EMPTY_SEARCH; }
    else { e.innerHTML = '<img src="icon.svg" alt=""><strong>Your nest is empty</strong><em class="funline"></em><span></span>'; e.querySelector("em").textContent = EMPTY_JOKE; e.querySelector("span").textContent = "Tap + Add to save your first login, or bring them over from Chrome in the menu."; }
    list.appendChild(e); return;
  }
  for (const x of entries) {
    if (KINDS[x.type]) { list.appendChild(itemCard(x)); continue; }
    const el = document.createElement("div"); el.className = "item";
    const head = document.createElement("div"); head.className = "head";
    const av = document.createElement("div"); av.className = "avatar"; av.textContent = (x.site.trim()[0] || "?").toUpperCase(); av.style.background = avatarColor(x.site);
    const info = document.createElement("div"); info.style.flex = "1"; info.style.minWidth = "0";
    const site = document.createElement("div"); site.className = "site"; site.textContent = x.site;
    if (x.passkeys?.length) { const t = document.createElement("span"); t.className = "tag pk"; t.textContent = "Passkey"; site.appendChild(t); }
    if (x.folder) { const t = document.createElement("span"); t.className = "tag"; t.textContent = x.folder; site.appendChild(t); }
    const user = document.createElement("div"); user.className = "user"; user.textContent = x.user || "(no username)";
    info.append(site, user);
    const star = document.createElement("button"); star.type = "button"; star.className = "star" + (x.fav ? " on" : "");
    star.textContent = x.fav ? "★" : "☆"; star.title = x.fav ? "Remove from favourites" : "Add to favourites"; star.setAttribute("aria-label", star.title);
    star.onclick = async () => { haptic(x.fav ? 8 : 18); x.fav = !x.fav; x.updated = new Date().toISOString(); await persist(); render(); };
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
    const tight = x.totp || (here(x) && x.pw); // four buttons in the row: shorter words
    if (x.user) btn("Copy username", "user", () => { markUsed(x); copy(x.user, "Username copied"); }, "", tight ? "Username" : "");
    if (x.pw) btn("Copy password", "key", () => { markUsed(x); copy(x.pw, copiedMsg(), true); }, here(x) ? "" : "primary", tight ? "Password" : "");
    if (x.totp) btn("Copy 2FA code", "code", async () => copy((await totpNow(x.totp)).code, "2FA code copied", true), "", "2FA");
    if (x.pw) btn("Share this login", "share", () => openShareDlg(x.id), "icon" + (shareLive(x) ? " live" : ""));

    el.appendChild(act); list.appendChild(swipeable(el, x));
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
  if (IS_ANDROID) { NandNestAndroid.copy(text, sensitive); toast(msg); haptic(); return; }
  try { await navigator.clipboard.writeText(text); }
  catch { // fallback for older browsers / file:// pages
    const t = document.createElement("textarea"); t.value = text; t.style.position = "fixed"; t.style.opacity = "0";
    document.body.appendChild(t); t.select(); document.execCommand("copy"); t.remove();
  }
  toast(msg); haptic();
  if (sensitive) {
    clearTimeout(clipTimer);
    clipTimer = setTimeout(async () => { try { if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText(""); } catch { try { await navigator.clipboard.writeText(""); } catch {} } }, CLIPBOARD_CLEAR_MS);
  }
}

// ---------- editor ----------
function openEditor(id) {
  const typed = id && session.data.entries.find(e => e.id === id)?.type; if (KINDS[typed]) return openItem(typed, id);
  editingId = id || null;
  const x = id ? session.data.entries.find(e => e.id === id) : { site: "", url: "", user: "", pw: "", notes: "", folder: folders().includes(filter) ? filter : "", fav: filter === "fav" };
  $("entryTitle").textContent = id ? "Edit login" : "Add login";
  $("fSite").value = x.site; $("fUrl").value = x.url || ""; $("fUser").value = x.user; $("fPw").value = x.pw; $("fNotes").value = x.notes || "";
  $("fFolder").value = x.folder || ""; $("fTotp").value = x.totp || ""; $("fFav").checked = !!x.fav; $("entryErr").textContent = "";
  $("folderList").innerHTML = ""; for (const f of [...new Set([...folders(), ...SUGGESTED_FOLDERS])]) { const o = document.createElement("option"); o.value = f; $("folderList").appendChild(o); }
  $("fPw").type = "password"; $("fPwShow").textContent = "Show";
  $("entryDelete").classList.toggle("hidden", !id); paintPasskeys();
  paintStrength($("fStrength"), x.pw);
  $("entryDlg").showModal(); $("fSite").focus();
}
function paintPasskeys() {
  const x = session.data.entries.find(e => e.id === editingId), list = x?.passkeys || [];
  $("pkBox").classList.toggle("hidden", !list.length);
  $("pkRows").replaceChildren(...list.map(k => {
    const row = document.createElement("div"); row.className = "binrow";
    const t = document.createElement("div"); t.className = "bintxt";
    const b = document.createElement("b"); b.textContent = k.name || k.display || x.site;
    const sm = document.createElement("small"); sm.textContent = k.rpId + " · added " + new Date(k.created).toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" });
    t.append(b, sm);
    const rb = document.createElement("button"); rb.type = "button"; rb.className = "small"; rb.textContent = "Remove";
    rb.onclick = async () => {
      if (!(await confirmBox("Remove this passkey?", `You won't be able to sign in to ${k.rpId} with it any more, and nobody can bring it back. Make sure you have another way in first, like a password.`, "Remove"))) return;
      const now = new Date().toISOString(); (x.pkGone ||= {})[k.id] = now; x.passkeys = x.passkeys.filter(y => y.id !== k.id); x.updated = now;
      await persist(); render(); paintPasskeys(); toast("Passkey removed\nRemove it in the site's settings too");
    };
    row.append(t, rb); return row;
  }));
}
$("addBtn").onclick = () => filter.startsWith("type:") ? openItem(filter.slice(5), null) : $("addDlg").showModal();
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
    if (x.pw !== fields.pw) { if (x.pw) (x.history ||= []).unshift({ pw: x.pw, until: now }), x.history.splice(5); fields.pwChanged = now; delete x.leaked; delete x.nextPw; }
    Object.assign(x, fields);
  } else session.data.entries.push({ id: uid(), created: now, pwChanged: now, ...fields });
  await persist(); $("entryDlg").close(); render(); toast(pick(SAVED_LINES)); nestMystery();
});
$("entryDelete").onclick = async () => {
  const id = editingId; $("entryDlg").close(); askDelete(id);
};

// ---------- cards, IDs and Wi-Fi ----------
// They live in the same encrypted list as logins (so sync, backups and the recycle bin just work) with a "type" and their
// own fields. They never use user, pw or url, so autofill, the health check and the leak check pass them by.
const KINDS = {
  card: { chip: "Cards", icon: "card", add: "Add a card", edit: "Edit card", label: "Bank or card name", hint: "e.g. My bank, travel card", names: [] },
  id: { chip: "IDs", icon: "idcard", add: "Add an ID", edit: "Edit ID", label: "What is it?", hint: "e.g. Passport", names: ["PAN card", "Aadhaar", "Passport", "Driving licence", "Voter ID", "Student ID", "Insurance"] },
  wifi: { chip: "Wi-Fi", icon: "wifi", add: "Add Wi-Fi", edit: "Edit Wi-Fi", label: "Name it", hint: "e.g. Home Wi-Fi", names: ["Home Wi-Fi", "Office Wi-Fi", "Phone hotspot"] },
};
// "3 logins", or "5 items" when there is more than logins.
const countOf = (list) => { const w = list.some(x => x.type) ? "item" : "login"; return `${list.length} ${w}${list.length === 1 ? "" : "s"}`; };
const last4 = (n) => { n = String(n || "").replace(/\s/g, ""); return n.length > 5 ? "•••• " + n.slice(-4) : n ? "••••" : ""; };
const groups = (n) => /^3[47]/.test(n) ? n.replace(/^(.{4})(.{1,6})?(.{1,5})?.*$/, (_, a, b, c) => [a, b, c].filter(Boolean).join(" ")) : n.replace(/(.{4})(?=.)/g, "$1 "); // Amex is 4-6-5
const cardOk = (n) => { let s = 0; [...n].reverse().forEach((c, i) => { let d = +c; if (i % 2) { d *= 2; if (d > 9) d -= 9; } s += d; }); return n.length >= 12 && n.length <= 19 && s % 10 === 0; };
function mainSecret(x) {
  if (x.type === "card") return { value: x.num, what: "card number", msg: () => "Card number copied" };
  if (x.type === "id") return { value: x.num, what: "number", msg: () => x.site + " number copied" };
  if (x.type === "wifi") return { value: x.key, what: "password", msg: () => "Wi-Fi password copied" };
  return { value: x.pw, what: "password", msg: copiedMsg };
}
// The day it stops working: cards at the end of their month, IDs on their date.
function expiresOn(x) {
  if (x.type === "card") { const m = /^(\d\d)\/(\d\d)$/.exec(x.exp || ""); return m ? new Date(2000 + +m[2], +m[1], 1).getTime() - 1 : null; }
  if (x.type === "id") { const m = /^(\d{4})-(\d\d)-(\d\d)$/.exec(x.exp || ""); return m ? new Date(+m[1], +m[2] - 1, +m[3], 23, 59).getTime() : null; }
  return null;
}
const EXP_WARN = { card: 31, id: 90 }; // days: renewing an ID takes longer
function expiryText(x) {
  const t = expiresOn(x); if (!t) return "";
  const days = Math.ceil((t - Date.now()) / DAY), thing = x.type === "card" ? "This card" : "This ID";
  if (days <= 0) return `⏰ ${thing} has expired.`;
  const months = Math.floor(days / 30.44), when = days < 61 ? `${days} day${days === 1 ? "" : "s"}` : months < 36 ? `${months} months` : `${Math.floor(months / 12)} years`;
  return `⏰ ${thing} expires in ${when}.` + (days > EXP_WARN[x.type] ? ` We'll remind you ${x.type === "card" ? "a month" : "3 months"} before.` : " Time to get a new one.");
}
const expHidden = new Set();
function expiryNudges() {
  return session.data.entries.filter(x => EXP_WARN[x.type] && !expHidden.has(x.id)).map(x => [x, expiresOn(x)])
    .filter(([x, t]) => t && t - Date.now() < EXP_WARN[x.type] * DAY && Date.now() - t < 60 * DAY)
    .map(([x, t]) => {
      const days = Math.ceil((t - Date.now()) / DAY);
      const n = nudgeCard("<p><strong></strong> <span></span></p>", [["Show me", "primary", () => openItemView(x.id)], ["Later", "", () => { expHidden.add(x.id); render(); }]]);
      n.querySelector("strong").textContent = `${x.site} ${days > 0 ? `expires in ${days} day${days === 1 ? "" : "s"}` : "has expired"}.`;
      n.querySelector("span").textContent = "Got the new one? Update it here."; return n;
    });
}
function itemCard(x) { // its row in the list
  const k = KINDS[x.type], el = document.createElement("div"); el.className = "item typed";
  const head = document.createElement("div"); head.className = "head";
  const av = document.createElement("div"); av.className = "avatar kind"; av.innerHTML = ICON[k.icon];
  const info = document.createElement("div"); info.style.flex = "1"; info.style.minWidth = "0";
  const site = document.createElement("div"); site.className = "site"; site.textContent = x.site;
  const sub = document.createElement("div"); sub.className = "user";
  sub.textContent = x.type === "wifi" ? x.ssid : [last4(x.num), x.type === "card" ? x.kind : x.name].filter(Boolean).join(" · ");
  info.append(site, sub);
  const ed = document.createElement("button"); ed.type = "button"; ed.className = "small act icon"; iconButton(ed, "edit", "Edit"); ed.onclick = () => openItem(x.type, x.id);
  const star = document.createElement("button"); star.type = "button"; star.className = "star" + (x.fav ? " on" : ""); star.textContent = x.fav ? "★" : "☆"; star.title = x.fav ? "Remove from favourites" : "Add to favourites"; star.setAttribute("aria-label", star.title);
  star.onclick = async () => { haptic(x.fav ? 8 : 18); x.fav = !x.fav; x.updated = new Date().toISOString(); await persist(); render(); };
  head.append(av, info, ed, star);
  const act = document.createElement("div"); act.className = "actions";
  const btn = (label, icon, fn, cls = "") => { const b = document.createElement("button"); b.type = "button"; b.className = "small act " + cls; iconButton(b, icon, label); b.onclick = fn; act.appendChild(b); };
  const m = mainSecret(x);
  btn(x.type === "wifi" ? "Show QR code" : x.type === "card" ? "See card" : "See ID", x.type === "wifi" ? "wifi" : "eye", () => { markUsed(x); openItemView(x.id); });
  if (m.value) btn(x.type === "wifi" ? "Copy password" : "Copy number", "key", () => { markUsed(x); copy(m.value, m.msg(), true); }, "primary");
  el.append(head, act); return swipeable(el, x);
}
// One line with a small label, the value and a Copy button. Secrets start hidden; tap them to look.
function valueRow(label, value, { secret = false, sensitive = secret, msg = label + " copied" } = {}) {
  const row = document.createElement("div"); row.className = "fixpw";
  const box = document.createElement("div"), sm = document.createElement("small"), c = document.createElement("code");
  sm.textContent = label; c.textContent = secret ? "••••••••" : value; box.append(sm, c); row.append(box);
  if (secret) { c.className = "peek"; c.tabIndex = 0; c.setAttribute("role", "button"); c.setAttribute("aria-label", "Show or hide " + label.toLowerCase());
    const flip = () => { c.textContent = c.textContent === "••••••••" ? value : "••••••••"; }; c.onclick = flip; c.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); flip(); } }; }
  const b = document.createElement("button"); b.type = "button"; b.className = "small"; b.textContent = "Copy"; b.setAttribute("aria-label", "Copy " + label.toLowerCase()); b.onclick = () => copy(value, msg, sensitive); row.append(b);
  return row;
}
const wifiText = (x) => { const e = (s) => String(s || "").replace(/([\\;,:"])/g, "\\$1"); return `WIFI:T:${x.sec || "WPA"};S:${e(x.ssid)};${x.sec === "nopass" ? "" : `P:${e(x.key)};`}${x.hidden ? "H:true;" : ""};`; };
function openItemView(id) {
  const x = session.data.entries.find(e => e.id === id); if (!x) return;
  const body = $("viewBody"), p = (cls, t) => { const n = document.createElement("p"); n.className = cls; n.textContent = t; return n; };
  $("viewTitle").textContent = x.site; body.replaceChildren();
  if (x.type === "wifi") {
    const q = document.createElement("div"); q.className = "qrbox"; body.append(q);
    try { drawQr(wifiText(x), q); body.append(p("muted center-t", "Guests scan this with their camera and they're online. No spelling out the password.")); } catch { q.remove(); }
    body.append(valueRow("Network", x.ssid)); if (x.key) body.append(valueRow("Password", x.key, { secret: true, msg: "Wi-Fi password copied" }));
  } else if (x.type === "card") {
    const c = document.createElement("div"); c.className = "bankcard";
    c.innerHTML = '<div><b></b><span></span></div><code></code><div><span><small>Name</small><i></i></span><span><small>Expires</small><i></i></span></div>';
    c.querySelector("b").textContent = x.site; c.querySelector("div span").textContent = x.kind || "";
    const [nm, ex] = c.querySelectorAll("i"); nm.textContent = x.name || "–"; ex.textContent = x.exp || "–";
    const num = c.querySelector("code"), hide = () => "•••• •••• •••• " + String(x.num || "").slice(-4); num.textContent = hide();
    const copyB = document.createElement("button"); copyB.type = "button"; copyB.className = "primary"; copyB.textContent = "Copy card number"; copyB.onclick = () => copy(x.num, "Card number copied", true);
    const showB = document.createElement("button"); showB.type = "button"; showB.textContent = "Show full card";
    const extra = document.createElement("div"); extra.className = "hidden";
    if (x.cvv) extra.append(valueRow("CVV", x.cvv, { sensitive: true })); if (x.pin) extra.append(valueRow("PIN", x.pin, { secret: true }));
    showB.onclick = () => { const open = extra.classList.toggle("hidden"); num.textContent = open ? hide() : groups(x.num || ""); showB.textContent = open ? "Show full card" : "Hide it again"; };
    const col = document.createElement("div"); col.className = "synccol"; col.append(copyB, showB); body.append(c, col, extra);
    if (!x.cvv && !x.pin) body.append(p("muted small-note", "CVV and PIN aren't saved unless you add them. We'd suggest you keep the PIN in your head."));
  } else {
    body.append(valueRow("Number", x.num, { secret: true, msg: x.site + " number copied" })); if (x.name) body.append(valueRow("Name", x.name));
    if (x.exp) body.append(valueRow("Expires", new Date(expiresOn(x)).toLocaleDateString([], { day: "numeric", month: "long", year: "numeric" })));
  }
  const ex = expiryText(x); if (ex) body.append(p("expnote", ex));
  if (x.notes) body.append(p("viewnotes", x.notes));
  $("viewDlg").showModal();
}
$("viewDlg").addEventListener("close", () => $("viewBody").replaceChildren());
let itemType = null;
function openItem(type, id) {
  editingId = id || null; itemType = type;
  const k = KINDS[type], x = (id && session.data.entries.find(e => e.id === id)) || {};
  $("itemForm").reset(); $("itemErr").textContent = ""; $("iNumHint").classList.add("hidden"); $("iMore").open = !!(x.cvv || x.pin);
  $("itemTitle").textContent = id ? k.edit : k.add; $("iSiteLbl").textContent = k.label; $("iSite").placeholder = k.hint;
  $("iNames").replaceChildren(...k.names.map(n => { const o = document.createElement("option"); o.value = n; return o; }));
  $("itemForm").querySelectorAll("[data-for]").forEach(d => d.classList.toggle("hidden", d.dataset.for !== type));
  $("iSite").value = x.site || ""; $("iFav").checked = !!x.fav; $("iNotes").value = x.notes || "";
  if (type === "card") { $("iNum").value = groups(x.num || ""); $("iExp").value = x.exp || ""; $("iKind").value = x.kind || "Debit"; $("iName").value = x.name || ""; $("iCvv").value = x.cvv || ""; $("iPin").value = x.pin || ""; }
  if (type === "id") { $("iIdNum").value = x.num || ""; $("iIdName").value = x.name || ""; $("iIdExp").value = x.exp || ""; }
  if (type === "wifi") { $("iSsid").value = x.ssid || ""; $("iSec").value = x.sec || "WPA"; $("iKey").value = x.key || ""; $("iHidden").checked = !!x.hidden; $("iKey").type = "password"; $("iKeyShow").textContent = "Show"; $("iSec").onchange(); }
  $("itemDelete").classList.toggle("hidden", !id);
  $("itemDlg").showModal(); $("iSite").focus();
}
const onlyDigits = (el) => el.addEventListener("input", () => { el.value = el.value.replace(/\D/g, ""); }); onlyDigits($("iCvv")); onlyDigits($("iPin"));
$("iNum").addEventListener("input", () => { const el = $("iNum"), atEnd = el.selectionStart === el.value.length, n = el.value.replace(/\D/g, "").slice(0, 19); if (atEnd) el.value = groups(n); $("iNumHint").classList.add("hidden"); });
$("iNum").addEventListener("blur", () => { const n = $("iNum").value.replace(/\D/g, ""); $("iNum").value = groups(n); $("iNumHint").classList.toggle("hidden", !n || cardOk(n)); });
$("iExp").addEventListener("input", (e) => { let v = $("iExp").value.replace(/\D/g, "").slice(0, 4); if (/^[2-9]/.test(v)) v = "0" + v; $("iExp").value = v.length > 2 || (v.length === 2 && e.inputType !== "deleteContentBackward") ? v.slice(0, 2) + "/" + v.slice(2, 4) : v; });
$("iKeyShow").onclick = () => { const p = $("iKey"); p.type = p.type === "password" ? "text" : "password"; $("iKeyShow").textContent = p.type === "password" ? "Show" : "Hide"; };
$("iSec").onchange = () => $("iKeyBox").classList.toggle("hidden", $("iSec").value === "nopass");
$("itemCancel").onclick = () => $("itemDlg").close();
$("itemDelete").onclick = () => { const id = editingId; $("itemDlg").close(); askDelete(id); };
$("itemDlg").addEventListener("close", () => $("itemForm").reset());
$("itemForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const bad = (msg, el) => { $("itemErr").textContent = msg; if (el) $(el).focus(); };
  const f = { type: itemType, site: $("iSite").value.trim(), fav: $("iFav").checked, notes: $("iNotes").value, updated: new Date().toISOString() };
  if (!f.site) return bad("Give it a name.", "iSite");
  if (itemType === "card") {
    f.num = $("iNum").value.replace(/\D/g, ""); f.exp = $("iExp").value; f.kind = $("iKind").value; f.name = $("iName").value.trim(); f.cvv = $("iCvv").value; f.pin = $("iPin").value;
    if (f.num.length < 12) return bad("Type the full card number.", "iNum");
    if (f.exp && !/^(0[1-9]|1[0-2])\/\d\d$/.test(f.exp)) return bad("The expiry should look like 08/29.", "iExp");
  } else if (itemType === "id") {
    f.num = $("iIdNum").value.trim(); f.name = $("iIdName").value.trim(); f.exp = $("iIdExp").value;
    if (!f.num) return bad("Type the number on it.", "iIdNum");
  } else {
    f.ssid = $("iSsid").value; f.sec = $("iSec").value; f.key = f.sec === "nopass" ? "" : $("iKey").value; f.hidden = $("iHidden").checked;
    if (!f.ssid.trim()) return bad("Type the network name.", "iSsid");
    if (f.sec !== "nopass" && !f.key) return bad("Type the Wi-Fi password, or pick No password.", "iKey");
  }
  if (editingId) Object.assign(session.data.entries.find(x => x.id === editingId), f);
  else session.data.entries.push({ id: uid(), created: f.updated, url: "", user: "", pw: "", folder: "", totp: "", ...f });
  await persist(); $("itemDlg").close(); render(); toast(pick(SAVED_LINES));
});
document.querySelectorAll("#addDlg [data-add]").forEach(b => {
  b.insertAdjacentHTML("afterbegin", ICON[b.dataset.icon]);
  b.onclick = () => { $("addDlg").close(); b.dataset.add === "login" ? openEditor(null) : openItem(b.dataset.add, null); };
});

// ---------- share one login ----------
// x.share = { key, code, own, opens, exp }: kept in the vault so the link can be shown again, watched or cancelled.
const shareLive = (x) => !!x.share && x.share.exp > Date.now();
let shareId = null, shareTimer = null;
const shareEntry = () => session?.data.entries.find(e => e.id === shareId);
function whoRow(box, x) {
  const t = document.createElement("div"); t.className = "bintxt"; const b = document.createElement("b"), s = document.createElement("small");
  b.textContent = x.site || "Login"; s.textContent = x.user || "(no username)"; t.append(b, s); box.replaceChildren(letterIcon(x), t);
}
function openShareDlg(id) {
  shareId = id; const x = shareEntry(); if (!x) return;
  $("shareErr").textContent = ""; $("shareTotp").value = ""; $("shareTime").value = "3600"; $("shareOpens").value = "1"; $("shareTotpRow").classList.toggle("hidden", !x.totp); whoRow($("shareWho"), x);
  paintShare(); $("shareDlg").showModal();
}
function paintShare() {
  const x = shareEntry(); if (!x) return; const live = shareLive(x);
  clearInterval(shareTimer);
  $("shareReady").classList.remove("over");
  $("shareAsk").classList.toggle("hidden", live); $("shareReady").classList.toggle("hidden", !live);
  $("shareTitle").textContent = live ? "Ready to send" : "Share " + x.site;
  if (!live) return;
  const url = shareLink(x.share.key); $("shareUrl").textContent = url.replace("https://", "").replace(/nandnest\/#share=NNs1\.(.{5}).*/, "…#$1…"); $("shareCode").textContent = x.share.code.slice(0, 3) + " " + x.share.code.slice(3);
  $("shareSend").textContent = navigator.share ? "Share link" : "Copy link"; $("shareState").textContent = "⏳ Checking…";
  checkShare(); shareTimer = setInterval(checkShare, 15000);
}
async function checkShare() {
  const x = shareEntry(); if (!x || !shareLive(x) || !$("shareDlg").open && $("shareState").textContent !== "⏳ Checking…") return;
  const s = x.share, left = Math.max(1, Math.round((s.exp - Date.now()) / 60000)), time = left < 90 ? left + " min" : left < 2880 ? Math.round(left / 60) + " hours" : Math.round(left / 1440) + " days";
  let r; try { r = await nest.shareStatus((await shareKeys(s.key)).id, s.own); } catch { if (shareEntry() === x) $("shareState").textContent = `Can't check it right now. It stops working in ${time}.`; return; }
  if (shareEntry() !== x || x.share !== s) return;
  $("shareState").textContent = !r ? "This link has stopped working." : r.blocked ? "⛔ Someone typed the wrong code 5 times, so this link stopped working." :
    !r.live ? "✓ Opened. This link doesn't work any more." : (r.opened ? `✓ Opened ${r.opened} of ${s.opens} times` : "⏳ Not opened yet") + ` · stops working in ${time}`;
  const over = !r || !r.live; $("shareStop").textContent = over ? "Done" : "Cancel this link"; $("shareStop").classList.toggle("danger", !over); $("shareReady").classList.toggle("over", over); if (over) $("shareTitle").textContent = r && !r.blocked ? "They opened it" : "This link has ended";
  if (over) clearInterval(shareTimer);
}
async function dropShare(x) { delete x.share; x.updated = new Date().toISOString(); await persist(); render(); }
$("shareGo").onclick = async () => {
  const x = shareEntry(); if (!x) return;
  $("shareGo").disabled = true; $("shareErr").textContent = "";
  try {
    const share = await createShare({ site: x.site, url: x.url || "", user: x.user || "", pw: x.pw, totp: $("shareTotp").value ? x.totp : "" }, +$("shareTime").value, +$("shareOpens").value);
    const cur = shareEntry(); if (!cur) return; // locked meanwhile: the link was never shown, and runs out by itself
    cur.share = share; cur.updated = new Date().toISOString(); await persist(); render(); paintShare(); haptic(20);
  } catch (err) {
    $("shareErr").textContent = err.message === "offline" ? "Couldn't connect. Check your internet connection." : err.message === "busy" ? "Too many tries. Wait a minute and try again." : "Couldn't make a link (" + err.message + ").";
  } finally { $("shareGo").disabled = false; }
};
$("shareSend").onclick = async () => {
  const x = shareEntry(); if (!x?.share) return; const url = shareLink(x.share.key);
  if (navigator.share) try { return await navigator.share({ text: url }); } catch (e) { if (e.name === "AbortError") return; }
  copy(url, "Link copied\nSend the code another way");
};
$("shareStop").onclick = async () => {
  const x = shareEntry(); if (!x?.share) return $("shareDlg").close();
  const over = $("shareReady").classList.contains("over");
  if (!over) {
    try { await nest.shareCancel((await shareKeys(x.share.key)).id, x.share.own); }
    catch { return toast("Couldn't cancel it. Check your internet connection and try again."); }
  }
  await dropShare(x); $("shareDlg").close(); if (!over) toast("Link cancelled\nNobody can open it now");
};
$("shareDlg").addEventListener("close", () => { clearInterval(shareTimer); shareId = null; $("shareCode").textContent = $("shareUrl").textContent = ""; $("shareStop").textContent = "Cancel this link"; $("shareStop").classList.add("danger"); });

// The other side: https://…/nandnest/#share=NNs1.… opened in any browser, with or without a vault.
let gotKey = null, gotLogin = null, sharedWaiting = null, gotTimer = null;
function openGot(key) {
  gotKey = key; gotLogin = null; $("gotForm").reset(); $("gotErr").textContent = ""; $("gotGo").disabled = false; $("gotForm").classList.remove("hidden"); $("gotBox").classList.add("hidden");
  if (!$("gotDlg").open) $("gotDlg").showModal(); setTimeout(() => $("gotCode").focus(), 50);
}
$("gotCode").addEventListener("input", () => { const v = $("gotCode").value.replace(/\D/g, "").slice(0, 6); $("gotCode").value = v.length > 3 ? v.slice(0, 3) + " " + v.slice(3) : v; });
$("gotForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const code = $("gotCode").value.replace(/\D/g, ""), key = gotKey;
  if (code.length !== 6) return $("gotErr").textContent = "The code has 6 numbers.";
  $("gotGo").disabled = true; $("gotErr").textContent = "Opening…";
  try {
    const r = await openShare(key, code); if (gotKey !== key) return;
    if (!r) return $("gotErr").textContent = "This link doesn't work any more. It was already opened, cancelled, or ran out of time. Ask for a new one.";
    if (r.wrong) return $("gotErr").textContent = r.left > 0 ? `That code isn't right. ${r.left} ${r.left === 1 ? "try" : "tries"} left.` : "Too many wrong codes, so this link stopped working. Ask for a new one.";
    gotLogin = r.login; $("gotForm").reset(); $("gotErr").textContent = ""; whoRow($("gotWho"), gotLogin);
    const rows = [];
    if (gotLogin.url) rows.push(valueRow("Web address", gotLogin.url));
    if (gotLogin.user) rows.push(valueRow("Username", gotLogin.user));
    rows.push(valueRow("Password", gotLogin.pw, { secret: true }));
    let ok = false; if (gotLogin.totp) try { parseTotp(gotLogin.totp); ok = true; } catch { gotLogin.totp = ""; }
    if (ok) {
      const row = valueRow("2FA code", ""), c = row.querySelector("code"), sm = row.querySelector("small"), secret = gotLogin.totp;
      const tick = async () => { const t = await totpNow(secret); c.textContent = t.code; sm.textContent = `2FA code · ${t.left}s`; };
      row.querySelector("button").onclick = async () => copy((await totpNow(secret)).code, "2FA code copied", true);
      tick(); clearInterval(gotTimer); gotTimer = setInterval(tick, 1000); rows.push(row);
    }
    $("gotRows").replaceChildren(...rows);
    $("gotNote").textContent = r.left > 0 ? `This link can be opened ${r.left} more ${r.left === 1 ? "time" : "times"}.` : "This page can't be opened again. Copy it now, or save it.";
    $("gotApp").classList.toggle("hidden", !!session || !!loadBlob());
    $("gotForm").classList.add("hidden"); $("gotBox").classList.remove("hidden"); haptic(20);
  } catch (err) {
    $("gotErr").textContent = err.message === "offline" ? "Couldn't connect. Check your internet connection and try again." : err.message === "busy" ? "Too many tries. Wait a minute and try again." : "Something went wrong. Ask for a new link.";
  } finally { $("gotGo").disabled = false; }
});
$("gotSave").onclick = async () => {
  if (!gotLogin) return;
  const now = new Date().toISOString(), x = { id: uid(), created: now, updated: now, pwChanged: now, ...gotLogin, site: gotLogin.site || "Shared login", notes: "", folder: "", fav: false };
  if (session) { session.data.entries.push(x); await persist(); $("gotDlg").close(); render(); return toast("Saved in your nest"); }
  sharedWaiting = x; $("gotDlg").close();
  toast(loadBlob() ? "Unlock NandNest\nThe login is saved once you're in" : "Set up your NandNest\nThe login is saved once you're in");
};
$("gotDlg").addEventListener("close", () => { gotKey = gotLogin = null; clearInterval(gotTimer); $("gotRows").replaceChildren(); $("gotForm").reset(); });
function takeShareLink() { const k = parseShareLink(location.hash); if (k) { history.replaceState(null, "", location.pathname + location.search); setTimeout(() => openGot(k), 600); } }
takeShareLink(); window.addEventListener("hashchange", takeShareLink);

// ---------- delete (long-press on phones, right-click on computers) + recycle bin ----------
let delId = null;
const VOID_LINES = ["Stare into the Void long enough and it stares back. 👁️", "Where logins go to think about what they did.", "The Void forgets in 30 days. Unlike your ex.", "It's quiet in here. Too quiet.", "Every login gets a second chance. Even that one."];
const VOID_EMPTY_LINES = ["The Void is empty. Even the Void needs a break. 🕳️", "Nothing here. Just vibes and darkness.", "Empty. The Void is hungry, but you're not feeding it."];
const RESTORE_LINES = ["is back from the Void. Welcome home! 🪺", "escaped the Void. Legend.", "has returned. The Void is furious."];
const PURGE_LINES = ["The Void has eaten. Fresh start. ✨", "Gone for good. The Void says thanks.", "Bin emptied. Not even we can bring those back."];
function askDelete(id) {
  const x = session?.data.entries.find(e => e.id === id); if (!x) return;
  if ($("delDlg").open) return;
  delId = id; haptic(25);
  $("delTitle").textContent = `Send ${x.site || "this login"} to the Void?`;
  $("delPk").classList.toggle("hidden", !x.passkeys?.length);
  $("delDlg").showModal();
}
$("delYes").onclick = async () => {
  const id = delId; delId = null; $("delDlg").close();
  const x = binEntry(session.data, id); if (!x) return;
  await persist(); render(); paintBinRow(); haptic(30);
  toast(pick(DELETED_LINES) + "\nSent to the Void for 30 days", { label: "Undo", fn: async () => { restoreEntry(session.data, id); await persist(); render(); paintBinRow(); toast("Pulled back from the Void. Crisis averted. 😮‍💨"); } });
};
$("delNo").onclick = () => { delId = null; $("delDlg").close(); };
function letterIcon(x) { const av = document.createElement("div"); av.className = "avatar"; av.textContent = ((x.site || "").trim()[0] || "?").toUpperCase(); av.style.background = avatarColor(x.site || ""); return av; }
function binLeft(x) { return Math.max(1, BIN_DAYS - Math.floor((Date.now() - Date.parse(x.binned)) / 864e5)); }
function paintBinRow() {
  const n = (session?.data.bin || []).length;
  $("binTile").title = n ? `Recycle bin · ${countOf(session.data.bin)} waiting` : "Recycle bin · deleted logins wait 30 days";
}
function renderBin() {
  const bin = [...(session?.data.bin || [])].sort((a, b) => (b.binned || "").localeCompare(a.binned || ""));
  $("binEmpty").classList.toggle("hidden", bin.length > 0); $("binEmpty").textContent = pick(VOID_EMPTY_LINES, $("binEmpty").textContent); $("voidLine").textContent = pick(VOID_LINES, $("voidLine").textContent); $("voidLine").classList.toggle("hidden", !bin.length); $("binEmptyBtn").classList.toggle("hidden", !bin.length);
  $("binList").replaceChildren(...bin.map(x => {
    const row = document.createElement("div"); row.className = "binrow";
    const t = document.createElement("div"); t.className = "bintxt";
    const b = document.createElement("b"); b.textContent = x.site || "(no name)";
    const sm = document.createElement("small"); const left = binLeft(x); sm.textContent = (x.user ? x.user + " · " : "") + `${left} ${left === 1 ? "day" : "days"} left`;
    t.append(b, sm);
    const rb = document.createElement("button"); rb.type = "button"; rb.className = "small"; rb.textContent = "Restore";
    rb.onclick = async () => { restoreEntry(session.data, x.id); await persist(); render(); renderBin(); paintBinRow(); haptic(15); toast(`${x.site} ${pick(RESTORE_LINES)}`); };
    row.append(letterIcon(x), t, rb); return row;
  }));
}
$("binEmptyBtn").onclick = async () => {
  const n = (session.data.bin || []).length;
  if (!(await confirmBox("Feed the Void?", `${n} ${n === 1 ? "login" : "logins"} will be deleted for good, on all your synced devices. Nobody can bring them back, not even us.`, "Empty the Void"))) return;
  purgeBin(session.data); await persist(); renderBin(); paintBinRow(); toast(pick(PURGE_LINES));
};

// ---------- generator ----------
function genOpts() { return { upper: $("gUpper").checked, lower: $("gLower").checked, digits: $("gDigits").checked, symbols: $("gSymbols").checked, noAmbig: $("gAmbig").checked }; }
function regen() {
  const len = +$("genLen").value; $("genLenVal").textContent = len;
  const { pw, bits } = generatePassword(len, genOpts());
  $("genOut").textContent = pw; $("genBits").textContent = `About ${bits} bits of strength`;
  let gl = $("genLine"); if (!gl) { gl = document.createElement("p"); gl.id = "genLine"; gl.className = "funline genline"; $("genOut").parentElement.after(gl); }
  gl.textContent = pick(GEN_LINES, gl.textContent);
}
function openGenerator(forEntry) {
  genTarget = forEntry ? "entry" : null;
  $("genUse").classList.toggle("hidden", !forEntry);
  regen(); $("genDlg").showModal();
}
["genLen", "gUpper", "gLower", "gDigits", "gSymbols", "gAmbig"].forEach(id => $(id).addEventListener("input", regen));
$("genRegen").onclick = regen;
$("genCopy").onclick = () => copy($("genOut").textContent, copiedMsg(), true);
$("genUse").onclick = () => { $("fPw").value = $("genOut").textContent; paintStrength($("fStrength"), $("fPw").value); $("genDlg").close(); };
$("genClose").onclick = () => $("genDlg").close();
$("genBtn").onclick = () => { $("menuDlg").close(); openGenerator(false); };

// ---------- backup / settings ----------
// Days since the last backup, or null when no reminder is due (sync on, too new, or snoozed).
function backupAge() {
  const d = session?.data; if (!d || !d.entries.length || syncIsOn(d)) return null;
  if (Date.parse(d.backupSnooze || "") > Date.now()) return null;
  const since = Date.parse(d.lastBackup || "") || Math.min(...d.entries.map(x => Date.parse(x.created || "") || Date.now()));
  const days = Math.floor((Date.now() - since) / DAY);
  return days >= 30 ? days : null;
}
async function markBackedUp() { if (!session) return; session.data.lastBackup = new Date().toISOString(); delete session.data.backupSnooze; await saveLocal(); render(); }
$("menuBtn").onclick = () => openMenu();
$("menuClose").onclick = () => $("menuDlg").close();
$("exportBtn").onclick = () => {
  if (IS_ANDROID) { NandNestAndroid.saveBackup(JSON.stringify(store.get())); return; } // khAndroidBackupDone says how it went
  const raw = JSON.stringify(store.get());
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([raw], { type: "application/json" }));
  a.download = `vault-backup-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  toast("Backup downloaded (encrypted)"); markBackedUp();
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
$("changePwBtn").onclick = () => { if ($("menuDlg").open) $("menuDlg").close(); $("pwForm").reset(); $("pwErr").textContent = ""; paintStrength($("pwStrength"), ""); $("pwDlg").showModal(); };
$("pwCancel").onclick = () => $("pwDlg").close();
vaultPwField("pwNew", "pwNew2", "pwStrength");
$("pwForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const n = $("pwNew").value;
  $("pwErr").textContent = "Checking…";
  const weak = await vaultPwProblem(n); if (weak) return $("pwErr").textContent = weak;
  if (n !== $("pwNew2").value) return $("pwErr").textContent = "The new passwords don't match.";
  $("pwErr").textContent = "Checking…";
  let old; const oldBlob = loadBlob();
  try { old = await rawFor($("pwOld").value, oldBlob); await decryptWithKey(await keyFromRaw(old), oldBlob); } catch { return $("pwErr").textContent = "Current vault password is wrong."; }
  await switchKey(n, old, session.data.sk); weakVaultPw = false;
  $("pwDlg").close(); render();
  toast(session?.data.rekey ? "Vault password changed here\nYour other devices get it when sync works again" : "Vault password changed. Download a fresh backup.");
});
// Lock the vault with a new key: a new vault password, or the second lock turned on or off.
async function switchKey(pw, oldRaw, sk) {
  await syncNow(); // pick up changes from other devices before switching keys
  const me = session, salt = crypto.getRandomValues(new Uint8Array(16));
  const raw = await vaultRaw(pw, salt, KDF_ITERATIONS, sk?.secret), key = await keyFromRaw(raw);
  const fresh = { keyMeta: me.data.keyMeta }; await rewrapRecovery(fresh, raw);
  while (syncing) await syncing; // nothing may save halfway through the switch, so no waiting from here to saveLocal
  if (session !== me) throw new Error("locked");
  const data = { ...me.data }; if (fresh.keyMeta) data.keyMeta = fresh.keyMeta;
  if (sk) data.sk = sk; else delete data.sk;
  startRekey(data, oldRaw, me.salt, me.iter); oldRaw.fill(0); raw.fill(0);
  Object.assign(me, { key, salt, iter: KDF_ITERATIONS, data });
  await saveLocal();
  if (IS_EXT) await extPublish();
  if (IS_ANDROID) androidPublish();
  await syncNow();
}

// ---------- second lock ----------
function skRefresh() {
  const on = !!session?.data.sk;
  $("skRowSub").textContent = (on ? "On" : "Off") + " · extra key kept on your devices";
  $("skState").textContent = on ? "On" : "Off"; $("skState").dataset.state = on ? "on" : "off";
  $("skInfo").textContent = on ? "Your synced copy and new backups need your vault password and the secret key on your devices. To add a device, link it from one you already use."
    : "Protects your synced copy and backups even if someone learns your vault password. You unlock the same way as now.";
  $("skBtn").textContent = on ? "Turn off second lock" : "Turn on second lock"; $("skBtn").className = on ? "" : "primary";
  $("skBackupNote").classList.toggle("hidden", !on);
}
$("skBtn").onclick = () => {
  const on = !!session.data.sk, rk = !!session.data.keyMeta?.rk;
  if ($("menuDlg").open) $("menuDlg").close();
  if (!on && !rk) { openRk("key"); $("rkText").textContent = "The second lock needs a recovery key first, so you can always get back in. Type your vault password to get one, then turn on the second lock."; return; }
  $("skForm").reset(); $("skErr").textContent = "";
  $("skTitle").textContent = on ? "Turn off the second lock?" : "Turn on the second lock";
  $("skOnText").classList.toggle("hidden", on); $("skOffText").classList.toggle("hidden", !on); $("skOkRow").classList.toggle("hidden", on);
  $("skGo").textContent = on ? "Turn off" : "Turn on";
  $("skDlg").showModal();
};
$("skCancel").onclick = () => $("skDlg").close();
$("skForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const on = !!session.data.sk, pw = $("skPw").value, blob = loadBlob(), finger = bioUsable();
  if (!on && !$("skOk").checked) return $("skErr").textContent = "First make sure your recovery key is saved, then tick the box.";
  $("skErr").textContent = "Checking…"; $("skGo").disabled = true;
  try {
    let old; try { old = await rawFor(pw, blob); await decryptWithKey(await keyFromRaw(old), blob); } catch { return $("skErr").textContent = "That vault password didn't work."; }
    let sk = null;
    if (!on) {
      sk = await newSecondKey();
      try { await skStore.put(sk); } catch {}
      if (await skStore.get(sk.id) !== sk.secret) return $("skErr").textContent = "This device couldn't keep the secret key, so nothing was changed.";
    }
    $("skErr").textContent = on ? "Turning off…" : "Turning on…";
    await switchKey(pw, old, sk);
    $("skDlg").close(); render(); haptic(20);
    toast((on ? "Second lock is off" : "Second lock is on") + (session?.data.rekey ? "\nYour other devices get it when sync works again" : finger ? "\nSet up fingerprint unlock again" : !on && liveDevices().length > 1 ? "\nNow link your other devices again" : ""));
  } catch { $("skErr").textContent = "Something went wrong. Please try again."; }
  finally { $("skGo").disabled = false; $("skPw").value = ""; }
});

// Remove the vault and everything that opens it from this device.
async function eraseHere() {
  if (session) session.erased = true;
  await store.remove(); await skStore.clear();
  if (IS_ANDROID) NandNestAndroid.bioOff();
  try { for (const k of [BIO_KEY, LAST_SYNC_KEY, KNOWN_DEV_KEY, LOST_KEY]) localStorage.removeItem(k); } catch {}
  lock();
}
$("wipeBtn").onclick = async () => {
  if (!(await confirmBox("Erase the vault?", "This deletes every saved login from this device. Without a backup file or sync they are gone for good. The synced copy is not touched: to delete that too, go to Your devices, then Sync between devices first.", "Erase"))) return;
  await eraseHere(); toast("Vault erased");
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
    const raw = await rawFor(pw, blob);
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
// Easy to guess? zxcvbn knows common words and patterns, so "popcorn123" counts as weak even though it's long.
let easyCache = new Map();
function easyToGuess(pw) {
  if (pw.length < 10 || estimateBits(pw) < 50) return true;
  if (!window.zxcvbn) return false;
  if (!easyCache.has(pw)) easyCache.set(pw, zxcvbn(pw.slice(0, 80)).guesses_log10 < 10);
  return easyCache.get(pw);
}
async function openHealth() { $("leakStatus").textContent = ""; await loadVaultPwTools(); if (!session) return; renderHealth(); $("healthDlg").showModal(); }
function healthReport() {
  const es = session.data.entries.filter(x => x.pw);
  const count = {}; for (const x of es) count[x.pw] = (count[x.pw] || 0) + 1;
  const now = Date.now();
  const issues = es.map(x => {
    const list = [];
    if (x.leaked) list.push(["leaked", `Found in ${x.leaked.toLocaleString()} leaked passwords. Change it now.`]);
    if (count[x.pw] > 1) list.push(["reused", `Same password used on ${count[x.pw] - 1} other login${count[x.pw] > 2 ? "s" : ""}. Even your ex had more variety.`]);
    if (easyToGuess(x.pw)) list.push(["weak", "Weak: short or easy to guess."]);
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
  $("healthSummary").textContent = !r.total ? "" : parts.length ? `${r.total} passwords checked: ${parts.join(", ")}. Tap a login to fix it.` : `All ${r.total} passwords look good.`;
  let hf = $("healthFun"); if (!hf) { hf = document.createElement("p"); hf.id = "healthFun"; hf.className = "funline healthfun"; $("healthSummary").after(hf); }
  hf.textContent = r.total && !parts.length ? pick(HEALTH_GOOD_LINES, hf.textContent) : "";
  const fixable = fixQueue(r).length;
  $("fixBtn").classList.toggle("hidden", !fixable);
  $("fixBtn").textContent = fixable > 1 ? `Fix my ${fixable} passwords, one by one` : "Fix my password";
  const list = $("healthList"); list.innerHTML = "";
  for (const { x, list: probs } of r.issues) {
    const el = document.createElement("button"); el.type = "button"; el.className = "item"; el.style.cssText = "display:block;width:100%;text-align:left;margin-top:8px";
    const t = document.createElement("div"); t.className = "site"; t.textContent = x.site + (x.user ? ` (${x.user})` : "");
    el.appendChild(t);
    for (const [kind, msg] of probs) { const m = document.createElement("div"); m.className = "user"; m.style.color = kind === "old" ? "" : "var(--danger)"; m.textContent = msg; el.appendChild(m); }
    if (x.nextPw) { const m = document.createElement("div"); m.className = "user"; m.textContent = "You started changing this one. Tap to finish."; el.appendChild(m); }
    el.onclick = () => { $("healthDlg").close(); if (needsFix({ x, list: probs })) openFix(x.id); else openEditor(x.id); };
    list.appendChild(el);
  }
}
// ---------- fix my passwords: one login at a time ----------
// The new password is saved in the vault as x.nextPw before the site opens, so it can't get lost if the app
// locks or closes halfway. It replaces x.pw only when the person says the site accepted it.
const FIX_DONE_LINES = ["Every password is strong now. Hackers hate this one trick. 😎", "All fixed. Your future self says thank you.", "Clean sheet. The nest has never been safer. 🪺"];
let fix = null; // { id, skipped: Set, start: score before, done: how many fixed }
const needsFix = (r) => r.list.some(([k]) => k !== "old"); // an old but strong password is fine as it is
function fixQueue(report) {
  return report.issues.filter(needsFix).sort((a, b) => (b.x.nextPw ? 1 : 0) - (a.x.nextPw ? 1 : 0)).map(r => r.x.id);
}
const fixEntry = () => session?.data.entries.find(e => e.id === fix?.id);
function fixPassword(simple) {
  return simple ? generatePassword(16, { upper: true, lower: true, digits: true, symbols: false, noAmbig: true }).pw
    : generatePassword(20, { upper: true, lower: true, digits: true, symbols: true, noAmbig: true }).pw;
}
async function openFix(id) {
  const r = healthReport();
  fix = { id: null, skipped: new Set(), start: r.score, done: 0 };
  await nextFix(id); if (fix) $("fixDlg").showModal();
}
async function nextFix(id) {
  const r = healthReport(), left = fixQueue(r).filter(i => !fix.skipped.has(i));
  $("fixStep").classList.toggle("hidden", !left.length); $("fixEnd").classList.toggle("hidden", left.length > 0);
  if (!left.length) { fix.id = null; return paintFixEnd(r); }
  fix.id = left.includes(id) ? id : left[0];
  const x = fixEntry();
  fix.waiting = !!x.nextPw;
  fix.next = x.nextPw?.pw || fixPassword(false);
  paintFix(r, left.length);
}
function paintFix(r, left) {
  const x = fixEntry(), host = entryHosts(x)[0], total = fix.done + fix.skipped.size + left;
  $("fixCount").textContent = `${total - left + 1} of ${total}`;
  $("fixBar").firstElementChild.style.width = (total - left + 1) / total * 100 + "%";
  const t = document.createElement("div"); t.className = "bintxt";
  const b = document.createElement("b"); b.textContent = x.site;
  const sm = document.createElement("small"); sm.textContent = x.user || host || "";
  t.append(b, sm); $("fixWho").replaceChildren(letterIcon(x), t);
  const probs = r.issues.find(i => i.x.id === x.id).list.filter(([k]) => k !== "old").map(([, m]) => m);
  $("fixWhy").textContent = probs.join(" ");
  $("fixS1").textContent = host ? `Open ${host} and sign in.` : `Open ${x.site} and sign in.`;
  paintFixPw();
}
function paintFixPw() {
  const host = entryHosts(fixEntry())[0], again = fix.waiting;
  $("fixNew").textContent = fix.next;
  $("fixGo").textContent = host ? (again ? `Open ${host} again` : `Copy it and open ${host}`) : (again ? "Copy new password again" : "Copy new password");
  $("fixGo").classList.toggle("primary", !again);
  $("fixDone").classList.toggle("hidden", !again);
}
function paintFixEnd(r) {
  const n = fix.done, s = fix.skipped.size;
  $("fixScore").textContent = `${r.score} / 100`;
  $("fixScore").style.color = r.score >= 90 ? "var(--ok)" : r.score >= 60 ? "#d99a1e" : "var(--danger)";
  $("fixEndText").textContent = (n ? `${n} ${n === 1 ? "password" : "passwords"} fixed. Your score went from ${fix.start} to ${r.score}. ` : "")
    + (s ? `${s} skipped for now. ${s === 1 ? "It's" : "They're"} still in your health check.` : pick(FIX_DONE_LINES));
}
// Keep the new password in the vault before the person uses it on the site.
async function holdFix() {
  const x = fixEntry(); if (!x) return false;
  if (x.nextPw?.pw !== fix.next) { const now = new Date().toISOString(); x.nextPw = { pw: fix.next, at: now }; x.updated = now; await persist(); }
  fix.waiting = true; return true;
}
function openSite(host) {
  const a = document.createElement("a"); a.href = "https://" + host + "/"; a.target = "_blank"; a.rel = "noopener noreferrer";
  document.body.appendChild(a); a.click(); a.remove();
}
$("fixBtn").onclick = () => { $("healthDlg").close(); openFix(); };
$("fixGo").onclick = async () => {
  if (!(await holdFix())) return;
  const host = entryHosts(fixEntry())[0];
  await copy(fix.next, "New password copied", true);
  paintFixPw(); if (host) openSite(host);
};
$("fixNewCopy").onclick = async () => { if (await holdFix()) { await copy(fix.next, "New password copied", true); paintFixPw(); } };
$("fixOldCopy").onclick = () => { const x = fixEntry(); if (x) copy(x.pw, "Old password copied", true); };
$("fixSimple").onclick = async () => {
  if (!fixEntry()) return;
  fix.next = fixPassword(true); if (fix.waiting) await holdFix();
  paintFixPw(); toast("Simpler password made\nLetters and numbers only");
};
$("fixDone").onclick = async () => {
  const x = fixEntry(); if (!x || !x.nextPw) return;
  const now = new Date().toISOString(), site = x.site;
  if (x.pw) { (x.history ||= []).unshift({ pw: x.pw, until: now }); x.history.splice(5); }
  x.pw = x.nextPw.pw; x.pwChanged = x.updated = now; delete x.nextPw; delete x.leaked;
  await persist(); fix.done++; render(); haptic(25); toast(`${site} is fixed ✓`); await nextFix();
};
$("fixSkip").onclick = async () => { if (fix?.id) { fix.skipped.add(fix.id); await nextFix(); } };
$("fixClose").onclick = () => $("fixDlg").close();
$("fixDlg").addEventListener("close", () => { fix = null; $("fixNew").textContent = ""; if (session) render(); });
async function sha1Hex(text) { const h = await crypto.subtle.digest("SHA-1", enc.encode(text)); return [...new Uint8Array(h)].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase(); }
async function leakCount(pw) {
  const hash = await sha1Hex(pw), prefix = hash.slice(0, 5), suffix = hash.slice(5);
  const res = await fetch("https://api.pwnedpasswords.com/range/" + prefix, { headers: { "Add-Padding": "true" }, cache: "no-store", referrerPolicy: "no-referrer" });
  if (!res.ok) throw new Error("http " + res.status);
  for (const line of (await res.text()).split("\n")) { const [suf, n] = line.trim().split(":"); if (suf === suffix) return +n; }
  return 0;
}
$("healthBtn").onclick = () => { $("menuDlg").close(); openHealth(); };
$("healthClose").onclick = () => $("healthDlg").close();
async function runLeakCheck(onStep) {
  const pws = [...new Set(session.data.entries.filter(x => x.pw).map(x => x.pw))];
  let done = 0, hits = 0; const found = new Map();
  for (const pw of pws) { if (onStep) onStep(++done, pws.length); const n = await leakCount(pw); if (!session) return 0; if (n) { found.set(pw, n); hits++; } }
  let changed = false;
  for (const x of session.data.entries) { const n = found.get(x.pw) || 0; if ((x.leaked || 0) !== n) { if (n) x.leaked = n; else delete x.leaked; changed = true; } }
  session.data.lastLeakCheck = new Date().toISOString();
  if (changed) await persist(); else await saveLocal();
  return hits;
}
// When the app opens and the last check is a week old, check quietly. No notifications: a banner shows only if something is found.
async function quietLeakCheck() {
  if (!session || !navigator.onLine || IS_EXT) return;
  if (Date.now() - (Date.parse(session.data.lastLeakCheck || "") || 0) < 7 * DAY) return;
  if (!session.data.entries.some(x => x.pw)) return;
  try { const hits = await runLeakCheck(); if (hits && session) { leakNudgeHidden = false; render(); } } catch {}
}
$("leakBtn").onclick = async () => {
  if (!session.data.entries.some(x => x.pw)) return;
  $("leakBtn").disabled = true;
  try {
    const hits = await runLeakCheck((d, n) => { $("leakStatus").textContent = `Checking ${d} of ${n}…`; });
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

// ---------- sync (NandNest sync server, or a GitHub secret gist for older/advanced setups) ----------
let syncTimer = null, syncInterval = null, syncing = null, syncAgain = false, rekeyAsked = false, pendingJoin = null;
// "Last synced 2 min ago": remembered per device, refreshed every 30 seconds
const LAST_SYNC_KEY = "nandnest.lastsync";
function lastSyncAt() { try { return +localStorage.getItem(LAST_SYNC_KEY) || 0; } catch { return 0; } }
function agoText(t) {
  if (!t) return "";
  const s = (Date.now() - t) / 1000, at = new Date(t), hm = at.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  if (s < 45) return "just now";
  if (s < 3600) { const m = Math.max(1, Math.round(s / 60)); return m + (m === 1 ? " min ago" : " mins ago"); }
  const day = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime(), today = day(new Date());
  if (day(at) === today) return "today at " + hm;
  if (day(at) === today - 864e5) return "yesterday at " + hm;
  return at.toLocaleDateString([], { day: "numeric", month: "short" }) + " at " + hm;
}
let syncLastState = "off";
function paintLastSync() {
  const el = $("syncLast"), t = lastSyncAt(), on = syncLastState !== "off";
  el.classList.toggle("hidden", !on || (!t && syncLastState !== "busy"));
  el.dataset.state = syncLastState;
  $("syncLastText").textContent = syncLastState === "busy" ? "Syncing now…" : t ? "Last synced " + agoText(t) : "";
  if ($("syncRowSub") && on) $("syncRowSub").textContent = syncLastState === "busy" ? "Syncing…" : syncLastState === "error" ? "Sync problem" : syncLastState === "offline" ? "Offline" + (t ? ". Last synced " + agoText(t) : "") : t ? "On. Last synced " + agoText(t) : "On";
  $("syncBadge").title = t && on ? "Last synced " + agoText(t) : "";
}
setInterval(() => { if (session && syncLastState !== "off") paintLastSync(); }, 30000);
function setSyncBadge(state, detail) {
  const b = $("syncBadge");
  const t = { off: "Sync off", idle: "Sync on", busy: "Syncing…", ok: "Synced", error: "Sync problem", offline: "Offline" }[state];
  b.textContent = t; b.dataset.state = state; if ($("syncRowSub")) $("syncRowSub").textContent = state === "off" ? "Off. Use the same vault on phone and computer" : t;
  b.style.color = state === "error" ? "#ffb3a7" : ""; // the header is burgundy or black, so red and green text would be hard to read
  const on = state !== "off";
  $("syncStateVal").textContent = on ? (state === "error" ? "Problem" : state === "offline" ? "Offline" : "On ✓") : "Off";
  $("syncStateVal").dataset.state = on ? (state === "error" ? "error" : "on") : "off";
  if (state === "ok") try { localStorage.setItem(LAST_SYNC_KEY, String(Date.now())); } catch {}
  $("syncInfo").textContent = !on
    ? "Keep the same logins on your phone and computer. One tap, no account needed. Your vault stays locked with your vault password, so nobody else can read it, not even us."
    : (detail || "Changes go to your other devices automatically.");
  syncLastState = state; paintLastSync();
  $("syncSetupBtn").classList.toggle("hidden", on);
  $("ghSetupBtn").classList.toggle("hidden", on);
  $("linkBtn").classList.toggle("hidden", !on);
  $("syncNowBtn").classList.toggle("hidden", !on);
  $("syncOffBtn").classList.toggle("hidden", !on);
}
function scheduleSync() { if (!session || !syncIsOn(session.data)) return; clearTimeout(syncTimer); syncTimer = setTimeout(() => syncNow(), 1200); }
async function syncNow() {
  if (!session || !syncIsOn(session.data)) return;
  if (syncing) { syncAgain = true; return syncing; }
  syncing = (async () => {
    const me = session; setSyncBadge("busy");
    try {
      await noteThisDevice(me.data);
      const r = await syncOnce(me, saveLocal);
      if (session !== me) return;
      if (r.status !== "rekey") { wipeOldHomes(me, saveLocal).catch(() => {}); checkNewDevices(); }
      if (r.status === "rekey") {
        if (await checkLost()) return;
        setSyncBadge("error", "Your synced vault uses a different vault password.");
        if (!rekeyAsked) { rekeyAsked = true; pendingRemote = r.remote; await askRekey(me, r.remote); if (session !== me) return; if ($("menuDlg").open) $("menuDlg").close(); $("rekeyDlg").showModal(); }
        return;
      }
      if (r.status === "ok-changed") render();
      setSyncBadge("ok");
    } catch (err) {
      if (session !== me) return;
      if (err.message === "gone") return (await checkLost()) ? undefined : droppedFromSync();
      const gh = !me.data.sync?.kind;
      if (err.message === "auth") setSyncBadge("error", gh ? "GitHub didn't accept the sync code. It may have expired. Turn sync off and set it up again with a new code." : "The sync server didn't accept this device. Turn sync off here, then link it again from your other device.");
      else if (err.message === "offline") setSyncBadge("offline", "You're offline. Your changes are saved here and will sync when you're back online.");
      else if (err.message === "busy") setSyncBadge("error", "The sync server is busy. NandNest will try again in a few minutes.");
      else setSyncBadge("error", "Sync failed (" + err.message + "). It will try again.");
    } finally {
      syncing = null;
      if (syncAgain && session === me) { syncAgain = false; syncNow(); }
    }
  })();
  return syncing;
}
let pendingRemote = null;
async function askRekey(me, remote) {
  const lockNow = !!remote.sk, lockWas = !!me.data.sk, missing = lockNow && !(await skStore.get(remote.sk));
  $("rekeyForm").reset(); $("rekeyErr").textContent = "";
  $("rekeyTitle").textContent = lockNow && !lockWas ? "Second lock turned on" : lockWas && !lockNow ? "Second lock turned off" : "Vault password changed";
  $("rekeyText").textContent = missing ? "You turned on the second lock on another device, so this one needs its secret key. On that device, open Menu, then Your devices, then Sync between devices, then Link a new device. Then scan or type its code here."
    : lockWas && !lockNow ? "The second lock was turned off on another device. Type your vault password to keep syncing."
    : "Your synced vault was changed to a new vault password on another device. Type the new vault password to keep syncing. This device will use it from now on.";
  $("rekeyPwBox").classList.toggle("hidden", missing); $("rekeyPw").required = !missing; $("rekeyLink").classList.toggle("hidden", !missing); $("rekeyGo").classList.toggle("hidden", missing);
}
let relinking = false; // joining again from an open vault: combine, don't replace
$("rekeyLink").onclick = () => { relinking = true; $("rekeyDlg").close(); $("joinDlg").showModal(); startScan(); };
$("rekeyCancel").onclick = () => $("rekeyDlg").close();
$("rekeyForm").addEventListener("submit", async (e) => {
  e.preventDefault(); $("rekeyErr").textContent = "Checking…";
  let r; try { r = await decryptVault($("rekeyPw").value, pendingRemote); } catch { return $("rekeyErr").textContent = "That password didn't open the synced vault."; }
  try { await adoptKey(r); } catch { return $("rekeyErr").textContent = "The synced copy is older than the one on this device, so NandNest didn't use it."; }
  $("rekeyDlg").close(); toast("Up to date again");
});
async function adoptKey(r) { // switch this open vault to the key another device made
  const me = session, data = adoptRekey(me.data, r.data); delete data.rekey;
  Object.assign(me, { key: r.key, salt: r.salt, iter: r.iter, data });
  if (IS_EXT) await extPublish();
  if (IS_ANDROID) androidPublish();
  await saveLocal(); render(); rekeyAsked = false;
  syncNow();
}
$("syncBadge").onclick = () => openMenu("syncPanel");
$("syncNowBtn").onclick = async () => { rekeyAsked = false; await syncNow(); if ($("syncBadge").dataset.state === "ok") toast("Synced"); };

// Turn on sync: one tap. Makes a private spot on the NandNest sync server and uploads the encrypted vault.
$("syncSetupBtn").onclick = async () => {
  const btn = $("syncSetupBtn"); btn.disabled = true; btn.textContent = "Turning on…";
  try {
    session.data.sync = nest.newLink();
    await saveLocal(); setSyncBadge("idle");
    await syncNow();
    if ($("syncBadge").dataset.state === "ok") { haptic(20); toast("Sync is on\nNow link your other devices"); }
  } finally { btn.disabled = false; btn.textContent = "Turn on sync"; }
};
// Advanced: GitHub secret gist (how sync worked before the sync server).
$("ghSetupBtn").onclick = () => { $("menuDlg").close(); $("syncForm").reset(); $("syncErr").textContent = ""; $("syncDlg").showModal(); };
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
  if (!(await confirmBox("Turn off sync here?", "This device stops syncing. Your logins stay here, and your other devices keep their copy.", "Turn off"))) return;
  await leaveSync(); await saveLocal(); try { localStorage.removeItem(LAST_SYNC_KEY); } catch {} setSyncBadge("off"); toast("Sync off on this device");
};

// ----- Linked devices -----
// Each device adds its name to the encrypted vault, so only your own devices can read the list.
const DEVICE_KEY = "nandnest.device", KNOWN_DEV_KEY = "nandnest.knowndevices";
const LOST_KEY = "nandnest.lostid", LOST_NOTE_KEY = "nandnest.lostnote", LOST_ACK_KEY = "nandnest.lostack";
let newDevices = [], droppedNote = false;
function deviceId() { let id = null; try { id = localStorage.getItem(DEVICE_KEY); if (!id) localStorage.setItem(DEVICE_KEY, id = uid()); } catch {} return id; }
function deviceName() {
  const u = navigator.userAgent, os = /iPhone/.test(u) ? "iPhone" : /iPad/.test(u) ? "iPad" : /Android/.test(u) ? "Android" : /Windows/.test(u) ? "Windows" : /Mac OS/.test(u) ? "Mac" : /CrOS/.test(u) ? "Chromebook" : /Linux/.test(u) ? "Linux" : "a device";
  const br = /Edg/.test(u) ? "Edge" : /OPR/.test(u) ? "Opera" : /Firefox|FxiOS/.test(u) ? "Firefox" : /Chrome|CriOS/.test(u) ? "Chrome" : /Safari/.test(u) ? "Safari" : "Browser";
  return IS_ANDROID ? "NandNest app on Android" : IS_EXT ? br + " extension on " + os : br + " on " + os;
}
async function noteThisDevice(data) {
  const id = deviceId(); if (!id || !syncIsOn(data)) return;
  const d = data.devices?.[id], here = d && !d.gone, nestSync = data.sync.kind === "nest";
  if (here && !nestSync) return;
  if (here && d.lost && localStorage.getItem(LOST_KEY) === await nest.lostId(d.lost)) return;
  const now = new Date().toISOString(), note = { name: deviceName(), added: here ? d.added : now, t: now };
  if (nestSync) { note.lost = nest.newLink().secret; localStorage.setItem(LOST_KEY, await nest.lostId(note.lost)); }
  (data.devices ||= {})[id] = note;
}
const liveDevices = () => Object.entries(session?.data.devices || {}).filter(([, d]) => !d.gone).sort((a, b) => (a[1].added || "").localeCompare(b[1].added || ""));
function checkNewDevices() {
  const ids = liveDevices().map(([id]) => id); let known = null;
  try { known = JSON.parse(localStorage.getItem(KNOWN_DEV_KEY)); localStorage.setItem(KNOWN_DEV_KEY, JSON.stringify(ids)); } catch { return; }
  if (known) { const fresh = ids.filter(id => !known.includes(id) && id !== deviceId()); if (fresh.length) { newDevices.push(...fresh); render(); } }
  renderDevices();
}
function renderDevices() {
  const on = !!session && syncIsOn(session.data), list = on ? liveDevices() : [], nestSync = on && session.data.sync.kind === "nest";
  const lost = nestSync ? Object.entries(session.data.devices || {}).filter(([, d]) => d.gone && d.lostAt && Date.now() - Date.parse(d.lostAt) < 90 * DAY) : [];
  $("devBox").classList.toggle("hidden", !list.length);
  $("devRemoveBtn").classList.toggle("hidden", !nestSync || list.length < 2); $("syncWipeBtn").classList.toggle("hidden", !nestSync);
  $("devList").replaceChildren(...[...list, ...lost].map(([id, d]) => {
    const row = document.createElement("div"); row.className = "binrow";
    const t = document.createElement("div"); t.className = "bintxt";
    const b = document.createElement("b"); b.textContent = d.name || "A device";
    const sm = document.createElement("small"); sm.textContent = (id === deviceId() ? "This device · " : "") + "Linked " + new Date(d.added || d.t).toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" });
    if (d.lostAt) sm.textContent = "Locked down · " + (d.erasedAt ? "vault erased" : d.lost ? "erases when it's opened online" : "no longer syncs");
    t.append(b, sm); row.append(t);
    if (nestSync && !d.gone && id !== deviceId()) {
      const l = document.createElement("button"); l.type = "button"; l.className = "small danger"; l.textContent = "I lost it";
      l.onclick = () => askLost(id); row.append(l);
    }
    return row;
  }));
}

// ----- "I lost it": lock down one device from another -----
let lostId = null;
const othersThan = (id) => liveDevices().filter(([x]) => x !== id && x !== deviceId()).length;
function askLost(id) {
  const d = session?.data.devices?.[id]; if (!d) return;
  lostId = id;
  $("lostTitle").textContent = "Lock down " + (d.name || "this device") + "?"; $("lostErr").textContent = "";
  $("lostS1").textContent = othersThan(id) ? "It stops syncing as soon as you pick a new vault password." : "It stops syncing right away.";
  $("lostS2").textContent = d.lost ? "The next time NandNest opens there with internet, it erases its vault and fingerprint unlock."
    : "It uses an older NandNest, so its vault can't be erased from here. It stays locked with your old vault password.";
  $("lostAsk").classList.remove("hidden"); $("lostDone").classList.add("hidden");
  if ($("menuDlg").open) $("menuDlg").close();
  $("lostDlg").showModal();
}
$("lostGo").onclick = async () => {
  const id = lostId, me = session, btn = $("lostGo"); if (!me || !id) return;
  btn.disabled = true; $("lostErr").textContent = "";
  try {
    while (syncing) await syncing;
    const d = me.data.devices?.[id]; if (!d) throw new Error("gone");
    if (d.lost) await nest.lostMark(d.lost);
    const alone = !othersThan(id), now = new Date().toISOString();
    if (alone) await syncMoveAway(me, saveLocal, deviceId()); // nobody else to bring along, so cut the old home off now
    if (session !== me) return;
    me.data.devices[id] = { ...me.data.devices[id], gone: true, t: now > (me.data.devices[id].t || "") ? now : new Date().toISOString(), lostAt: now };
    await persist(); await syncNow(); checkNewDevices(); haptic(25);
    $("lostTitle").textContent = (d.name || "The device") + " is locked down";
    $("lostSync").textContent = alone ? "Stopped ✓" : "Stops with your new password";
    $("lostWipe").textContent = d.lost ? "Erases when opened online" : "Still locked";
    $("lostInfo").textContent = d.lost ? "Until it's opened online, the vault on it stays locked with your old vault password. You can check on it in Sync between devices." : "The vault on it stays locked with your old vault password.";
    $("lostAsk").classList.add("hidden"); $("lostDone").classList.remove("hidden");
  } catch { $("lostErr").textContent = "That didn't finish. Check your internet and try again."; }
  finally { btn.disabled = false; }
};
$("lostNo").onclick = $("lostLater").onclick = () => $("lostDlg").close();
$("lostPw").onclick = () => { $("lostDlg").close(); $("changePwBtn").onclick(); };
// On the owner's device: has a locked-down device erased itself yet?
async function checkErased() {
  const me = session; if (!me || me.data.sync?.kind !== "nest") return;
  let changed = false;
  for (const d of Object.values(me.data.devices || {})) {
    if (!d.lostAt || !d.lost || d.erasedAt) continue;
    try { const r = await nest.lostRead(await nest.lostId(d.lost)); if (r?.erased) { d.erasedAt = d.t = new Date().toISOString(); changed = true; } } catch { return; }
  }
  if (changed && session === me) { await persist(); renderDevices(); }
}
// On the lost device: was it locked down? Works while locked too. Only the right secret counts, so the server can't fake it.
async function checkLost() {
  let id = null;
  try {
    const ack = localStorage.getItem(LOST_ACK_KEY);
    if (ack) nest.lostErased(ack).then(() => localStorage.removeItem(LOST_ACK_KEY)).catch(() => {});
    id = localStorage.getItem(LOST_KEY); if (!id) return false;
    const r = await nest.lostRead(id);
    if (!r?.lost || await nest.lostId(r.lost) !== id) return false;
  } catch { return false; }
  await eraseHere();
  try { localStorage.setItem(LOST_NOTE_KEY, "1"); localStorage.setItem(LOST_ACK_KEY, id); } catch {}
  $("lostNote").classList.remove("hidden");
  try { await nest.lostErased(id); localStorage.removeItem(LOST_ACK_KEY); } catch {} // tried again next time
  return true;
}
// Another open window of this app was locked down: close this one too, so it can't save the vault again.
window.addEventListener("storage", e => { if (e.key === LOST_NOTE_KEY && e.newValue) { if (session) session.erased = true; store.cache = null; lock(); $("lostNote").classList.remove("hidden"); } });

async function leaveSync() {
  const id = deviceId(), d = session.data.devices?.[id];
  if (d && !session.data.rekey) { d.gone = true; d.t = new Date().toISOString(); try { await syncOnce(session, saveLocal); } catch {} } // tell the others, if we can
  for (const k of ["sync", "rekey", "devices", "oldSync"]) delete session.data[k];
  try { localStorage.removeItem(KNOWN_DEV_KEY); localStorage.removeItem(LOST_KEY); } catch {}
}
async function droppedFromSync() { // another device removed this one, or deleted the synced copy
  for (const k of ["sync", "rekey", "devices", "oldSync"]) delete session.data[k];
  await saveLocal(); try { localStorage.removeItem(LAST_SYNC_KEY); localStorage.removeItem(KNOWN_DEV_KEY); localStorage.removeItem(LOST_KEY); } catch {}
  droppedNote = true; setSyncBadge("off"); renderDevices(); render();
}
$("devRemoveBtn").onclick = async () => {
  if (!(await confirmBox("Remove all other devices?", "They stop syncing right away, and you can link the ones you still use again. Logins already saved on a removed device stay on it, so if you lost one, change your vault password and your important passwords too.", "Remove them"))) return;
  const btn = $("devRemoveBtn"); btn.disabled = true;
  try { while (syncing) await syncing; await syncMoveAway(session, saveLocal, deviceId()); try { localStorage.setItem(KNOWN_DEV_KEY, JSON.stringify([deviceId()])); } catch {} renderDevices(); setSyncBadge("ok"); toast("Other devices removed"); }
  catch { renderDevices(); toast("Couldn't finish removing them\nCheck your internet and try again"); }
  finally { btn.disabled = false; }
};
$("syncWipeBtn").onclick = async () => {
  if (!(await confirmBox("Delete the synced copy?", "This removes your encrypted vault from the sync server and turns sync off on all your devices. Every device keeps the logins it already has.", "Delete it"))) return;
  try {
    while (syncing) await syncing;
    await nest.wipe(session.data.sync); await wipeOldHomes(session, saveLocal, true);
    for (const k of ["sync", "rekey", "devices", "oldSync"]) delete session.data[k];
    await saveLocal(); try { localStorage.removeItem(LAST_SYNC_KEY); localStorage.removeItem(KNOWN_DEV_KEY); } catch {}
    setSyncBadge("off"); renderDevices(); toast("Synced copy deleted\nSync is off");
  } catch { toast("Couldn't delete it\nCheck your internet and try again"); }
};

// ----- Is there a newer version? (Android app and extension: they can't update themselves) -----
// Reads one small public file with the newest build number. Nothing about you is sent.
const UPDATE_KEY = "nandnest.update", APK_URL = "https://github.com/nandybtw/nandnest/releases/download/android-latest/NandNest.apk", EXT_URL = "https://github.com/nandybtw/nandnest/raw/main/nandnest-extension.zip";
let updateReady = false, updateHidden = false;
async function checkUpdate() {
  if (!IS_EXT && !IS_ANDROID) return;
  try {
    let u = JSON.parse(localStorage.getItem(UPDATE_KEY) || "{}");
    if (!(Date.now() - u.at < DAY)) {
      const r = await fetch("https://nandybtw.github.io/nandnest/version.json", { cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" });
      if (r.ok) { u = { at: Date.now(), build: +(await r.json()).build || 0 }; localStorage.setItem(UPDATE_KEY, JSON.stringify(u)); }
    }
    if (u.build > APP_BUILD && !updateReady) { updateReady = true; if (session) render(); }
  } catch {}
}

// ----- Link a new device: QR code + short code, both expire in 2 minutes -----
let linkTimer = null;
function drawQr(text, box = $("qrBox")) {
  const qr = qrcode(0, "M"); qr.addData(text); qr.make();
  const n = qr.getModuleCount(), q = 2, px = n + q * 2;
  let d = "";
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) d += `M${c + q} ${r + q}h1v1h-1z`;
  box.innerHTML = `<svg viewBox="0 0 ${px} ${px}" shape-rendering="crispEdges" role="img" aria-label="QR code"><rect width="${px}" height="${px}" fill="#fff"/><path d="${d}" fill="#111"/></svg>`;
}
const showCode = (c) => c.length > 6 ? c.match(/.{1,4}/g).join("-") : c.length > 3 ? c.slice(0, 3) + "-" + c.slice(3) : c;
async function makeLink() {
  clearInterval(linkTimer);
  $("qrBox").classList.remove("expired"); $("linkAgain").classList.add("hidden");
  $("qrBox").innerHTML = '<div class="qrwait">Making a code…</div>'; $("pairCode").textContent = "···-···"; $("linkInfo").textContent = "Expires in 2 minutes. Only show it to your own devices.";
  try {
    const payload = await makeLinkPayload(session);
    drawQr(payload);
    const sealed = session.data.sk ? await lockForCode(payload) : null;
    let code = null; try { code = (await nest.pairCreate(sealed ? sealed.sealed : payload))?.code; } catch {}
    if (code && sealed) code += sealed.extra;
    $("pairCode").textContent = code ? showCode(code) : "Scan only (offline)"; $("pairCode").classList.toggle("long", !!sealed);
    const end = Date.now() + LINK_TTL;
    const tick = () => {
      const left = Math.max(0, Math.round((end - Date.now()) / 1000));
      if (!left) { clearInterval(linkTimer); $("qrBox").classList.add("expired"); $("pairCode").textContent = "Expired"; $("linkInfo").textContent = "This code has expired."; $("linkAgain").classList.remove("hidden"); return; }
      $("linkInfo").textContent = `Expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}. Only show it to your own devices.`;
    };
    tick(); linkTimer = setInterval(tick, 1000);
  } catch (e) { $("qrBox").innerHTML = '<div class="qrwait">Couldn\'t make a code. Try again.</div>'; $("linkAgain").classList.remove("hidden"); }
}
$("linkBtn").onclick = () => { $("menuDlg").close(); $("linkDlg").showModal(); makeLink(); };
$("linkAgain").onclick = () => makeLink();
$("linkDone").onclick = () => $("linkDlg").close();
$("linkDlg").addEventListener("close", () => { clearInterval(linkTimer); $("qrBox").innerHTML = ""; });

// ----- Get my vault from sync (new device) -----
let scanStream = null, scanLoop = null, gotLink = null;
const CAN_SCAN = !IS_EXT && !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia);
function loadScript(src) { return new Promise((ok, no) => { const s = document.createElement("script"); s.src = src; s.onload = ok; s.onerror = no; document.head.appendChild(s); }); }
function stopScan() { clearTimeout(scanLoop); scanLoop = null; if (scanStream) { scanStream.getTracks().forEach(t => t.stop()); scanStream = null; } $("scanVideo").srcObject = null; }
function showCodeEntry(msg) {
  stopScan(); $("scanBox").classList.add("hidden"); $("scanInfo").classList.add("hidden"); $("typeCodeBtn").classList.add("hidden");
  $("codeForm").classList.remove("hidden"); $("joinErr").textContent = msg || ""; setTimeout(() => $("codeIn").focus(), 50);
}
async function startScan() {
  $("joinErr").textContent = "";
  if (!CAN_SCAN) return showCodeEntry();
  $("scanBox").classList.remove("hidden"); $("scanInfo").classList.remove("hidden"); $("typeCodeBtn").classList.remove("hidden"); $("codeForm").classList.add("hidden");
  try { scanStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false }); }
  catch { return showCodeEntry("Camera not available. Type the code instead."); }
  if (!$("joinDlg").open) return stopScan();
  const v = $("scanVideo"); v.srcObject = scanStream; try { await v.play(); } catch {}
  let detector = null;
  try { if ("BarcodeDetector" in window && (await BarcodeDetector.getSupportedFormats()).includes("qr_code")) detector = new BarcodeDetector({ formats: ["qr_code"] }); } catch {}
  if (!detector && !window.jsQR) { try { await loadScript("lib/jsqr.js"); } catch {} }
  const cv = document.createElement("canvas"), cx = cv.getContext("2d", { willReadFrequently: true });
  const step = async () => {
    if (!scanStream) return;
    let text = null;
    try {
      if (v.readyState >= 2) {
        if (detector) { const r = await detector.detect(v); text = r[0]?.rawValue || null; }
        else if (window.jsQR) {
          const w = 480, h = Math.round(w * (v.videoHeight / v.videoWidth || 0.75)); cv.width = w; cv.height = h;
          cx.drawImage(v, 0, 0, w, h); const r = jsQR(cx.getImageData(0, 0, w, h).data, w, h, { inversionAttempts: "dontInvert" }); text = r?.data || null;
        }
      }
    } catch {}
    const p = text && parseLinkPayload(text);
    if (p) { haptic(30); stopScan(); return gotLinkPayload(p); }
    if (text) $("joinErr").textContent = "That's not a NandNest code. Scan the one on your other device.";
    scanLoop = setTimeout(step, 200);
  };
  step();
}
function gotLinkPayload(p) {
  gotLink = p; $("joinDlg").close();
  $("linkPwForm").reset(); $("linkPwErr").textContent = ""; $("linkPwDlg").showModal();
}
$("joinBtn").onclick = $("skJoinBtn").onclick = () => { relinking = false; $("joinDlg").showModal(); startScan(); };
$("joinCancel").onclick = () => $("joinDlg").close();
$("joinDlg").addEventListener("close", stopScan);
$("typeCodeBtn").onclick = () => showCodeEntry();
$("codeIn").addEventListener("input", () => { const c = $("codeIn").value.toUpperCase().replace(/[^0-9A-Z]/g, "").slice(0, 6 + CODE_EXTRA); $("codeIn").value = showCode(c); });
$("codeForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const code = $("codeIn").value.replace(/[^0-9A-Z]/gi, "").toUpperCase();
  if (code.length !== 6 && code.length !== 6 + CODE_EXTRA) return $("joinErr").textContent = "The code has 6 letters and numbers, like 7Q2-K9X. With the second lock on it has 16.";
  $("joinErr").textContent = "Checking…"; $("codeGo").disabled = true;
  try {
    let payload = await nest.pairTake(code.slice(0, 6));
    if (payload && payload.startsWith("NN3c.")) {
      if (code.length === 6) return $("joinErr").textContent = "That's only the first part. This vault has the second lock on: make a new code and type all 16 letters and numbers.";
      payload = await openWithCode(code.slice(6), payload);
    }
    const p = payload && parseLinkPayload(payload);
    if (!p) return $("joinErr").textContent = "That code didn't work. It may have expired: make a new one on your other device.";
    gotLinkPayload(p);
  } catch (err) {
    $("joinErr").textContent = err.message === "offline" ? "Couldn't connect. Check your internet connection." : "Something went wrong (" + err.message + ").";
  } finally { $("codeGo").disabled = false; }
});
$("linkPwCancel").onclick = () => { gotLink = null; $("linkPwDlg").close(); };
$("linkPwForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pw = $("linkPw").value; $("linkPwErr").textContent = "Unlocking…"; $("linkPwGo").disabled = true;
  try {
    let sync;
    try { sync = await openLinkPayload(pw, gotLink); }
    catch (err) { return $("linkPwErr").textContent = err.message === "expired" ? "This code has expired. Make a new one on your other device." : "That vault password didn't work."; }
    $("linkPwErr").textContent = "Getting your logins…";
    let remote;
    try { remote = (await syncAdapter(sync).read())?.blob; }
    catch (err) { return $("linkPwErr").textContent = err.message === "offline" ? "Couldn't connect. Check your internet connection." : "Couldn't get your vault (" + err.message + ")."; }
    if (!remote || remote.app !== "myvault") return $("linkPwErr").textContent = "No synced vault found yet. On your other device, tap Sync now, then try again.";
    if (gotLink.sk) await skStore.put(await secondKeyFrom(b64.from(gotLink.sk)));
    let s; try { s = await decryptVault(pw, remote); } catch { return $("linkPwErr").textContent = "That vault password didn't open the synced vault. If you changed it recently, use the new one."; }
    if (relinking && session) {
      if (!s.data.devices?.[deviceId()]) return $("linkPwErr").textContent = "That code is for a different vault. Use one from a device that shares this vault.";
      try { await adoptKey(s); } catch { return $("linkPwErr").textContent = "The synced copy is older than the one on this device, so NandNest didn't use it."; }
      relinking = false; gotLink = null; $("linkPw").value = ""; $("linkPwDlg").close(); toast("Linked again\nBoth devices stay in sync"); haptic(30); return;
    }
    if (store.get() && !(await confirmBox("Replace this device's vault?", "This device already has a vault. It will be replaced by your synced vault.", "Replace"))) return;
    await store.set(remote);
    session = s; if (!Array.isArray(session.data.entries)) session.data.entries = [];
    pendingJoin = sync; gotLink = null; $("linkPw").value = "";
    $("linkPwDlg").close();
    await openVault();
    $("linkedText").textContent = `${countOf(session.data.entries)} synced. Both devices stay in sync from now on.`;
    $("linkedDlg").showModal(); haptic(30);
  } finally { $("linkPwGo").disabled = false; }
});
$("linkedDone").onclick = () => $("linkedDlg").close();

// Advanced: join with a GitHub sync code.
$("ghJoinBtn").onclick = () => { $("joinDlg").close(); $("ghJoinForm").reset(); $("ghJoinErr").textContent = ""; $("ghJoinDlg").showModal(); };
$("ghJoinCancel").onclick = () => $("ghJoinDlg").close();
$("ghJoinForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const token = $("joinToken").value.trim(); $("ghJoinErr").textContent = "Looking for your vault…"; $("joinGo").disabled = true;
  try {
    const gistId = await gist.find(token);
    const blob = gistId && await gist.read(token, gistId);
    if (!blob || blob.app !== "myvault") { $("ghJoinErr").textContent = "No synced vault found for this code. Turn on sync on your other device first."; return; }
    await store.set(blob);
    $("ghJoinDlg").close(); lock(); pendingJoin = { token, gistId };
    toast("Found it. Unlock with your vault password.");
  } catch (err) {
    $("ghJoinErr").textContent = err.message === "auth" ? "GitHub didn't accept that code." :
      err.message === "offline" ? "Couldn't reach GitHub. Check your internet connection." : "Something went wrong (" + err.message + ").";
  } finally { $("joinGo").disabled = false; }
});
// Opened from a phone camera app: https://…/nandnest/#link=NN1.…
{ const p = parseLinkPayload(location.hash); if (p && location.hash.includes("link=")) { history.replaceState(null, "", location.pathname + location.search); setTimeout(() => gotLinkPayload(p), 600); } }
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible" && !session) checkLost(); if (document.visibilityState === "visible" && session) refreshFromDevice().then(() => syncNow()); });
window.addEventListener("online", () => { if (session) syncNow(); });

// ---------- install / offline ----------
if (!IS_ANDROID && "serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost")) {
  navigator.serviceWorker.register("sw.js").catch(() => {});
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
}

// ---------- passkey questions ----------
// The extension opens this page in its own small window, and Android opens it on top of the app, with one waiting request.
// Websites can't reach either, so what's shown here is really NandNest and really the site that is asking.
let pkAsk = null, pkBusy = false;
const pkWho = () => pkAsk.appName ? `${pkAsk.appName} (${pkAsk.rpId})` : (pkAsk.host || pkAsk.rpId).replace(/^www\./, "");
function pkArm(btn) { btn.disabled = true; setTimeout(() => { btn.disabled = pkBusy; }, 700); } // so a click meant for the page behind doesn't count
function pkPaintLocked() {
  $("pkBanner").textContent = pkAsk.kind === "create" ? `${pkWho()} wants to save a passkey. Unlock NandNest to continue.` : `Unlock NandNest to sign in to ${pkWho()} with your passkey.`;
  $("pkBanner").classList.remove("hidden"); $("unlockLine").classList.add("hidden");
  for (const b of [$("pkOther"), $("pkOtherLocked")]) { b.textContent = IS_ANDROID ? "Cancel" : "Use another way"; b.onclick = () => pkAnswer({ native: true }); }
  $("pkOtherLocked").classList.remove("hidden");
}
function pkShow() {
  const make = pkAsk.kind === "create", found = make ? [] : pkMatches(session.data, pkAsk).filter(m => !pkAsk.only || m.k.id === pkAsk.only).sort((a, b) => recent(b.x) - recent(a.x));
  $("pkErr").textContent = ""; $("pkList").replaceChildren(); $("pkGo").classList.remove("hidden");
  const row = (name, sub, onclick) => {
    const el = document.createElement(onclick ? "button" : "div"); el.className = "binrow"; if (onclick) { el.type = "button"; el.onclick = onclick; pkArm(el); }
    const t = document.createElement("div"); t.className = "bintxt"; const b = document.createElement("b"); b.textContent = name; const sm = document.createElement("small"); sm.textContent = sub; t.append(b, sm);
    el.append(letterIcon({ site: siteNameFor(pkAsk.rpId) }), t); $("pkList").append(el);
  };
  if (make && pkExists(session.data, pkAsk)) {
    $("pkTitle").textContent = "Already saved"; $("pkText").textContent = `NandNest already has a passkey for your ${pkWho()} account, so you're all set.`;
    $("pkGo").textContent = "OK"; $("pkGo").onclick = () => pkAnswer({ error: "InvalidStateError" });
  } else if (make) {
    $("pkTitle").textContent = "Save a passkey?"; $("pkText").textContent = `Next time you can sign in to ${pkWho()} without a password. The passkey stays locked in your vault${syncIsOn(session.data) ? " and syncs to your other devices" : ""}.`;
    row(pkAsk.name || pkAsk.display || "Your account", pkAsk.rpId);
    $("pkGo").textContent = "Save passkey"; $("pkGo").onclick = () => pkDo(async () => {
      const r = await pkCreate(session.data, pkAsk); await saveLocal(); return r.response; // saved first, so the site never knows a passkey you don't have
    });
  } else if (!found.length) {
    $("pkTitle").textContent = "No passkey here"; $("pkText").textContent = `NandNest has no passkey for ${pkWho()}.`; $("pkGo").classList.add("hidden");
  } else {
    $("pkTitle").textContent = "Sign in with your passkey"; $("pkText").textContent = found.length > 1 ? `Choose an account for ${pkWho()}.` : `You're signing in to ${pkWho()}.`;
    const go = (m) => pkDo(async () => { const res = await pkSign(session.data, m.k, pkAsk); m.x.used = new Date().toISOString(); saveLocal(); return res; });
    for (const m of found) row(m.k.name || m.k.display || m.x.user || "Your account", pkAsk.rpId, found.length > 1 ? () => go(m) : null);
    $("pkGo").classList.toggle("hidden", found.length > 1); $("pkGo").textContent = "Sign in"; $("pkGo").onclick = () => go(found[0]);
  }
  if (IS_ANDROID && found.length === 1 && pkAsk.only) return $("pkGo").onclick(); // you just picked this account in Android's own list
  show("pkView"); pkArm($("pkGo")); bumpLock(); haptic(15);
}
async function pkDo(fn) {
  if (pkBusy) return; pkBusy = true; $("pkGo").disabled = true;
  try { await pkAnswer({ response: await fn() }); } catch { $("pkErr").textContent = "Something went wrong. Please try again."; }
  finally { pkBusy = false; $("pkGo").disabled = false; }
}
async function pkAnswer(result) {
  if (IS_ANDROID) {
    if (result.response && pkAsk.kind === "create") { await pkNote(); await Promise.race([syncNow(), new Promise(r => setTimeout(r, 4000))]); } // to your other devices, before this screen closes
    return NandNestAndroid.passkeyAnswer(JSON.stringify(result));
  }
  await chrome.storage.session.remove("khPasskey"); // answered: closing the window no longer means "cancelled"
  if (result.response) { await pkNote(); chrome.runtime.sendMessage({ type: "syncSoon" }).catch(() => {}); }
  try { await chrome.tabs.sendMessage(pkAsk.tab, { type: "pkResult", id: pkAsk.id, result }, { documentId: pkAsk.doc }); } catch {}
  window.close();
}
// Remember (as a plain yes) that there are passkeys, so a locked NandNest knows whether a sign-in could be for it.
async function pkNote() {
  const has = session.data.entries.some(x => x.passkeys?.length);
  if (IS_ANDROID) return NandNestAndroid.hasPasskeys(has);
  if (has) await chrome.storage.local.set({ khHasPasskeys: true }); else await chrome.storage.local.remove("khHasPasskeys");
}

// ---------- Chrome extension bridge ----------
// Unlocking in the popup hands the key to the background worker (memory only) so it can fill and save
// logins on websites. It forgets the key when you press Lock, after 15 minutes idle, or when Chrome closes.
let currentHost = "", currentProto = "", currentTabId = null;
async function extPublish() {
  const raw = RAW.get(session.key); if (!raw) return;
  await chrome.storage.session.set({ khSession: { raw: b64.to(raw), salt: b64.to(session.salt), iter: session.iter } });
  chrome.runtime.sendMessage({ type: "activity" }).catch(() => {});
}
async function extOpened() {
  await extPublish(); await pkNote();
  const p = (await chrome.storage.session.get("khPending")).khPending || [];
  if (p.length) {
    const done = p.map(item => applySave(session.data, item)).filter(r => r !== "same").length;
    await chrome.storage.session.remove("khPending");
    if (done) { await saveLocal(); scheduleSync(); toast(`Saved ${done} login${done > 1 ? "s" : ""} from websites`); }
  }
}
async function extFill(x) {
  const kind = matchKind(x, currentHost, currentProto);
  if (kind === "name") { // no web address saved: check with the person once, then remember it
    if (!(await confirmBox("Is this the real site?", `This login has no web address yet. You're on ${currentHost}. Only continue if that's really ${x.site}'s site. NandNest will remember it.`, "Yes, fill it"))) return;
    x.url = (currentProto === "http:" ? "http://" : "https://") + currentHost; x.updated = new Date().toISOString(); await persist();
  } else if (kind === "insecure" && !(await confirmBox("This page isn't secure", `${currentHost} is open without the secure padlock (http), so others on the same Wi-Fi could read your password.`, "Fill anyway"))) return;
  try {
    await chrome.tabs.sendMessage(currentTabId, { type: "doFill", user: x.user, pw: x.pw, host: currentHost, proto: currentProto }, { frameId: 0 });
    window.close();
  } catch { toast("Couldn't fill this page. Reload it and try again."); }
}
async function extStart() {
  const pkId = new URLSearchParams(location.search).get("passkey");
  if (pkId) {
    const q = (await chrome.storage.session.get("khPasskey")).khPasskey;
    if (!q || q.id !== pkId) return window.close(); // no longer waiting
    pkAsk = q; document.body.classList.add("pkwin"); pkPaintLocked();
  }
  document.body.classList.toggle("popup", IN_POPUP);
  document.querySelector('[data-panel="bioSection"]').classList.add("hidden"); // passkeys for extensions: not yet
  if (IN_POPUP) {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab && /^https?:/.test(tab.url || "")) { currentHost = hostOf(tab.url); currentProto = new URL(tab.url).protocol; currentTabId = tab.id; }
  } else $("openTabBtn").classList.add("hidden");
  // Background saved a login while this page is open: reload it.
  chrome.storage.onChanged.addListener(async (changes, area) => {
    if (area !== "local" || !changes[STORE_KEY]) return;
    store.cache = changes[STORE_KEY].newValue || null;
    await refreshFromDevice();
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
  androidPublish(); await pkNote();
  if (pkAsk) return;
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
window.khAndroidBackupDone = (ok) => { if (ok) { markBackedUp(); toast("Backup saved (encrypted)"); } else toast("The backup wasn't saved. Try again."); };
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
  const pk = NandNestAndroid.passkeysState(); // "" before Android 14, else "on" or "off"
  $("pkSetup").classList.toggle("hidden", !pk);
  $("pkSetupInfo").textContent = pk === "on" ? "On. When an app or website offers a passkey, you can save it in NandNest and sign in with it."
    : "Sign in without a password. Turn this on, then pick NandNest in the list Android shows, so NandNest can save your passkeys.";
  $("pkSetupBtn").textContent = pk === "on" ? "Passkey settings" : "Turn on passkeys";
}
window.khAndroidResume = () => { if (IS_ANDROID) { androidAutofillRefresh(); refreshFromDevice(); } };
async function androidStart() {
  document.querySelector('[data-panel="afSection"]').classList.remove("hidden");
  $("afBtn").onclick = () => NandNestAndroid.enableAutofill();
  $("pkSetupBtn").onclick = () => NandNestAndroid.enablePasskeys();
  try { const q = JSON.parse(NandNestAndroid.passkeyAsk() || "null"); if (q) {
    const req = pkRequest(q.kind, q.options, q.host, true); // Android and NandNest's own code already checked who is asking
    if (!req) return NandNestAndroid.passkeyAnswer(JSON.stringify({ error: "NotSupportedError" }));
    pkAsk = { ...req, host: q.host, origin: q.origin, clientDataHash: q.clientDataHash, appName: q.appName, only: q.only }; pkPaintLocked();
  } } catch { return NandNestAndroid.passkeyAnswer(JSON.stringify({ error: "NotAllowedError" })); }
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
  // Another website is showing NandNest inside itself, which could trick you into clicking things. Don't open there.
  if (!IS_EXT && !IS_ANDROID && window.top !== window.self && !window.NN_PREVIEW) {
    document.body.innerHTML = '<div class="wrap"><div class="card">For your safety, NandNest only opens in its own tab. <a href="https://nandybtw.github.io/nandnest/" target="_blank" rel="noopener">Open NandNest</a></div></div>';
    return;
  }
  await store.init();
  iconButton($("menuBtn"), "more", "Menu"); paintThemeBtn(); buildMenu();
  if (IS_EXT) { $("openTabBtn").onclick = openFullPage; await extStart(); }
  else if (IS_ANDROID) { $("openTabBtn").classList.add("hidden"); await androidStart(); }
  else { $("openTabBtn").classList.add("hidden"); lock(); }
  $("lostNote").classList.toggle("hidden", !localStorage.getItem(LOST_NOTE_KEY));
  checkLost();
})();

// Exposed for the automated tests only.
window.__vaultTest = { entryMatchesHost, baseDomain, applySave, healthReport: () => healthReport(), sha1Hex, deriveKey, encryptVault, decryptVault, generatePassword, mergeData, totpAt, csvToEntries, parseCSV };

// Frosted-glass header once the list scrolls under it.
(() => { const t = document.querySelector("#vaultView .top"); if (!t) return;
  const f = () => t.classList.toggle("glassy", window.scrollY > 8);
  window.addEventListener("scroll", f, { passive: true }); f(); })();

// ---------- smooth dialogs, tap outside to close, phone back button ----------
(() => {
  const reduce = () => window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  const P = HTMLDialogElement.prototype, nativeClose = P.close, nativeShow = P.showModal;
  P.close = function (v) {
    if (!this.open || reduce()) return nativeClose.call(this, v);
    if (this._closing) return;
    this._closing = setTimeout(() => { this._closing = null; this.classList.remove("closing"); nativeClose.call(this, v); }, 190);
    this.classList.add("closing");
  };
  P.showModal = function () {
    if (this._closing) { clearTimeout(this._closing); this._closing = null; this.classList.remove("closing"); if (this.open) return; }
    return nativeShow.call(this);
  };
  // Tap the dimmed area outside these sheets to close them (not forms, where a stray tap could lose typing).
  for (const id of ["menuDlg", "genDlg", "healthDlg"]) {
    const d = $(id); let downOutside = false;
    d.addEventListener("pointerdown", e => { downOutside = e.target === d; });
    d.addEventListener("click", e => { if (e.target === d && downOutside) d.close(); downOutside = false; });
  }
  // Which menu page is showing (null = the main list).
  const menuPanel = () => { const p = [...document.querySelectorAll(".mpanel")].find(x => !x.classList.contains("hidden")); return p ? p.id : null; };
  // A sheet opened from a menu option remembers that page, so Back returns to it.
  let fromMenu = null;
  $("menuDlg").addEventListener("click", e => { if (e.target.closest("button") && e.target !== $("menuDlg")) fromMenu = { panel: menuPanel(), t: Date.now() }; }, true);
  const show2 = P.showModal;
  P.showModal = function () {
    if (this.id !== "menuDlg") { this._fromMenu = fromMenu && Date.now() - fromMenu.t < 1500 ? fromMenu : null; fromMenu = null; }
    const r = show2.call(this); guard(); return r;
  };
  // Phone back button: step back inside the menu, return to the menu from a sheet opened there,
  // then close the top sheet; only leave the app when nothing is open.
  const step = () => {
    if (window.endTour) { window.endTour(); return true; }
    const open = [...document.querySelectorAll("dialog[open]")].filter(d => !d._closing);
    if (!open.length) return false;
    const top = open[open.length - 1];
    if (top.id === "kitDlg") return true; // must confirm the recovery key was saved
    if (top.id === "menuDlg" && menuPanel()) { menuUp(); return true; }
    if (top.id !== "menuDlg" && top.id !== "confirmDlg" && window.nandnestTryClose) { window.nandnestTryClose(top); return true; }
    const back = top._fromMenu; top._fromMenu = null; top.close();
    if (back && top.id !== "menuDlg") openMenu(back.panel);
    return true;
  };
  window.nandnestBack = step;
  // In a browser (and the preview) Back walks history, so keep one extra history step while a sheet is open.
  const useHistory = !IS_ANDROID && history.pushState;
  let guarded = false, ignorePop = false;
  const anyOpen = () => [...document.querySelectorAll("dialog[open]")].some(d => !d._closing);
  function guard() {
    if (!useHistory || guarded) return;
    if (ignorePop) return void setTimeout(() => { if (anyOpen()) guard(); }, 50); // the last step back is still on its way
    try { history.pushState({ nnSheet: 1 }, ""); guarded = true; } catch {}
  }
  if (useHistory) {
    addEventListener("popstate", () => {
      if (ignorePop) { ignorePop = false; return; }
      if (!guarded) return;
      guarded = false; step();
      setTimeout(() => { if (anyOpen()) guard(); }, 230);
    });
    // Closed some other way (X, tap outside, swipe down)? Drop the extra history step so Back isn't "dead" once.
    const nc = P.close;
    P.close = function (v) { const r = nc.call(this, v);
      setTimeout(() => { if (guarded && !anyOpen()) { guarded = false; ignorePop = true; try { history.back(); } catch { ignorePop = false; } } }, 230);
      return r; };
  }
  // Android Chrome (and Esc on computers) closes the top sheet by itself on Back. Route that through the
  // same steps, so Back from a menu option returns to the menu instead of closing everything.
  const pc = P.close; P.close = function (v) { this._byCode = true; return pc.call(this, v); };
  document.querySelectorAll("dialog").forEach(d => {
    d.addEventListener("cancel", e => { e.preventDefault(); step(); });
    d.addEventListener("close", () => {
      const byCode = d._byCode; d._byCode = false;
      if (byCode) return;
      // Closed by the browser without asking us: still go back to the menu page it came from.
      const back = d._fromMenu; d._fromMenu = null;
      if (back && d.id !== "menuDlg") openMenu(back.panel);
      else if (d.id === "kitDlg") d.showModal();
      if (useHistory) setTimeout(() => { if (guarded && !anyOpen()) { guarded = false; ignorePop = true; try { history.back(); } catch { ignorePop = false; } } }, 230);
    });
  });
  // Pull a sheet down to close it (phones), from its top when it isn't scrolled.
  document.querySelectorAll("dialog").forEach(d => {
    if (d.id === "kitDlg") return;
    let y0 = 0, x0 = 0, dy = 0, on = false, live = false;
    d.addEventListener("touchstart", e => {
      if (innerWidth > 600 || e.touches.length !== 1 || e.target.closest("input, textarea, select, canvas")) { on = false; return; }
      on = d.scrollTop <= 0; live = false; dy = 0; y0 = e.touches[0].clientY; x0 = e.touches[0].clientX;
    }, { passive: true });
    d.addEventListener("touchmove", e => {
      if (!on) return;
      const my = e.touches[0].clientY - y0, mx = e.touches[0].clientX - x0;
      if (!live) { if (my > 8 && my > Math.abs(mx) && d.scrollTop <= 0) { live = true; d.classList.add("pulling"); } else if (Math.abs(my) > 8 || Math.abs(mx) > 8) { on = false; return; } }
      if (!live) return;
      e.preventDefault(); dy = Math.max(0, my); d.style.transform = `translateY(${dy}px)`;
    }, { passive: false });
    const end = () => {
      if (!on) return; on = false; if (!live) return; live = false; d.classList.remove("pulling");
      if (dy > Math.min(140, d.offsetHeight * .28) && window.isDirtySheet && window.isDirtySheet(d)) {
        d.style.transition = "transform .3s cubic-bezier(.34,1.45,.64,1)"; d.style.transform = ""; setTimeout(() => d.style.transition = "", 320);
        window.nandnestTryClose(d);
      } else if (dy > Math.min(140, d.offsetHeight * .28)) {
        haptic(8); d.style.transition = "transform .18s ease-in"; d.style.transform = `translateY(${d.offsetHeight}px)`;
        setTimeout(() => { d.classList.add("noanim"); d.close(); setTimeout(() => { d.style.transition = ""; d.style.transform = ""; d.classList.remove("noanim"); }, 240); }, 180);
      } else { d.style.transition = "transform .3s cubic-bezier(.34,1.45,.64,1)"; d.style.transform = ""; setTimeout(() => d.style.transition = "", 320); }
    };
    d.addEventListener("touchend", end); d.addEventListener("touchcancel", end);
  });
})();

// ---------- swipe a login: right = copy password, left = edit ----------
function swipeable(el, x) {
  const wrap = document.createElement("div"); wrap.className = "swipe";
  const main = mainSecret(x);
  const right = document.createElement("div"); right.className = "swbg swcopy"; right.innerHTML = ICON.key + "<span></span>"; right.lastChild.textContent = "Copy " + main.what;
  const left = document.createElement("div"); left.className = "swbg swedit"; left.innerHTML = "<span>Edit</span>" + ICON.edit;
  if (!main.value) right.style.visibility = "hidden";
  wrap.append(right, left, el);
  let sx = 0, sy = 0, dx = 0, mode = null, id = null, buzzed = false; const T = 84;
  el.addEventListener("pointerdown", e => { if (e.button) return; sx = e.clientX; sy = e.clientY; dx = 0; mode = null; id = e.pointerId; buzzed = false; });
  el.addEventListener("pointermove", e => {
    if (id !== e.pointerId) return;
    const mx = e.clientX - sx, my = e.clientY - sy;
    if (!mode) { if (Math.abs(mx) > 10 && Math.abs(mx) > Math.abs(my) * 1.3) { mode = "swipe"; el.setPointerCapture(id); el.classList.add("dragging"); } else if (Math.abs(my) > 10) { mode = "scroll"; } }
    if (mode !== "swipe") return;
    dx = mx; if (dx > 0 && !main.value) dx = 0;
    const d = Math.abs(dx) > T ? Math.sign(dx) * (T + (Math.abs(dx) - T) * .35) : dx;
    el.style.transform = `translateX(${d}px)`;
    wrap.classList.toggle("toright", dx > 0); wrap.classList.toggle("armed", Math.abs(dx) > T);
    if (Math.abs(dx) > T && !buzzed) { haptic(10); buzzed = true; } if (Math.abs(dx) <= T) buzzed = false;
  });
  const end = e => {
    if (id !== e.pointerId) return; id = null;
    if (mode === "swipe") {
      el.classList.remove("dragging"); el.style.transform = ""; wrap.classList.remove("armed");
      const click = ev => { ev.stopPropagation(); ev.preventDefault(); }; el.addEventListener("click", click, { capture: true, once: true }); setTimeout(() => el.removeEventListener("click", click, true), 300);
      if (dx > T && main.value) { markUsed(x); copy(main.value, main.msg(), true); }
      else if (dx < -T) setTimeout(() => openEditor(x.id), 120);
    }
    mode = null;
  };
  el.addEventListener("pointerup", end); el.addEventListener("pointercancel", end);
  // Long-press (touch) or right-click (mouse) a login to delete it.
  let lp = null;
  const lpStop = () => { clearTimeout(lp); lp = null; el.classList.remove("pressing"); };
  el.addEventListener("pointerdown", e => {
    if (e.pointerType === "mouse" || e.button) return;
    lpStop(); el.classList.add("pressing");
    lp = setTimeout(() => { lp = null; el.classList.remove("pressing"); if (mode) return; mode = "press"; const click = ev => { ev.stopPropagation(); ev.preventDefault(); }; el.addEventListener("click", click, { capture: true, once: true }); setTimeout(() => el.removeEventListener("click", click, true), 600); askDelete(x.id); }, 550);
  });
  el.addEventListener("pointermove", e => { if (lp && (Math.abs(e.clientX - sx) > 8 || Math.abs(e.clientY - sy) > 8)) lpStop(); });
  ["pointerup", "pointercancel", "pointerleave"].forEach(ev => el.addEventListener(ev, lpStop));
  el.addEventListener("contextmenu", e => { e.preventDefault(); if (mode === "swipe") return; lpStop(); if (e.pointerType !== "touch" && !(e.sourceCapabilities && e.sourceCapabilities.firesTouchEvents)) askDelete(x.id); });
  return wrap;
}

// ---------- secret: hold the header logo for 1.5 seconds for a little stats surprise ----------
const NEST_LINES = [
  "Look at you, holding on longer than most relationships.",
  "Secret unlocked. Tell no one. Okay, tell one friend.",
  "Your nest is cosier than your DMs.",
  "Patience pays. So does a strong password.",
  "Only the curious find this. You're one of them.",
];
(() => {
  const img = document.querySelector("#vaultView .top h1 .mini"); if (!img) return;
  const wrap = document.createElement("span"); wrap.className = "logohold"; img.replaceWith(wrap); wrap.appendChild(img);
  img.draggable = false; wrap.addEventListener("contextmenu", e => e.preventDefault());
  const h1 = wrap.closest("h1"); h1.classList.add("holdable"); h1.addEventListener("contextmenu", e => e.preventDefault());
  // For people who found the nest, the logo now and then flips to a Nest Defender face ("▶ Nest Defender"); tap it to play.
  const face = document.createElement("span"); face.className = "gameface"; face.setAttribute("aria-hidden", "true");
  face.innerHTML = '<svg viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#800404"/><g fill="#fbf3ea"><circle cx="12" cy="12" r="1.3"/><circle cx="52" cy="9" r="1"/><circle cx="50" cy="26" r="1.2"/><circle cx="9" cy="30" r="1"/></g>'
    + '<path d="M26 51 L32 61 L38 51Z" fill="#f3d27a"/><path d="M29 51 L32 57 L35 51Z" fill="#ff8c3c"/>'
    + '<g fill="#f3d27a" stroke="#a8801f" stroke-width=".8"><ellipse cx="22.5" cy="32" rx="4.6" ry="6"/><ellipse cx="41.5" cy="32" rx="4.6" ry="6"/><ellipse cx="32" cy="30" rx="4.8" ry="6.3"/></g>'
    + '<path d="M9 34 Q32 66 55 34Z" fill="#a8141c" stroke="#d4af37" stroke-width="2.6" stroke-linejoin="round"/><path d="M16 40 Q32 54 48 40" fill="none" stroke="#f3d27a" stroke-width="1.4" opacity=".7"/>'
    + '<path d="M28.5 15 V12.5 a3.5 3.5 0 0 1 7 0 V15" fill="none" stroke="#d4af37" stroke-width="2.2"/><rect x="26.5" y="14.5" width="11" height="8.5" rx="2" fill="#d4af37"/><circle cx="32" cy="18.5" r="1.5" fill="#5c0a0d"/>'
    + '<rect x="30.8" y="2.5" width="2.4" height="6" rx="1.2" fill="#ffe9a8"/></svg>';
  wrap.appendChild(face);
  const word = [...h1.childNodes].find(n => n.nodeType === 3 && n.textContent.trim());
  const words = document.createElement("span"); words.className = "brandwords";
  words.innerHTML = '<span class="bw-a">NandNest</span><span class="bw-b">▶ Nest Defender</span>'; word?.replaceWith(words);
  let flipT = 0;
  const flipping = () => h1.classList.contains("gameflip");
  function flipCycle(ms = 30000) {
    clearTimeout(flipT);
    flipT = setTimeout(() => {
      if (!session) return;
      if (!nestFound()) return flipCycle();
      if ($("vaultView").classList.contains("hidden") || document.querySelector("dialog[open], .tour, .nestbubble") || window.scrollY > 40 || wrap.classList.contains("holding")) return flipCycle(4000);
      h1.classList.add("gameflip"); setTimeout(() => { h1.classList.remove("gameflip"); flipCycle(); }, 4500);
    }, ms);
  }
  window.startGameFlip = () => flipCycle(6000);
  const HOLD = 1500; let t = null, downAt = 0;
  const cancel = () => { clearTimeout(t); t = null; wrap.classList.remove("holding"); };
  h1.addEventListener("pointerdown", e => {
    if (e.button > 0) return; downAt = Date.now(); if (flipping()) return; cancel(); hideNestBubble(); sfx.wake(); void wrap.offsetWidth; wrap.classList.add("holding"); haptic(6);
    t = setTimeout(() => { cancel(); haptic(40); openNest(); }, HOLD);
  });
  h1.addEventListener("pointerup", () => { if (flipping() && Date.now() - downAt < 600) { h1.classList.remove("gameflip"); haptic(15); sfx.wake(); playGame(false); } });
  ["pointerup", "pointerleave", "pointercancel"].forEach(ev => h1.addEventListener(ev, cancel));
})();
// A comic bubble now and then, so people discover the secret: once a day. Before the nest is found it hints (without
// giving it away); after, it invites them to play. The very first save plays a little mystery: a strange sound, the
// logo wobbles, then "Did you hear that?". It happens once, and never after the nest is found.
const NEST_BUBBLES = ["Hold on... did you hear something in the nest? 🪺", "Psst... the nest opens for those who wait 🔒", "Something's hiding in here... 👀", "Some secrets need a little patience 🥚", "Tap-tap people never find it. Be patient 😌"];
const GAME_BUBBLES = ["Bored? Let's play Nest Defender 🎮", "Bored? The Nest Village needs a hero. Nest Defender? 🚀", "Bored? Weak passwords won't blast themselves 🎮"];
let bubbleTimer = null, mysteryTimers = [];
const nestFound = () => { try { return !!localStorage.getItem("nandnest.nestfound"); } catch { return true; } };
function hideNestBubble() { const b = document.querySelector(".nestbubble"); if (b) { b.classList.add("out"); setTimeout(() => b.remove(), 250); } document.querySelector(".logohold")?.classList.remove("wiggle", "shiver"); }
const bubbleBlocked = () => !session || $("vaultView").classList.contains("hidden") || document.querySelector("dialog[open], .tour, .nestbubble") || window.scrollY > 40;
function showNestBubble(text, onTap, ms = 6500) {
  const h1 = document.querySelector("#vaultView .top h1"), b = document.createElement("div");
  b.className = "nestbubble"; b.textContent = text; b.onclick = (e) => { e.stopPropagation(); hideNestBubble(); onTap?.(); };
  h1.appendChild(b); setTimeout(() => { if (b.isConnected) hideNestBubble(); }, ms);
}
function wobbleLogo(cls = "wiggle") { const l = document.querySelector(".logohold"); if (!l) return; l.classList.remove("wiggle", "shiver"); void l.offsetWidth; l.classList.add(cls); }
function scheduleNestBubble() {
  clearTimeout(bubbleTimer);
  try { if (localStorage.getItem("nandnest.bubble") === new Date().toDateString()) return; } catch { return; }
  bubbleTimer = setTimeout(() => {
    if (bubbleBlocked()) return scheduleNestBubble();
    try { localStorage.setItem("nandnest.bubble", new Date().toDateString()); } catch {}
    if (nestFound()) return showNestBubble(pick(GAME_BUBBLES), () => playGame(false));
    showNestBubble(pick(NEST_BUBBLES)); wobbleLogo(); haptic(8);
  }, window.NN_BUBBLE_MS || 15000);
}
function nestMystery() {
  try { if (nestFound() || localStorage.getItem("nandnest.mystery")) return; } catch { return; }
  sfx.wake(); // the Save tap counts as a user gesture, so the sound is allowed to play later
  mysteryTimers.forEach(clearTimeout); clearTimeout(bubbleTimer);
  const at = (ms, fn) => mysteryTimers.push(setTimeout(fn, ms));
  const run = () => {
    if (bubbleBlocked()) return at(2000, run); // wait until the list is back on screen
    try { localStorage.setItem("nandnest.mystery", "1"); localStorage.setItem("nandnest.bubble", new Date().toDateString()); } catch {}
    sfx.mystery();
    at(2000, () => { wobbleLogo("shiver"); haptic([25, 60, 25]); });
    at(3200, () => { if (!document.querySelector("dialog[open]")) showNestBubble("Did you hear that? 👀", null, 9000); });
    at(14000, () => { if (!nestFound() && !document.querySelector("dialog[open]")) { wobbleLogo("shiver"); haptic(15); } });
  };
  at(3000, run);
}
function openNest() {
  if (!session) return;
  let first = false; try { first = !localStorage.getItem("nandnest.nestfound"); localStorage.setItem("nandnest.nestfound", "1"); } catch {}
  const es = session.data.entries, h = healthReport(), now = Date.now();
  const since = Math.min(now, ...es.map(x => Date.parse(x.created || "") || now));
  const days = Math.max(1, Math.ceil((now - since) / 864e5));
  const stats = [
    [es.length, countOf(es).replace(/^\d+ /, "") + " saved"],
    [h.total ? h.score + "/100" : "–", "health score"],
    [es.filter(x => x.fav).length, "favourites"],
    [days, days === 1 ? "day in the nest" : "days in the nest"],
  ];
  $("nestStats").replaceChildren(...stats.map(([n, l]) => { const d = document.createElement("div"), b = document.createElement("b"), sp = document.createElement("span"); b.textContent = n; sp.textContent = l; d.append(b, sp); return d; }));
  $("nestLine").textContent = pick(NEST_LINES, $("nestLine").textContent);
  $("nestTitle").textContent = first ? "Congratulations! 🎉" : "Welcome back to the nest 🪺";
  $("nestSub").textContent = first ? "You found the secret nest. Here's your prize 👇" : "Your secret arcade is open.";
  if (first) sfx.cheer();
  const pop = document.querySelector(".nestpop"); pop.classList.remove("go"); void pop.offsetWidth; pop.classList.add("go");
  $("nestDlg").showModal();
}
$("nestDone").onclick = () => $("nestDlg").close();

// ---------- secret mini game: Nest Defender (an original 90s-style arcade shooter) ----------
// The base at the bottom is the Nest Village, where your privacy lives. The nest is the ship that defends it: golden eggs on
// board, a padlock for a cannon. Anything that gets past the ship damages the base. Lose all hearts or the
// base and it's over. Pickups: key = double shooter, NandNest logo = a heart and a base repair, shield =
// ship and base protected for a while, every
// destroyed enemy sends a spark of energy to the laser bar.
const GAME_OVER_LINES = [
  "The village needs you back. Rematch?",
  "The weak passwords won this round. Run it back?",
  "Even \"password123\" beat you. Ouch. 😅",
  "Hackers 1, Nest 0. One more go?",
  "Omelette du fromage. Try again?",
];
const GAME_BEST_KEY = "nandnest.defbest";
const BEST_LINES = ["Legend behaviour. Your passwords salute you.", "Top gun of the nest. 🛸", "The nest is proud. So are we.", "Certified hacker-blaster.", "Okay show-off, we see you. 😎"];
// Four waves, each a different threat, then the boss that sent them. hp = hits to destroy.
const WAVES = [
  { name: "Lazy Locks", line: "Weak passwords. They open for anyone!", kind: "pw", hp: 2, rocks: [["123456", "Classic. Destroyed."], ["password", "Seriously? 💥"], ["qwerty", "Keyboard smash, smashed."], ["000000", "Zero chance."], ["abc123", "Back to school. 📚"], ["letmein", "Nope. Denied. 🚫"], ["iloveyou", "Love hurts. 💥"], ["myex2019", "Ex blocked. 💔"], ["crush4ever", "Crush crushed. 💘"], ["biryani1", "Biryani deserved better. 🍛"], ["chai4life", "Chai spilled. ☕"], ["dhoni07", "Helicopter shot down. 🚁"], ["batman", "Not the hero you need. 🦇"]] },
  { name: "Trap Sites", line: "Fake websites. Blast one, pop-ups fly out!", kind: "site", hp: 2, rocks: [["You Won ₹1 Crore!", "Won nothing. Lost everything. 💸"], ["Free Phone!!!", "Nothing is free. 📵"], ["Y0ur-B4nk Login", "Spelling mistake spotted. 🔍"], ["VIRUS FOUND!", "Yes. It was you. 🦠"], ["99% OFF Today", "100% off now. 🛒"], ["Click Me Please", "Clicked. With a cannon."], ["Verify Account", "Verified: fake. ✅"], ["Hot Singles Near U", "Left on read. 💔"], ["Your Parcel Waits", "Return to sender. 📦"]] },
  { name: "Fake Vaults", line: "\"Free\" password apps that sell your secrets. 🕵️", kind: "app", hp: 3, rocks: [["FreePassPro", "Free app, expensive lesson. 💸"], ["SafeKeyz", "Not safe. Not anymore."], ["TrustMeVault", "Trust broken. 🔨"], ["PassHoarder", "Hoard this. 💥"], ["LeakyLocker", "Leak plugged. 🔧"], ["DataSnatch", "Snatch THIS."], ["VaultLite+Ads", "Ad blocked. 🚫"], ["100%SafeApp", "0% safe. Deleted."]] },
  { name: "The Hackers", line: "Tough, and they shoot back. Dodge the red! 🎯", kind: "hacker", hp: 4, rocks: [["BruteForce Bot", "Force denied. 🤖"], ["Phishy Phil", "Phish fried. 🐟"], ["Keylogger Kev", "Kev logged out."], ["Script Kiddie", "Back to homework, kid."], ["Captain Ransom", "No ransom today. 🏴‍☠️"], ["SQL Sam", "DROP TABLE Sam;"], ["WiFi Snoop", "Snooping season's over."]] },
  { name: "The Mega Breach", line: "It came for your privacy itself. 😈", kind: "boss", hp: 1, rocks: null, boss: true },
];
const POPUPS = [["AD", "Ad skipped."], ["Spin & Win", "You lose."], ["Allow?", "Block. 🚫"], ["Cookies?", "No crumbs left. 🍪"]];
const BOSS_HP = 100;
// 8-bit style sounds made on the fly (no sound files): square waves and noise, like old arcade cabinets.
const sfx = (() => {
  let ac = null, muted = false, held = false, noise = null, beamOut = null;
  try { muted = localStorage.getItem("nandnest.eggmute") === "1"; } catch {}
  const wake = () => { try { ac = ac || new (window.AudioContext || window.webkitAudioContext)(); if (ac.state === "suspended" && !held) ac.resume(); } catch {} };
  function tone(freq, at, dur, type = "square", vol = .08, slideTo) {
    if (!ac || muted) return;
    const t = ac.currentTime + at, o = ac.createOscillator(), g = ac.createGain();
    o.type = type; o.frequency.setValueAtTime(freq, t); if (slideTo) o.frequency.exponentialRampToValueAtTime(slideTo, t + dur);
    g.gain.setValueAtTime(vol, t); g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
    o.connect(g).connect(ac.destination); o.start(t); o.stop(t + dur + .02);
  }
  function crash(dur = .35, vol = .16, cutoff = 1800, at = 0, dest) {
    if (!ac || muted) return;
    if (!noise) { noise = ac.createBuffer(1, ac.sampleRate, ac.sampleRate); const d = noise.getChannelData(0); for (let i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1; }
    const t = ac.currentTime + at, src = ac.createBufferSource(), f = ac.createBiquadFilter(), g = ac.createGain();
    src.buffer = noise; f.type = "lowpass"; f.frequency.setValueAtTime(cutoff, t); f.frequency.exponentialRampToValueAtTime(120, t + dur);
    g.gain.setValueAtTime(vol, t); g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
    src.connect(f).connect(g).connect(dest || ac.destination); src.start(t); src.stop(t + dur + .02);
  }
  // Background chiptune: an original looping tune, and a faster, darker one for the boss. Notes are scheduled a
  // little ahead on the audio clock so the beat stays steady even if the game stutters.
  const midi = (n) => 440 * Math.pow(2, (n - 69) / 12);
  const TUNES = {
    main: { bpm: 138, bass: [45, 41, 48, 43], lead: [[76, 0, 81, 76, 72, 0, 76, 79], [77, 0, 81, 77, 72, 0, 77, 76], [76, 0, 79, 76, 72, 0, 74, 76], [74, 0, 79, 74, 71, 0, 74, 71]], drums: false },
    boss: { bpm: 168, bass: [40, 36, 38, 35], lead: [[76, 79, 83, 79, 76, 79, 83, 88], [76, 79, 84, 79, 76, 79, 84, 88], [74, 78, 81, 78, 74, 78, 81, 86], [75, 78, 83, 78, 75, 78, 83, 87]], drums: true },
  };
  let song = null, mGain = null, mTimer = 0, mNext = 0, mStep = 0;
  function note(freq, at, dur, type, vol) {
    const o = ac.createOscillator(), g = ac.createGain();
    o.type = type; o.frequency.setValueAtTime(freq, at); g.gain.setValueAtTime(vol, at); g.gain.exponentialRampToValueAtTime(0.0001, at + dur);
    o.connect(g).connect(mGain); o.start(at); o.stop(at + dur + .02);
  }
  function tick() {
    if (!song || !ac) return;
    const T = TUNES[song], st = 60 / T.bpm / 2; // eighth notes
    while (mNext < ac.currentTime + .25) {
      const bar = Math.floor(mStep / 8) % 4, k = mStep % 8, at = mNext, root = T.bass[bar];
      if (T.drums) { // driving 16th bass + kick and snare
        note(midi(root + (k % 2 ? 12 : 0)), at, st * .45, "sawtooth", .05); note(midi(root + 12), at + st / 2, st * .4, "sawtooth", .035);
        if (k % 2 === 0) crash(.09, .22, 220, at - ac.currentTime, mGain); else crash(.07, .1, 5000, at - ac.currentTime, mGain);
      } else {
        note(midi(root + (k % 2 ? 12 : 0)), at, st * .9, "triangle", .11);
        if (k % 2) crash(.03, .035, 7000, at - ac.currentTime, mGain);
      }
      const ln = T.lead[bar][k]; if (ln) note(midi(ln), at, st * .85, "square", T.drums ? .03 : .026);
      mNext += st; mStep++;
    }
  }
  function music(kind) {
    if (song === kind) return; stopMusic(); if (!ac || muted) { song = kind; return; }
    song = kind; mGain = ac.createGain(); mGain.gain.value = .9; mGain.connect(ac.destination);
    mNext = ac.currentTime + .05; mStep = 0; mTimer = setInterval(tick, 60); tick();
  }
  function stopMusic() {
    clearInterval(mTimer); mTimer = 0;
    if (mGain && ac) { const g = mGain; g.gain.setTargetAtTime(0.0001, ac.currentTime, .08); setTimeout(() => g.disconnect(), 400); }
    mGain = null; song = null;
  }
  const seq = (notes, type, gap = .08, vol) => notes.forEach((f, i) => f && tone(f, i * gap, gap * 1.1, type, vol));
  return {
    hold(on) { held = on; try { if (on) ac?.suspend(); else ac?.resume(); } catch {} }, // freezes every sound while the game is paused
    wake, get muted() { return muted; },
    toggle() { muted = !muted; try { localStorage.setItem("nandnest.eggmute", muted ? "1" : "0"); } catch {} const k = song; stopMusic(); this.stopLaser(); if (!muted && k) music(k); return muted; },
    music, stopMusic, get song() { return song; },
    zap() { tone(500, 0, .12, "square", .03, 180); },
    alarm() { [0, .35, .7].forEach(a => { tone(660, a, .16, "sawtooth", .06); tone(440, a + .17, .16, "sawtooth", .06); }); },
    bossHit() { tone(240, 0, .05, "square", .03, 160); },
    victory() { seq([523, 659, 784, 1047, 0, 784, 1047, 1319, 1568], "square", .11, .07); setTimeout(() => crash(.9, .2, 1200), 50); },
    powerDown() { tone(420, 0, .7, "sawtooth", .07, 50); },
    unlock() { tone(900, 0, .05, "square", .05, 600); tone(1300, .09, .09, "square", .05, 1500); },
    charge() { tone(110, 0, 2.6, "sawtooth", .045, 700); },
    beam() { crash(.9, .24, 3200); tone(900, 0, .8, "sawtooth", .07, 90); },
    // The player's laser beam: a violent energy blast. A crack and a low thump, then a roaring, distorted
    // beam (buzzing saws and noise pushed through a clipper, with a fast crackle) that cuts off hard.
    laser(dur) {
      this.stopLaser(); if (!ac || muted) return;
      const t = ac.currentTime, end = t + dur, out = ac.createGain(), pre = ac.createGain(), clip = ac.createWaveShaper(), hp = ac.createBiquadFilter(), mid = ac.createBiquadFilter(), am = ac.createGain();
      clip.curve = Float32Array.from({ length: 1024 }, (_, i) => Math.tanh((i / 511.5 - 1) * 5)); clip.oversample = "2x";
      hp.type = "highpass"; hp.frequency.value = 70; mid.type = "peaking"; mid.frequency.value = 1500; mid.Q.value = .8; mid.gain.value = 7;
      out.gain.setValueAtTime(.0001, t); out.gain.exponentialRampToValueAtTime(.3, t + .015); out.gain.exponentialRampToValueAtTime(.17, t + .3); out.gain.setValueAtTime(.17, end - .06); out.gain.exponentialRampToValueAtTime(.0001, end + .12);
      am.gain.value = .75; pre.connect(am).connect(clip).connect(hp).connect(mid).connect(out).connect(ac.destination);
      const osc = (type, from, to, vol, dest) => { const o = ac.createOscillator(), g = ac.createGain(); o.type = type; g.gain.value = vol; o.frequency.setValueAtTime(from, t); o.frequency.exponentialRampToValueAtTime(to, t + .16); o.connect(g).connect(dest); o.start(t); o.stop(end + .15); return o; };
      osc("sawtooth", 1400, 82, .5, pre); osc("sawtooth", 1500, 83.7, .5, pre); osc("square", 2600, 247, .22, pre); osc("sawtooth", 3400, 660, .2, pre);
      osc("square", 47, 47, .25, am.gain); osc("sawtooth", 13, 13, .12, am.gain); // crackle
      if (!noise) crash(.01, .0001); // makes the shared noise
      const n = ac.createBufferSource(), bp = ac.createBiquadFilter(), ng = ac.createGain(); n.buffer = noise; n.loop = true; bp.type = "bandpass"; bp.Q.value = .7; bp.frequency.setValueAtTime(5200, t); bp.frequency.exponentialRampToValueAtTime(1900, t + .35); ng.gain.value = 1.1;
      n.connect(bp).connect(ng).connect(pre); n.start(t); n.stop(end + .15);
      crash(.22, .3, 9000); tone(150, 0, .4, "sine", .3, 38); crash(.4, .14, 1200, dur); beamOut = out;
    },
    stopLaser() { if (beamOut && ac) { const g = beamOut; beamOut = null; g.gain.cancelScheduledValues(ac.currentTime); g.gain.setTargetAtTime(.0001, ac.currentTime, .04); setTimeout(() => g.disconnect(), 300); } },
    whoosh() { crash(.8, .12, 4200); },
    pew() { tone(1400, 0, .07, "square", .025, 500); },
    boom(big) { crash(big ? .5 : .3, big ? .2 : .14, big ? 1400 : 2200); },
    clink() { tone(1800, 0, .05, "square", .03, 1200); },
    key() { seq([988, 1319, 1760], "square", .06, .06); },
    life() { seq([523, 659, 784, 1047, 1319], "square", .06); },
    hit() { crash(.45, .2, 900); tone(220, 0, .4, "sawtooth", .08, 60); },
    over() { seq([523, 466, 392, 311, 233], "triangle", .14, .12); },
    best() { seq([523, 659, 784, 1047, 784, 1047, 1319], "square", .09, .07); },
    start() { seq([392, 523, 659, 784], "square", .07, .06); },
    // A small crowd cheering: clap-like noise bursts under a happy fanfare.
    cheer() { for (let i = 0; i < 14; i++) setTimeout(() => crash(.06, .05 + Math.random() * .04, 3000 + Math.random() * 3000), i * 70 + Math.random() * 40);
      seq([523, 659, 784, 1047, 784, 1047, 1319], "square", .1, .05); tone(1568, .75, .35, "triangle", .06); },
    // Something stirring inside an egg: tap... tap, a small crack, a tiny peep. Soft on purpose.
    mystery() { tone(2200, 0, .03, "square", .03, 1600); tone(2200, .38, .03, "square", .03, 1600); tone(2300, .62, .03, "square", .035, 1500);
      setTimeout(() => crash(.14, .07, 5000), 1000); tone(1500, 1.35, .09, "sine", .05, 2600); tone(1700, 1.5, .12, "sine", .045, 2900); },
  };
})();
(() => {
  const cv = $("gCanvas"), cx = cv.getContext("2d");
  let W = 340, H = 460, raf = 0, state = "ready", score = 0, best = +(localStorage.getItem(GAME_BEST_KEY) || 0);
  let ship, last = 0, t = 0, bullets = [], rocks = [], items = [], bits = [], pops = [], stars = [], confetti = [], shots = [], boss = null, won = false;
  let lives = 4, fireIn = 0, rapid = 0, rockIn = 1, keyIn = 6, logoIn = 8, hurt = 0, shake = 0, party = 0, passed = false, startBest = 0, wave = 0, waveT = 0, banner = 0;
  let base = 100, baseHit = 0, scene = null, fell = "", cargo = 3, shield = 0, shieldIn = 10, energy = 0, laser = 0, laserTick = 0;
  const WAVE_LEN = 30, MAX_LIVES = 4, SHIELD_TIME = 6, LASER_TIME = 2.5, SPARK = 5, BOSS_SPARK = 20, ENEMY_DAMAGE = 5; // sparks: laser energy for each destroyed enemy
  const FIRE = [.3, .28, .26, .24, .22]; // seconds between shots: the cannon gets faster every wave
  const BEAM_HITS = 7, BEAM_TIME = 3; // land this many shots while the boss charges to break its beam
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  const logo = new Image(); logo.onerror = () => { if (!logo.src.endsWith(".svg")) logo.src = "icon.svg"; }; logo.src = "icon-192.png";
  // 90s-style pixel hearts, filled for lives left and hollow for lives lost
  const HEART = ["0110110", "1111111", "1111111", "0111110", "0011100", "0001000"];
  const heartPath = HEART.map((r, y) => [...r].map((c, x) => c === "1" ? `M${x} ${y}h1v1h-1z` : "").join("")).join("");
  const paintLives = () => {
    $("gLives").innerHTML = Array.from({ length: MAX_LIVES }, (_, k) => `<svg viewBox="-1 -1 9 8" shape-rendering="crispEdges" class="${k < lives ? "" : "lost"}" aria-hidden="true"><path class="hb" d="${heartPath}"/><path class="hf" d="${heartPath}"/><path class="hs" d="M1 1h1v1h-1z"/></svg>`).join("");
    $("gLives").setAttribute("aria-label", lives + (lives === 1 ? " life" : " lives") + " left");
  };
  function size() {
    const r = cv.getBoundingClientRect(); W = r.width || 340; H = r.height || 460;
    cv.width = W * dpr; cv.height = H * dpr; cx.setTransform(dpr, 0, 0, dpr, 0, 0); cx.lineJoin = "round";
    stars = Array.from({ length: 60 }, () => ({ x: Math.random() * W, y: Math.random() * H, z: .3 + Math.random() * .9 }));
  }
  function reset() {
    ship = { x: W / 2, y: H - 108, w: 84 }; base = 100; baseHit = 0; scene = null; fell = ""; shield = 0; shieldIn = 10; energy = 0; laser = 0;
    score = 0; t = 0; bullets = []; rocks = []; items = []; bits = []; pops = []; confetti = []; shots = []; boss = null; won = false;
    lives = MAX_LIVES; fireIn = 0; rapid = 0; rockIn = 1.2; keyIn = 7 + Math.random() * 3; logoIn = 14; wave = 0; waveT = 0; banner = 2.4; hurt = 0; shake = 0; party = 0; passed = false; startBest = best;
    $("gScore").textContent = "0"; paintLives();
  }
  function burst(n) {
    const cols = ["#d4af37", "#f3d27a", "#800404", "#b3262b", "#fbf3ea", "#1f8a4c"];
    for (let k = 0; k < n; k++) confetti.push({ x: W / 2 + (Math.random() - .5) * 60, y: H * .35, vx: (Math.random() - .5) * 520, vy: -200 - Math.random() * 420, r: 3 + Math.random() * 4, c: cols[k % cols.length], a: Math.random() * 6, va: (Math.random() - .5) * 12, t: 2.2 + Math.random() });
  }
  function explode(x, y, n, cols) { for (let k = 0; k < n; k++) { const a = Math.random() * 7, v = 60 + Math.random() * 220; bits.push({ x, y, vx: Math.cos(a) * v, vy: Math.sin(a) * v, t: .5 + Math.random() * .5, c: cols[k % cols.length], r: 1.5 + Math.random() * 2.5 }); } }
  function spawnRock(small, from) { // small: a boss helper, or a pop-up thrown out by a trap site
    const w = WAVES[wave], kind = from ? "popup" : small ? "pw" : w.kind;
    const pool = from ? POPUPS : small ? WAVES[0].rocks : w.rocks;
    const [label, quip] = pool[Math.floor(Math.random() * pool.length)];
    cx.font = "800 13px system-ui, sans-serif";
    const tw = cx.measureText(label).width;
    const big = kind === "pw" && !small && t > 15 && Math.random() < .12;
    const r = kind === "popup" ? Math.max(20, tw / 2 + 8) : kind === "pw" ? Math.max(24, tw / 2 + 12) * (big ? 1.3 : 1) : Math.max(28, tw / 2 + 10);
    const hp = small ? 1 : w.hp + (big ? 1 : 0);
    const pts = Array.from({ length: 9 }, (_, i) => ({ a: i / 9 * Math.PI * 2, d: .78 + Math.random() * .3 }));
    const speed = { pw: 84 + Math.min(t, 30) * 1.1, site: 98, popup: 108, app: 100, hacker: 78 }[kind] + Math.random() * 26;
    const x = from ? from.x : r + Math.random() * (W - r * 2);
    rocks.push({ kind, label, quip, big, hp, max: hp, r, pts, x: Math.max(r, Math.min(W - r, x)), y: from ? from.y : -r, vy: speed,
      vx: kind === "hacker" ? 0 : kind === "site" ? (Math.random() < .5 ? -1 : 1) * (60 + Math.random() * 40) : from ? from.dir * 90 : (Math.random() - .5) * 50,
      rot: 0, vr: kind === "pw" ? (Math.random() - .5) * 1.2 : 0, flash: 0, ph: Math.random() * 6, x0: 0, fire: 1 + Math.random() * 1.5 });
    const rk = rocks[rocks.length - 1]; rk.x0 = Math.max(rk.r + 30, Math.min(W - rk.r - 30, rk.x));
  }
  function spawnBoss() {
    boss = { x: W / 2, y: -90, w: Math.min(220, W * .62), h: 86, hp: BOSS_HP, flash: 0, fire: 2.2, spawn: 3, dying: 0, t: 0, ph: 0, beamIn: 8, charge: 0, hits: 0, beam: 0 };
    banner = 3.2; sfx.alarm(); sfx.music("boss"); shake = .4; haptic([40, 60, 40]);
  }
  function drawShip() {
    const s = ship, x0 = s.x - s.w / 2, y = s.y, blink = hurt > 0 && Math.floor(hurt * 12) % 2 === 0;
    if (blink) return;
    // engine flame
    const fl = 10 + Math.random() * 8;
    cx.fillStyle = "rgba(243,210,122,.85)"; cx.beginPath(); cx.moveTo(s.x - 12, y + 22); cx.lineTo(s.x, y + 22 + fl); cx.lineTo(s.x + 12, y + 22); cx.fill();
    cx.fillStyle = "rgba(255,140,60,.9)"; cx.beginPath(); cx.moveTo(s.x - 6, y + 22); cx.lineTo(s.x, y + 22 + fl * .6); cx.lineTo(s.x + 6, y + 22); cx.fill();
    // eggs (your logins) sitting in the nest
    for (let k = 0; k < cargo; k++) {
      const ex = s.x + (k - (cargo - 1) / 2) * 14, ey = y - 4 - (k % 2) * 3;
      const g = cx.createLinearGradient(ex - 6, ey - 8, ex + 6, ey + 8); g.addColorStop(0, "#f3d27a"); g.addColorStop(1, "#a8801f");
      cx.fillStyle = g; cx.beginPath(); cx.ellipse(ex, ey, 6, 8, 0, 0, 7); cx.fill();
    }
    // padlock cannon guarding them
    cx.strokeStyle = "#d4af37"; cx.lineWidth = 3; cx.beginPath(); cx.arc(s.x, y - 24, 6, Math.PI, 0); cx.stroke();
    cx.fillStyle = "#d4af37"; cx.beginPath(); cx.roundRect(s.x - 9, y - 25, 18, 13, 3); cx.fill();
    cx.fillStyle = "#5c0a0d"; cx.beginPath(); cx.arc(s.x, y - 19.5, 2.2, 0, 7); cx.fill();
    // the woven nest hull
    cx.fillStyle = "#800404"; cx.beginPath(); cx.moveTo(x0, y); cx.quadraticCurveTo(s.x, y + 44, x0 + s.w, y); cx.closePath(); cx.fill();
    cx.strokeStyle = "#d4af37"; cx.lineWidth = 3; cx.lineCap = "round"; cx.beginPath(); cx.moveTo(x0 - 3, y); cx.lineTo(x0 + s.w + 3, y); cx.stroke();
    cx.strokeStyle = "rgba(243,210,122,.55)"; cx.lineWidth = 1.5;
    for (let k = 1; k < 4; k++) { cx.beginPath(); cx.moveTo(x0 + k * 9, y + 3); cx.quadraticCurveTo(s.x, y + 10 + k * 8, x0 + s.w - k * 9, y + 3); cx.stroke(); }
    if (shield > 0 && (shield > 1.5 || Math.floor(shield * 8) % 2)) { // bubble; blinks when nearly over
      cx.fillStyle = "rgba(127,212,255,.16)"; cx.strokeStyle = "#7fd4ff"; cx.lineWidth = 2.5; cx.beginPath(); cx.ellipse(s.x, y - 2, s.w / 2 + 14, 40, 0, 0, 7); cx.fill(); cx.stroke();
    }
    if (rapid > 0) { cx.strokeStyle = `rgba(243,210,122,${.4 + Math.sin(t * 20) * .3})`; cx.lineWidth = 2; cx.beginPath(); cx.ellipse(s.x, y + 4, s.w / 2 + 10, 30, 0, 0, 7); cx.stroke(); }
  }
  function drawApp(r) { // a shady "password app" tile with a cracked, crooked padlock
    const s = r.r * 1.5; cx.save(); cx.translate(r.x, r.y);
    cx.fillStyle = r.flash > 0 ? "#fbf3ea" : "#3b2a52"; cx.strokeStyle = "#9b7fd1"; cx.lineWidth = 2.5;
    cx.beginPath(); cx.roundRect(-s / 2, -s / 2 - 8, s, s * .72, 12); cx.fill(); cx.stroke();
    cx.rotate(.18); cx.strokeStyle = "#cbb8f0"; cx.lineWidth = 2.5; cx.beginPath(); cx.arc(0, -s * .2 - 6, 6, Math.PI, 0); cx.stroke();
    cx.fillStyle = "#cbb8f0"; cx.fillRect(-8, -s * .2 - 6, 16, 11); cx.fillStyle = "#3b2a52"; cx.fillRect(-1, -s * .2 - 3, 2, 6); cx.restore();
    cx.fillStyle = "#ff6b5e"; cx.font = "900 10px system-ui, sans-serif"; cx.textAlign = "center"; cx.fillText("FREE!", r.x + s / 2 - 12, r.y - s / 2 - 4);
  }
  function drawSite(r) { // a shady web page: browser bar, warning stripe
    const w = r.r * 2, h = r.kind === "popup" ? 34 : 44, y = r.y - h / 2; cx.save();
    cx.fillStyle = r.flash > 0 ? "#fbf3ea" : r.kind === "popup" ? "#5a4210" : "#0f3a4a"; cx.strokeStyle = r.kind === "popup" ? "#f3d27a" : "#39c0e8"; cx.lineWidth = 2;
    cx.beginPath(); cx.roundRect(r.x - w / 2, y, w, h, 7); cx.fill(); cx.stroke();
    cx.fillStyle = cx.strokeStyle; cx.beginPath(); cx.roundRect(r.x - w / 2, y, w, 12, [7, 7, 0, 0]); cx.fill();
    ["#d63a2f", "#e08a1e", "#1f8a4c"].forEach((c, k) => { cx.fillStyle = c; cx.beginPath(); cx.arc(r.x - w / 2 + 9 + k * 9, y + 6, 2.6, 0, 7); cx.fill(); });
    cx.restore();
  }
  function drawHacker(r) { // a hooded hacker with glowing eyes
    cx.save(); cx.translate(r.x, r.y - 6);
    cx.fillStyle = r.flash > 0 ? "#fbf3ea" : "#14181c"; cx.strokeStyle = "#2fd16b"; cx.lineWidth = 2;
    cx.beginPath(); cx.moveTo(-24, 14); cx.quadraticCurveTo(-26, -22, 0, -26); cx.quadraticCurveTo(26, -22, 24, 14); cx.closePath(); cx.fill(); cx.stroke();
    cx.fillStyle = "#050607"; cx.beginPath(); cx.ellipse(0, -4, 13, 12, 0, 0, 7); cx.fill();
    cx.fillStyle = "#2fd16b"; cx.shadowColor = "#2fd16b"; cx.shadowBlur = 8; cx.fillRect(-8, -7, 5, 3); cx.fillRect(3, -7, 5, 3); cx.restore();
  }
  function drawRock(r) {
    if (r.kind !== "pw") {
      const site = r.kind === "site" || r.kind === "popup", ly = r.y + (site ? 6 : 13);
      (site ? drawSite : r.kind === "app" ? drawApp : drawHacker)(r);
      if (r.max > 1) for (let k = 0; k < r.hp; k++) { cx.fillStyle = "#ff8a80"; cx.beginPath(); cx.arc(r.x + (k - (r.hp - 1) / 2) * 8, r.y + (site ? 29 : 24), 2.5, 0, 7); cx.fill(); }
      cx.font = "800 12px system-ui, sans-serif"; cx.textAlign = "center"; cx.textBaseline = "middle";
      cx.lineWidth = 3.5; cx.strokeStyle = "#0b0508"; cx.strokeText(r.label, r.x, ly); cx.fillStyle = r.kind === "app" ? "#e6dbff" : site ? "#e3f7ff" : "#b8ffd0"; cx.fillText(r.label, r.x, ly);
      return;
    }
    cx.save(); cx.translate(r.x, r.y); cx.rotate(r.rot);
    cx.fillStyle = r.flash > 0 ? "#fbf3ea" : r.big ? "#6b3b3c" : "#7a4f48"; cx.strokeStyle = "#b3262b"; cx.lineWidth = 2.5;
    cx.beginPath(); r.pts.forEach((p, i) => { const px = Math.cos(p.a) * r.r * p.d, py = Math.sin(p.a) * r.r * p.d; i ? cx.lineTo(px, py) : cx.moveTo(px, py); }); cx.closePath(); cx.fill(); cx.stroke();
    cx.fillStyle = "rgba(0,0,0,.18)"; cx.beginPath(); cx.arc(-r.r * .3, -r.r * .25, r.r * .18, 0, 7); cx.arc(r.r * .35, r.r * .3, r.r * .12, 0, 7); cx.fill();
    if (r.hp < r.max) { cx.strokeStyle = "#ff6b5e"; cx.lineWidth = 2; cx.beginPath(); cx.moveTo(-r.r * .5, -r.r * .2); cx.lineTo(0, 0); cx.lineTo(r.r * .2, r.r * .5); if (r.max - r.hp > 1) { cx.moveTo(r.r * .4, -r.r * .4); cx.lineTo(r.r * .05, -r.r * .05); } cx.stroke(); }
    cx.restore();
    if (r.max > 1) for (let k = 0; k < r.hp; k++) { cx.fillStyle = "#ff8a80"; cx.beginPath(); cx.arc(r.x + (k - (r.hp - 1) / 2) * 8, r.y + 13, 2.5, 0, 7); cx.fill(); }
    cx.font = "800 13px system-ui, sans-serif"; cx.textAlign = "center"; cx.textBaseline = "middle";
    cx.lineWidth = 3.5; cx.strokeStyle = "#1a0508"; cx.strokeText(r.label, r.x, r.y + 1); cx.fillStyle = "#fff1ec"; cx.fillText(r.label, r.x, r.y + 1);
  }
  function drawBoss() {
    const b = boss, angry = b.hp < BOSS_HP / 2; if (b.dying && Math.floor(b.dying * 16) % 2) return;
    cx.save(); cx.translate(b.x, b.y);
    // demon horns, behind the hull
    for (const d of [-1, 1]) { cx.fillStyle = angry ? "#ff3b30" : "#b3262b"; cx.strokeStyle = "#1a0508"; cx.lineWidth = 2; cx.beginPath(); cx.moveTo(d * b.w * .2, -b.h * .6); cx.quadraticCurveTo(d * b.w * .42, -b.h * .72, d * b.w * .4, -b.h * 1.12); cx.quadraticCurveTo(d * b.w * .56, -b.h * .7, d * b.w * .37, -b.h * .38); cx.closePath(); cx.fill(); cx.stroke(); }
    // spiky hull
    cx.fillStyle = b.flash > 0 ? "#fbf3ea" : "#1a0508"; cx.strokeStyle = angry ? "#ff3b30" : "#b3262b"; cx.lineWidth = 3;
    cx.beginPath(); const n = 14;
    for (let k = 0; k <= n; k++) { const a = Math.PI + k / n * Math.PI, rr = k % 2 ? 1 : 1.12; cx.lineTo(Math.cos(a) * b.w / 2 * rr, Math.sin(a) * b.h * .75 * rr); }
    cx.quadraticCurveTo(0, b.h * .55, -b.w / 2, 0); cx.closePath(); cx.fill(); cx.stroke();
    // leaking data drips
    cx.fillStyle = "rgba(255,107,94,.7)"; for (let k = -2; k <= 2; k++) { const dy = (b.t * 40 + k * 17) % 26; cx.fillRect(k * b.w / 6 - 1.5, b.h * .3 + dy, 3, 6); }
    // the eye follows your nest
    const ex = Math.max(-10, Math.min(10, (ship.x - b.x) / 14));
    cx.fillStyle = "#2a0a10"; cx.beginPath(); cx.ellipse(0, -b.h * .25, 26, 18, 0, 0, 7); cx.fill();
    cx.fillStyle = angry ? "#ff3b30" : "#ff8a80"; cx.shadowColor = "#ff3b30"; cx.shadowBlur = angry ? 22 : 12;
    cx.beginPath(); cx.ellipse(ex, -b.h * .25, 11, angry ? 6 : 10, 0, 0, 7); cx.fill(); cx.shadowBlur = 0;
    cx.fillStyle = "#000"; cx.beginPath(); cx.ellipse(ex, -b.h * .25, 3, angry ? 5 : 8, 0, 0, 7); cx.fill();
    cx.fillStyle = "#f3d27a"; cx.font = "900 11px system-ui, sans-serif"; cx.textAlign = "center"; cx.textBaseline = "middle"; cx.fillText("THE MEGA BREACH", 0, 6);
    cx.restore();
    // health bar
    if (b.charge > 0) { // beam warning: a growing light and how many hits are left to break it
      const f = 1 - b.charge / BEAM_TIME, y0 = b.y + b.h * .3;
      cx.fillStyle = `rgba(255,59,48,${.08 + f * .16})`; cx.fillRect(b.x - 22, y0, 44, H - 50 - y0);
      cx.fillStyle = "#ff6b5e"; cx.beginPath(); cx.arc(b.x, y0 + 4, 5 + f * 15 + Math.sin(t * 30) * 2, 0, 7); cx.fill(); cx.fillStyle = "#fff1ec"; cx.beginPath(); cx.arc(b.x, y0 + 4, 3 + f * 7, 0, 7); cx.fill();
      cx.textAlign = "center"; cx.fillStyle = "#ff8a80"; cx.font = "900 14px system-ui, sans-serif"; cx.fillText(`BREAK THE BEAM! ${Math.max(0, BEAM_HITS - b.hits)} hits to go`, W / 2, H * .56);
    }
    if (b.beam > 0) { const y0 = b.y + b.h * .3, bw = 44 * Math.min(1, b.beam * 3); cx.fillStyle = "rgba(255,59,48,.55)"; cx.fillRect(b.x - bw / 2 - 8, y0, bw + 16, H - 40 - y0); cx.fillStyle = "#fff1ec"; cx.fillRect(b.x - bw / 4, y0, bw / 2, H - 40 - y0); }
    if (!b.dying && !b.still) {
      const bw = W - 40; cx.fillStyle = "rgba(0,0,0,.5)"; cx.beginPath(); cx.roundRect(20, 10, bw, 10, 5); cx.fill();
      cx.fillStyle = angry ? "#ff3b30" : "#d4af37"; cx.beginPath(); cx.roundRect(20, 10, bw * Math.max(0, b.hp) / BOSS_HP, 10, 5); cx.fill();
      cx.fillStyle = "#fbf3ea"; cx.font = "800 10px system-ui, sans-serif"; cx.textAlign = "center"; cx.fillText(angry ? "BOSS IS ANGRY! 😡" : "FINAL BOSS", W / 2, 32);
    }
  }
  // Your privacy: a glass dome on a small planet with a glowing keyhole inside. hp 0-100 decides the damage shown.
  function drawBase(x, y, sc, hp, hit = 0) {
    cx.save(); cx.translate(x, y); cx.scale(sc, sc);
    const low = hp < 35, dead = hp <= 0, glow = dead ? "#5a3a36" : low && Math.floor(t * 5) % 2 ? "#ff6b5e" : "#f3d27a";
    for (const d of [-1, 1]) {
      cx.fillStyle = "#4a1a1e"; cx.fillRect(d * 72 - 9, -26, 18, 28); cx.fillRect(d * 98 - 7, -16, 14, 18);
      cx.fillStyle = dead ? "#2a1214" : "#800404"; cx.beginPath(); cx.moveTo(d * 72 - 12, -26); cx.lineTo(d * 72, -38); cx.lineTo(d * 72 + 12, -26); cx.fill();
      cx.fillStyle = glow; cx.fillRect(d * 72 - 3, -20, 6, 7); cx.fillRect(d * 98 - 2.5, -10, 5, 5);
    }
    const g = cx.createLinearGradient(0, -52, 0, 0); g.addColorStop(0, dead ? "rgba(90,58,54,.5)" : "rgba(243,210,122,.38)"); g.addColorStop(1, "rgba(128,4,4,.55)");
    cx.fillStyle = g; cx.strokeStyle = hit > 0 ? "#ff6b5e" : dead ? "#5a3a36" : "#d4af37"; cx.lineWidth = 3;
    cx.beginPath(); cx.ellipse(0, 0, 54, 50, 0, Math.PI, 0); cx.closePath(); cx.fill(); cx.stroke();
    cx.save(); if (!dead) { cx.shadowColor = glow; cx.shadowBlur = 14; } cx.fillStyle = glow; cx.beginPath(); cx.arc(0, -27, 9, 0, 7); cx.fill(); cx.beginPath(); cx.moveTo(-4, -24); cx.lineTo(4, -24); cx.lineTo(8, -5); cx.lineTo(-8, -5); cx.fill(); cx.restore();
    if (!dead) { cx.strokeStyle = "rgba(255,255,255,.45)"; cx.lineWidth = 2.5; cx.beginPath(); cx.ellipse(0, 0, 44, 41, 0, Math.PI * 1.12, Math.PI * 1.36); cx.stroke(); }
    if (hp < 70) { cx.strokeStyle = "#1a0508"; cx.lineWidth = 2; cx.beginPath(); cx.moveTo(30, -41); cx.lineTo(20, -30); cx.lineTo(27, -20); if (hp < 35) { cx.moveTo(-34, -38); cx.lineTo(-22, -28); cx.lineTo(-30, -14); cx.lineTo(-20, -6); } cx.stroke(); }
    if (low) for (let k = 0; k < 4; k++) { const f = (t * .5 + k / 4) % 1; cx.fillStyle = `rgba(160,140,135,${.35 * (1 - f)})`; cx.beginPath(); cx.arc(24 + Math.sin(k * 2 + f * 4) * 8, -42 - f * 46, 5 + f * 10, 0, 7); cx.fill(); }
    cx.restore();
  }
  function ground(y, c = "#3a1216") { cx.fillStyle = c; cx.beginPath(); cx.moveTo(-20, H + 20); cx.lineTo(-20, y + 14); cx.quadraticCurveTo(W / 2, y - 14, W + 20, y + 14); cx.lineTo(W + 20, H + 20); cx.fill(); cx.strokeStyle = "rgba(212,175,55,.45)"; cx.lineWidth = 1.5; cx.stroke(); }
  function drawHome() { // the base during play, with its life bar
    ground(H - 28); drawBase(W / 2, H - 30, .72, base, baseHit);
    if (shield > 0 && (shield > 1.5 || Math.floor(shield * 8) % 2)) { cx.fillStyle = "rgba(127,212,255,.14)"; cx.strokeStyle = "#7fd4ff"; cx.lineWidth = 2.5; cx.beginPath(); cx.ellipse(W / 2, H - 26, W / 2 - 14, 46, 0, Math.PI, 0); cx.fill(); cx.stroke(); }
    if (baseHit > 0) { cx.fillStyle = `rgba(255,59,48,${baseHit * .45})`; cx.fillRect(-10, H - 74, W + 20, 90); }
    const gap = 8, w1 = (W - 24 - gap) * .6, w2 = W - 24 - gap - w1, full = energy >= 100, pulse = Math.sin(t * 9) > 0;
    bar(12, w1, base / 100, base > 60 ? "#2fae66" : base > 30 ? "#e0a21e" : "#ff3b30", `VILLAGE HP ${Math.ceil(base)}`);
    bar(12 + w1 + gap, w2, laser > 0 ? laser / LASER_TIME : energy / 100, full && pulse ? "#bfe9ff" : "#2b9fd9", laser > 0 ? "FIRING!" : full ? "MAX POWER!" : "LASER BEAM");
  }
  function bar(x, w, f, col, text) {
    const y = H - 22, h = 16; f = Math.max(0, Math.min(1, f));
    cx.fillStyle = "rgba(0,0,0,.65)"; cx.beginPath(); cx.roundRect(x, y, w, h, 8); cx.fill();
    if (f > 0) { cx.save(); cx.beginPath(); cx.roundRect(x, y, w, h, 8); cx.clip(); cx.fillStyle = col; cx.fillRect(x, y, w * f, h); cx.restore(); }
    cx.strokeStyle = "rgba(243,210,122,.7)"; cx.lineWidth = 1.5; cx.beginPath(); cx.roundRect(x, y, w, h, 8); cx.stroke();
    cx.font = "900 11px system-ui, sans-serif"; cx.textAlign = "center"; cx.textBaseline = "middle"; cx.lineWidth = 3; cx.strokeStyle = "rgba(0,0,0,.65)";
    cx.strokeText(text, x + w / 2, y + 8.5); cx.fillStyle = "#fff"; cx.fillText(text, x + w / 2, y + 8.5);
  }
  // The laser: a full energy bar shows a round button. Tap it, press Space, click the mouse, or tap with a second finger.
  const LB = () => ({ x: W - 36, y: H - 168, r: 27 });
  function drawLaser() {
    if (laser > 0) {
      const w = 34 * Math.min(1, laser * 4) + Math.sin(t * 50) * 4, y0 = ship.y - 34; cx.fillStyle = "rgba(127,212,255,.35)"; cx.fillRect(ship.x - w / 2 - 8, 0, w + 16, y0); cx.fillStyle = "rgba(190,233,255,.8)"; cx.fillRect(ship.x - w / 2, 0, w, y0); cx.fillStyle = "#fff"; cx.fillRect(ship.x - w / 5, 0, w / 2.5, y0);
    } else if (energy >= 100) {
      const b = LB(), r = b.r + Math.sin(t * 8) * 2; cx.fillStyle = "rgba(43,159,217,.85)"; cx.strokeStyle = "#e8f8ff"; cx.lineWidth = 3; cx.beginPath(); cx.arc(b.x, b.y, r, 0, 7); cx.fill(); cx.stroke();
      spark(b.x, b.y - 6, 1.15, "#fff"); cx.fillStyle = "#fff"; cx.font = "900 10px system-ui, sans-serif"; cx.textAlign = "center"; cx.textBaseline = "middle"; cx.fillText("FIRE!", b.x, b.y + 14);
    }
  }
  function spark(x, y, sc, col) { cx.save(); cx.translate(x, y); cx.scale(sc, sc); cx.fillStyle = col; cx.beginPath(); [[2, -10], [-7, 2], [-1, 2], [-2, 10], [7, -2], [1, -2]].forEach(([a, b], i) => i ? cx.lineTo(a, b) : cx.moveTo(a, b)); cx.closePath(); cx.fill(); cx.restore(); }
  function fireLaser() { if (state !== "play" || energy < 100 || laser > 0) return false; energy = 0; laser = LASER_TIME; laserTick = 0; shake = .4; sfx.laser(LASER_TIME); haptic([40, 30, 80]); return true; }

  // ----- cut-scenes: short drawn moments with a caption. Tap = next, SKIP = straight to the end. -----
  const ease = (x) => { x = Math.max(0, Math.min(1, x)); return x * x * (3 - 2 * x); };
  const mix = (a, b, x) => a + (b - a) * ease(x);
  function actShip(x, y, sc = 1, rot = 0, n = 3) { const o = [ship, cargo, hurt, rapid, shield]; cx.save(); cx.translate(x, y); cx.rotate(rot); cx.scale(sc, sc); ship = { x: 0, y: 0, w: 84 }; cargo = n; hurt = rapid = shield = 0; drawShip(); [ship, cargo, hurt, rapid, shield] = o; cx.restore(); }
  function actBoss(x, y, sc = 1, hp = BOSS_HP, look = 0) { const o = [boss, ship]; cx.save(); cx.translate(x, y); cx.scale(sc, sc); boss = { x: 0, y: 0, w: 200, h: 86, hp, flash: 0, dying: 0, t, still: true }; ship = { x: look, y: 0, w: 84 }; drawBoss(); [boss, ship] = o; cx.restore(); }
  const PTS = [1, .85, 1.05, .9, 1, .82, 1.04, .9, .96].map((d, i) => ({ a: i / 9 * Math.PI * 2, d }));
  function actFoe(kind, label, x, y, sc = 1, rot = 0) { cx.save(); cx.translate(x, y); cx.rotate(rot); cx.scale(sc, sc); cx.font = "800 13px system-ui, sans-serif"; drawRock({ kind, label, x: 0, y: 0, rot: 0, flash: 0, hp: 1, max: 1, r: Math.max(30, cx.measureText(label).width / 2 + 12), pts: PTS }); cx.restore(); }
  function egg(x, y, sc = 1) { const g = cx.createLinearGradient(x - 6 * sc, y - 8 * sc, x + 6 * sc, y + 8 * sc); g.addColorStop(0, "#f3d27a"); g.addColorStop(1, "#a8801f"); cx.fillStyle = g; cx.beginPath(); cx.ellipse(x, y, 7 * sc, 9.5 * sc, 0, 0, 7); cx.fill(); }
  function big(text, y, size, col = "#f3d27a") { cx.textAlign = "center"; cx.textBaseline = "middle"; cx.font = `900 ${size}px system-ui, sans-serif`; cx.lineWidth = 6; cx.strokeStyle = "#1a0508"; cx.strokeText(text, W / 2, y); cx.fillStyle = col; cx.fillText(text, W / 2, y); }
  function tint(c) { cx.fillStyle = c; cx.fillRect(-10, -10, W + 20, H + 20); }
  const G = () => H - 128; // ground height in a scene, clear of the caption
  const boom = (x, y, n = 24) => { explode(x, y, n, ["#ff8a80", "#d4af37", "#ff6b5e", "#fbf3ea"]); sfx.boom(true); shake = .5; };

  const OPENING = [
    { s: 4.6, say: "In a quiet corner of the internet, there is a small Nest Village. Your privacy lives there.", on: () => sfx.start(), draw: (p, a) => { ground(G()); drawBase(W / 2, G() + 2, mix(1, 1.35, p), 100); } },
    { s: 4.6, say: "Far above, something wakes up. The Mega Breach. It eats secrets for breakfast.", on: () => sfx.alarm(), draw: (p, a) => { tint(`rgba(120,0,10,${.25 * ease(p * 2)})`); actBoss(W / 2, mix(-120, H * .36, p * 1.6), Math.min(1.35, W / 250), a > 3 ? 1 : BOSS_HP, Math.sin(a * 2) * 160); } },
    { s: 5, who: "The Mega Breach", say: "\"Go, my army. Break that village. Bring me EVERY secret!\"", on: () => sfx.whoosh(), draw: (p, a) => {
      actBoss(W / 2, H * .2, .9, 1, 0);
      [["pw", "123456", .16], ["site", "Free Phone!!!", .72], ["app", "SafeKeyz", .3], ["hacker", "Phishy Phil", .84], ["pw", "password", .52], ["app", "TrustMeVault", .12], ["site", "VIRUS FOUND!", .6]].forEach(([k, l, x], i) => { const q = (a - .4 - i * .42) / 2.2; if (q > 0 && q < 1.3) actFoe(k, l, mix(W / 2, W * x, q * 1.4), H * .24 + q * H * .75, .35 + q * .85); }); } },
    { s: 4.6, say: "The alarm rings. One ship answers. Three golden eggs, one padlock, zero fear.", on: () => { sfx.alarm(); setTimeout(() => scene && sfx.unlock(), 2200); }, draw: (p, a) => {
      tint(`rgba(255,59,48,${.1 + Math.sin(a * 9) * .08})`); ground(G()); const n = Math.max(0, Math.min(3, Math.floor((a - .5) / .5)));
      actShip(W / 2, G() - 40, 1.5, 0, n); if (n < 3) { const q = ((a - .5) % .5) / .5; if (a > .5) egg(W / 2 + (n - 1) * 20, mix(H * .12, G() - 48, q), 1.5); }
      if (a > 2.2) { cx.strokeStyle = `rgba(243,210,122,${Math.max(0, 1 - (a - 2.2) * 1.2)})`; cx.lineWidth = 4; cx.beginPath(); cx.arc(W / 2, G() - 66, 14 + (a - 2.2) * 90, 0, 7); cx.stroke(); } } },
    { s: 4, say: "Nothing gets past this nest. Not today.", on: () => { sfx.whoosh(); sfx.best(); shake = .3; }, draw: (p, a) => {
      cx.strokeStyle = "rgba(243,210,122,.4)"; cx.lineWidth = 2; for (let k = 0; k < 16; k++) { const x = (k * 53) % W, y = ((k * 97 + a * 620) % (H + 80)) - 40; cx.beginPath(); cx.moveTo(x, y); cx.lineTo(x, y + 46); cx.stroke(); }
      actShip(W / 2 + Math.sin(a * 3) * 10, mix(H + 40, H * .5, p * 2.2), 1.7, Math.sin(a * 3) * .05); if (a > .9) { big("NEST DEFENDER", H * .22, Math.min(32, W / 10.5) * mix(1.5, 1, (a - .9) * 3)); } } },
  ];
  const shipDown = { s: 2.8, say: "The last heart breaks. The ship is down, and nothing stands between them and the village.", on: () => { sfx.powerDown(); }, draw: (p, a) => { ground(G()); drawBase(W * .7, G() + 2, .9, 40); const y = mix(H * .1, G() - 12, p * 1.3); actShip(mix(W * .1, W * .32, p * 1.3), y, 1.1, .5 + a * .5, 0); if (Math.random() < .3 && p < .8) explode(mix(W * .1, W * .32, p * 1.3), y, 2, ["#ff8a80", "#8a7a76"]); } };
  const baseDown = { s: 2.8, say: "The shield flickers once, twice... and the Nest Village goes dark.", on: () => { sfx.powerDown(); setTimeout(() => scene && boom(W / 2, G() - 30, 40), 1300); }, draw: (p, a) => { ground(G()); drawBase(W / 2, G() + 2, 1.3, a > 1.3 ? 0 : 12, a > 1.3 ? 0 : 1); } };
  const LOSS = [
    [ // Lazy Locks
      { s: 4.4, say: "They didn't even break in. The door code was 123456.", on: () => setTimeout(() => scene && sfx.unlock(), 1500), draw: (p, a) => {
        ground(G()); const x = W / 2, y = G() - 74, o = ease((a - 1.5) * 3);
        cx.save(); cx.translate(x, y); cx.strokeStyle = "#d4af37"; cx.lineWidth = 12; cx.beginPath(); cx.save(); cx.translate(28, -26); cx.rotate(o * .7); cx.arc(-28, 0, 28, Math.PI, 0); cx.restore(); cx.stroke();
        cx.fillStyle = "#d4af37"; cx.beginPath(); cx.roundRect(-46, -26, 92, 74, 12); cx.fill(); cx.fillStyle = "#1a0508"; cx.beginPath(); cx.roundRect(-37, -6, 74, 28, 6); cx.fill();
        cx.fillStyle = o > 0 ? "#2fd16b" : "#ff8a80"; cx.font = "900 17px ui-monospace, monospace"; cx.textAlign = "center"; cx.textBaseline = "middle"; cx.fillText("123456".slice(0, Math.max(0, Math.floor(a / .22))), 0, 9); cx.restore();
        if (o > .9) big("CLICK.", y - 80, 24); } },
      { s: 4.4, say: "Now they live here. They ate the snacks. They read your chats.", on: () => sfx.over(), draw: (p, a) => { ground(G()); drawBase(W / 2, G() + 2, 1.35, 0); ["password", "qwerty", "letmein", "iloveyou"].forEach((l, i) => actFoe("pw", l, mix(-60, W * (.14 + i * .24), a / 1.4 - i * .15), G() - 14 - Math.abs(Math.sin(a * 6 + i * 1.3)) * 16, .72)); } },
    ],
    [ // Trap Sites
      { s: 4.4, say: "One wrong click. \"Congratulations! You are visitor number 1,000,000!\"", on: () => { for (let i = 0; i < 9; i++) setTimeout(() => scene && sfx.clink(), 300 + i * 280); }, draw: (p, a) => { ground(G()); drawBase(W / 2, G() + 2, 1.3, 30);
        [["You Won ₹1 Crore!", .5, .3], ["Free Phone!!!", .24, .16], ["Spin & Win", .76, .2], ["VIRUS FOUND!", .3, .42], ["99% OFF Today", .72, .46], ["Click Me Please", .5, .56], ["Allow cookies?", .22, .6], ["Allow more?", .78, .62], ["Verify Account", .5, .08]].forEach(([l, x, y], i) => { const q = (a - .3 - i * .28) * 6; if (q > 0) actFoe(i % 3 ? "site" : "popup", l, W * x, 24 + (G() - 30) * y * 1.35, Math.min(1.12, q)); }); } },
      { s: 4.2, say: "The village now has 47 toolbars and a new best friend: a prince with a parcel.", on: () => sfx.over(), draw: (p, a) => { ground(G()); drawBase(W / 2, G() + 2, 1.35, 0); for (let i = 0; i < 9; i++) { const y = G() - 6 - i * 19, q = ease((a - i * .16) * 4), cols = ["#39c0e8", "#e0a21e", "#9b7fd1"]; if (q <= 0) continue; cx.globalAlpha = q; cx.fillStyle = cols[i % 3]; cx.beginPath(); cx.roundRect(W / 2 - 96 + (i % 2) * 10, y - 15, 184, 16, 5); cx.fill(); cx.fillStyle = "#0b0508"; cx.font = "800 10px system-ui, sans-serif"; cx.textAlign = "left"; cx.textBaseline = "middle"; cx.fillText("Toolbar #" + (39 + i) + "   Search... 🔍", W / 2 - 84 + (i % 2) * 10, y - 6.5); cx.globalAlpha = 1; } } },
    ],
    [ // Fake Vaults
      { s: 4.4, say: "It said \"Trust me\". It had five stars. All five were from its own mom.", on: () => sfx.key(), draw: (p, a) => { ground(G()); actFoe("app", "TrustMeVault", W / 2, G() - 92 + Math.sin(a * 3) * 5, 1.9); for (let i = 0; i < 5; i++) if (a > .5 + i * .3) { cx.fillStyle = "#f3d27a"; cx.font = "28px system-ui, sans-serif"; cx.textAlign = "center"; cx.textBaseline = "middle"; cx.fillText("★", W / 2 + (i - 2) * 32, H * .14); } } },
      { s: 4.6, say: "By evening your secrets were on sale. Buy one, get one free.", on: () => sfx.over(), draw: (p, a) => { ground(G()); const y = G() - 4; cx.fillStyle = "#3b2a52"; cx.fillRect(W / 2 - 104, y - 44, 208, 48); cx.fillStyle = "#5b437d"; cx.fillRect(W / 2 - 112, y - 50, 224, 10);
        for (let i = 0; i < 8; i++) { cx.fillStyle = i % 2 ? "#fbf3ea" : "#9b7fd1"; cx.beginPath(); cx.moveTo(W / 2 - 112 + i * 28, y - 140); cx.lineTo(W / 2 - 84 + i * 28, y - 140); cx.lineTo(W / 2 - 84 + i * 28, y - 118); cx.arc(W / 2 - 98 + i * 28, y - 118, 14, 0, Math.PI); cx.fill(); }
        cx.fillStyle = "#3b2a52"; cx.fillRect(W / 2 - 108, y - 118, 6, 70); cx.fillRect(W / 2 + 102, y - 118, 6, 70);
        for (let i = 0; i < 5; i++) if (a > .4 + i * .35) egg(W / 2 + (i - 2) * 34, y - 64 - Math.max(0, .4 - (a - .4 - i * .35)) * 90, 1.4); cx.fillStyle = "#e6dbff"; cx.font = "900 15px system-ui, sans-serif"; cx.textAlign = "center"; cx.textBaseline = "middle"; cx.fillText("YOUR SECRETS: 50% OFF", W / 2, y - 20); } },
    ],
    [ // The Hackers
      { s: 4.4, say: "\"I'm in,\" says Phil, in a dark room, for no reason, wearing a hood.", on: () => { for (let i = 0; i < 12; i++) setTimeout(() => scene && sfx.clink(), i * 130); }, draw: (p, a) => { tint("rgba(0,20,8,.7)"); cx.font = "700 12px ui-monospace, monospace"; cx.textAlign = "center"; cx.textBaseline = "middle"; for (let c = 0; c < W / 16; c++) for (let k = 0; k < 9; k++) { const y = ((c * 71 + a * (90 + c % 5 * 25)) % (H + 120)) - k * 15; cx.fillStyle = `rgba(47,209,107,${.65 - k * .07})`; cx.fillText((c * 7 + k * 3 + Math.floor(a * 6)) % 2 ? "1" : "0", c * 16 + 8, y); }
        actFoe("hacker", "Phishy Phil", W / 2, H * .36, 2.1); if (a > 1.4) big("ACCESS GRANTED", G() - 22, Math.min(25, W / 13), "#2fd16b"); } },
      { s: 4.4, say: "They changed the locks. Then the Wi-Fi password. Monsters.", on: () => sfx.over(), draw: (p, a) => { ground(G()); drawBase(W / 2, G() + 2, 1.35, 0); [["Script Kiddie", .16], ["SQL Sam", .84], ["Keylogger Kev", .5]].forEach(([l, x], i) => actFoe("hacker", l, W * x, mix(-40, G() - (i === 2 ? 92 : 22), a - i * .25) + Math.sin(a * 5 + i) * 3, .85)); cx.strokeStyle = "#2fd16b"; cx.lineWidth = 4; cx.lineCap = "round"; for (let k = 1; k < 4; k++) { cx.globalAlpha = Math.floor(a * 3) % 4 >= k ? 1 : .2; cx.beginPath(); cx.arc(W / 2, H * .2, k * 13, Math.PI * 1.25, Math.PI * 1.75); cx.stroke(); } cx.globalAlpha = 1; } },
    ],
    [ // The Mega Breach
      { s: 4.8, say: "The Mega Breach opens wide. Every secret, every chat, every 2 a.m. search... gone.", on: () => { sfx.beam(); shake = .8; }, draw: (p, a) => { tint("rgba(120,0,10,.3)"); ground(G()); drawBase(W / 2, G() + 2, 1.15, 0); cx.fillStyle = `rgba(255,59,48,${.22 + Math.sin(a * 20) * .06})`; cx.beginPath(); cx.moveTo(W / 2 - 16, H * .24); cx.lineTo(W / 2 + 16, H * .24); cx.lineTo(W / 2 + 74, G()); cx.lineTo(W / 2 - 74, G()); cx.fill();
        for (let k = 0; k < 12; k++) { const q = (a * .55 + k / 12) % 1; egg(W / 2 + Math.sin(k * 2.4 + a * 2) * 54 * (1 - q), mix(G() - 20, H * .24, q), 1.2 * (1 - q * .6)); } actBoss(W / 2, H * .18, 1.05 + p * .18, 1, 0); } },
      { s: 4.4, who: "The Mega Breach", say: "\"Mmm. So THAT'S what you searched last night.\"", on: () => sfx.powerDown(), draw: (p, a) => { tint("rgba(120,0,10,.35)"); actBoss(W / 2 + Math.sin(a * 14) * 3, H * .38, Math.min(1.6, W / 215) + p * .1, 1, Math.sin(a * 1.6) * 150); if (a > 1.6) big("HA HA HA", H * .13 + Math.sin(a * 14) * 3, 26, "#ff6b5e"); } },
      { s: 5, say: "But in the ashes, one golden egg is still warm. Get up, hero. This isn't over.", on: () => setTimeout(() => scene && sfx.life(), 1700), draw: (p, a) => { ground(G()); drawBase(W * .76, G() + 2, .8, 0); const r = 30 + Math.sin(a * 3) * 8 + ease((a - 1.5) / 2) * 60, g = cx.createRadialGradient(W * .4, G() - 18, 4, W * .4, G() - 18, r); g.addColorStop(0, "rgba(243,210,122,.75)"); g.addColorStop(1, "rgba(243,210,122,0)"); cx.fillStyle = g; cx.fillRect(0, 0, W, H); egg(W * .4 + (a > 1.6 ? Math.sin(a * 26) * 1.5 : 0), G() - 18, 2.4); } },
    ],
  ];
  const WIN = [
    { s: 5, say: "The Mega Breach cracks open. The breach... has been breached. Its own password was \"password\".", on: () => { sfx.powerDown(); for (let i = 0; i < 5; i++) setTimeout(() => scene && boom(W * (.25 + Math.random() * .5), H * (.15 + Math.random() * .3), 26), 500 + i * 520); }, draw: (p, a) => { const f = ease((a - 3) / 1.6); actBoss(W / 2 + Math.sin(a * 40) * 4 * (1 - f), mix(H * .3, G() + 60, (a - 3) / 1.6), 1.15 * (1 - f * .4), 1, 0); if (a > 1.2) { cx.save(); cx.translate(W * .5, H * .5); cx.rotate(-.08); cx.fillStyle = "#fbf3ea"; cx.beginPath(); cx.roundRect(-92, -17, 184, 34, 6); cx.fill(); cx.fillStyle = "#800404"; cx.font = "900 14px ui-monospace, monospace"; cx.textAlign = "center"; cx.textBaseline = "middle"; cx.fillText("boss login: password", 0, 0); cx.restore(); } } },
    { s: 4.8, say: "Out pours every secret it ever swallowed. One by one, they find their way home.", on: () => sfx.life(), draw: (p, a) => { tint(`rgba(212,175,55,${.1 * p})`); ground(G()); drawBase(W / 2, G() + 2, 1.35, mix(20, 100, p)); for (let k = 0; k < 18; k++) { const q = a * .5 - k * .07; if (q > 0 && q < 1) egg(mix(W * ((k * 37 % 100) / 100), W / 2, q), mix(-20, G() - 34, q) + Math.sin(q * 9 + k) * 12 * (1 - q), 1.25 * (1 - q * .4)); } } },
    { s: 5, say: "The sun comes up. The shield holds. Your privacy is still yours, and only yours.", on: () => { sfx.victory(); burst(90); }, draw: (p, a) => { const g = cx.createLinearGradient(0, 0, 0, G()); g.addColorStop(0, `rgba(128,4,4,${p})`); g.addColorStop(1, `rgba(243,210,122,${.85 * p})`); cx.fillStyle = g; cx.fillRect(-10, -10, W + 20, H); cx.fillStyle = "#ffe9a8"; cx.beginPath(); cx.arc(W / 2, mix(G() + 70, G() - 70, p * 1.3), 62, 0, 7); cx.fill(); ground(G()); drawBase(W / 2, G() + 2, 1.3, 100); const an = a * 1.7 - 1.6; actShip(W / 2 + Math.cos(an) * W * .33, H * .24 + Math.sin(an) * 44, .85, Math.cos(an) * .35); } },
    { s: 5.2, say: "And up in the nest, something hatched. It already has a very strong password.", on: () => { sfx.mystery(); setTimeout(() => scene && (sfx.cheer(), burst(70)), 1900); }, draw: (p, a) => { ground(G()); const y = G() - 46, h = a > 1.9, j = h ? 0 : Math.sin(a * 24) * 2;
      actShip(W / 2, y + 8, 2, 0, 0); cx.save(); cx.translate(W / 2 + j, y - 22); if (!h) egg(0, 0, 3.4); else { const q = ease((a - 1.9) * 2.5), up = Math.abs(Math.sin(a * 5)) * 6 * q; cx.translate(0, -up);
        cx.fillStyle = "#ffd84d"; cx.beginPath(); cx.arc(0, -6, 23 * q, 0, 7); cx.fill(); cx.fillStyle = "#1a0508"; cx.beginPath(); cx.arc(-8, -10, 3, 0, 7); cx.arc(8, -10, 3, 0, 7); cx.fill(); cx.fillStyle = "#e08a1e"; cx.beginPath(); cx.moveTo(-5, -4); cx.lineTo(5, -4); cx.lineTo(0, 3); cx.fill();
        cx.strokeStyle = "#d4af37"; cx.lineWidth = 3.5; cx.beginPath(); cx.arc(0, -40, 7, Math.PI, 0); cx.stroke(); cx.fillStyle = "#800404"; cx.beginPath(); cx.roundRect(-11, -41, 22, 15, 4); cx.fill(); cx.fillStyle = "#f3d27a"; cx.beginPath(); cx.arc(0, -34, 2.6, 0, 7); cx.fill();
        cx.translate(0, up); const g = cx.createLinearGradient(-24, 0, 24, 30); g.addColorStop(0, "#f3d27a"); g.addColorStop(1, "#a8801f"); cx.fillStyle = g; cx.beginPath(); cx.moveTo(-24, 4); for (let k = 0; k <= 6; k++) cx.lineTo(-24 + k * 8, k % 2 ? 11 : 2); cx.quadraticCurveTo(22, 34, 0, 34); cx.quadraticCurveTo(-22, 34, -24, 4); cx.fill(); } cx.restore(); } },
  ];
  function playScene(beats, done) {
    state = "scene"; paintPause(); bits = []; confetti = []; pops = []; shake = 0; scene = { beats, i: -1, a: 0, done }; nextBeat();
    $("gMsg").textContent = "Tap for the next scene.";
  }
  function nextBeat() { const sc = scene; if (++sc.i >= sc.beats.length) return endScene(); sc.a = 0; bits = []; sc.beats[sc.i].on?.(); }
  function endScene() { const d = scene.done; scene = null; bits = []; shake = 0; d(); }
  function wrap(text, max) { const out = []; let l = ""; for (const w of text.split(" ")) { if (l && cx.measureText(l + " " + w).width > max) { out.push(l); l = w; } else l = l ? l + " " + w : w; } out.push(l); return out; }
  function drawScene() {
    const b = scene.beats[scene.i], a = scene.a; b.draw(Math.min(1, a / b.s), a);
    for (const p of bits) { cx.globalAlpha = Math.max(0, Math.min(1, p.t * 1.6)); cx.fillStyle = p.c; cx.fillRect(p.x, p.y, p.r * 1.4, p.r * 1.4); } cx.globalAlpha = 1;
    for (const c of confetti) { cx.save(); cx.globalAlpha = Math.max(0, Math.min(1, c.t)); cx.translate(c.x, c.y); cx.rotate(c.a); cx.fillStyle = c.c; cx.fillRect(-c.r, -c.r / 2, c.r * 2, c.r); cx.restore(); }
    // caption, typed out
    cx.font = "700 14px system-ui, sans-serif"; const lines = wrap(b.say, W - 52), h = 100, y0 = H - h - 8;
    cx.fillStyle = "rgba(18,4,10,.93)"; cx.strokeStyle = b.who ? "#ff3b30" : "#d4af37"; cx.lineWidth = 2; cx.beginPath(); cx.roundRect(10, y0, W - 20, h, 14); cx.fill(); cx.stroke();
    let left = Math.floor(a * 45), y = y0 + (b.who ? 34 : 22); cx.textAlign = "left"; cx.textBaseline = "middle";
    if (b.who) { cx.fillStyle = "#ff6b5e"; cx.font = "900 11px system-ui, sans-serif"; cx.fillText(b.who.toUpperCase(), 26, y0 + 15); cx.font = "700 14px system-ui, sans-serif"; }
    cx.fillStyle = "#fbf3ea"; for (const l of lines) { if (left <= 0) break; cx.fillText(l.slice(0, left), 26, y); left -= l.length; y += 19; }
    scene.beats.forEach((_, k) => { cx.fillStyle = k === scene.i ? "#f3d27a" : "rgba(251,243,234,.3)"; cx.beginPath(); cx.arc(26 + k * 11, H - 19, 3, 0, 7); cx.fill(); });
    cx.textAlign = "right"; cx.fillStyle = "rgba(251,243,234,.8)"; cx.font = "800 11px system-ui, sans-serif"; cx.fillText("TAP ▸", W - 26, H - 19);
    cx.fillStyle = "rgba(0,0,0,.6)"; cx.beginPath(); cx.roundRect(W - 70, 8, 62, 28, 14); cx.fill(); cx.fillStyle = "#fbf3ea"; cx.textAlign = "center"; cx.fillText("SKIP ▸▸", W - 39, 22.5);
  }
  function draw() {
    cx.save();
    if (shake > 0) cx.translate((Math.random() - .5) * shake * 14, (Math.random() - .5) * shake * 14);
    const bg = cx.createLinearGradient(0, 0, 0, H); bg.addColorStop(0, "#12040a"); bg.addColorStop(1, "#2a0a10");
    cx.fillStyle = bg; cx.fillRect(-10, -10, W + 20, H + 20);
    for (const s of stars) { cx.globalAlpha = .35 + s.z * .5; cx.fillStyle = s.z > .9 ? "#f3d27a" : "#fbf3ea"; cx.fillRect(s.x, s.y, s.z * 1.8, s.z * 1.8); }
    cx.globalAlpha = 1;
    if (state === "scene") { drawScene(); cx.restore(); return; }
    drawHome();
    for (const it of items) {
      const y = it.y + Math.sin(it.ph) * 4;
      if (it.type === "spark") { cx.fillStyle = "rgba(127,212,255,.25)"; cx.beginPath(); cx.arc(it.x, y, 13, 0, 7); cx.fill(); spark(it.x, y, .95, "#7fd4ff"); }
      else if (it.type === "shield") {
        cx.save(); cx.translate(it.x, y); cx.fillStyle = "rgba(127,212,255,.22)"; cx.beginPath(); cx.arc(0, 0, 23 + Math.sin(it.ph * 2) * 2, 0, 7); cx.fill();
        cx.fillStyle = "#2b9fd9"; cx.strokeStyle = "#e8f8ff"; cx.lineWidth = 2.5; cx.beginPath(); cx.moveTo(0, -14); cx.quadraticCurveTo(7, -9, 13, -9); cx.quadraticCurveTo(13, 8, 0, 15); cx.quadraticCurveTo(-13, 8, -13, -9); cx.quadraticCurveTo(-7, -9, 0, -14); cx.fill(); cx.stroke();
        cx.strokeStyle = "#fff"; cx.beginPath(); cx.moveTo(-5, 0); cx.lineTo(-1, 5); cx.lineTo(6, -4); cx.stroke(); cx.restore();
      }
      else if (it.type === "logo") {
        const sz = 32 + Math.sin(it.ph * 2) * 3;
        cx.save(); cx.strokeStyle = "#f3d27a"; cx.lineWidth = 2.5; cx.shadowColor = "rgba(243,210,122,.95)"; cx.shadowBlur = 14; cx.beginPath(); cx.arc(it.x, y, sz / 2 + 5, 0, 7); cx.stroke(); cx.shadowBlur = 0;
        cx.beginPath(); cx.roundRect(it.x - sz / 2, y - sz / 2, sz, sz, 8); cx.clip();
        if (logo.complete && logo.naturalWidth) cx.drawImage(logo, it.x - sz / 2, y - sz / 2, sz, sz); else { cx.fillStyle = "#800404"; cx.fill(); }
        cx.restore();
      } else {
        cx.font = "26px system-ui, 'Apple Color Emoji', 'Segoe UI Emoji', sans-serif"; cx.textAlign = "center"; cx.textBaseline = "middle";
        cx.fillStyle = "rgba(243,210,122,.25)"; cx.beginPath(); cx.arc(it.x, y, 20, 0, 7); cx.fill(); cx.fillStyle = "#fff"; cx.fillText("🔑", it.x, y);
      }
    }
    drawLaser();
    for (const r of rocks) drawRock(r);
    if (boss) drawBoss();
    for (const p of shots) { cx.fillStyle = "rgba(255,80,70,.35)"; cx.beginPath(); cx.arc(p.x, p.y, 8, 0, 7); cx.fill(); cx.fillStyle = "#ff6b5e"; cx.beginPath(); cx.arc(p.x, p.y, 4.5, 0, 7); cx.fill(); }
    for (const b of bullets) { cx.fillStyle = "rgba(243,210,122,.3)"; cx.fillRect(b.x - 3.5, b.y - 9, 7, 16); cx.fillStyle = "#ffe9a8"; cx.fillRect(b.x - 2, b.y - 8, 4, 14); }
    for (const p of bits) { cx.globalAlpha = Math.max(0, p.t * 1.6); cx.fillStyle = p.c; cx.fillRect(p.x, p.y, p.r, p.r); }
    cx.globalAlpha = 1;
    drawShip();
    for (const q of pops) { cx.globalAlpha = Math.max(0, Math.min(1, q.t)); cx.font = "800 14px system-ui, sans-serif"; cx.textAlign = "center"; cx.fillStyle = q.bad ? "#ff6b5e" : "#f3d27a"; const half = cx.measureText(q.text).width / 2 + 8; cx.fillText(q.text, Math.max(half, Math.min(W - half, q.x)), q.y); }
    cx.globalAlpha = 1;
    for (const c of confetti) { cx.save(); cx.globalAlpha = Math.min(1, c.t); cx.translate(c.x, c.y); cx.rotate(c.a); cx.fillStyle = c.c; cx.fillRect(-c.r, -c.r / 2, c.r * 2, c.r); cx.restore(); }
    if (party > 0 && state === "over") {
      const sc = 1 + Math.max(0, party - 2.6) * 1.5;
      cx.save(); cx.translate(W / 2, H * .3); cx.scale(sc, sc); cx.rotate(-.05); cx.textAlign = "center"; cx.textBaseline = "middle";
      cx.fillStyle = "#800404"; cx.beginPath(); cx.roundRect(-128, -44, 256, 88, 20); cx.fill(); cx.strokeStyle = "#d4af37"; cx.lineWidth = 4; cx.stroke();
      cx.fillStyle = "#f3d27a"; cx.font = "900 26px system-ui, sans-serif"; cx.fillText(won ? "VILLAGE SAVED! 🏆" : "NEW HIGH SCORE!", 0, -12);
      cx.fillStyle = "#fff"; cx.font = "800 22px system-ui, sans-serif"; cx.fillText("🏆 " + score, 0, 20); cx.restore();
    }
    if (state === "play" && banner > 0) {
      const w = WAVES[Math.min(wave, WAVES.length - 1)]; cx.globalAlpha = Math.min(1, banner); cx.textAlign = "center";
      if (w.boss) { cx.fillStyle = "rgba(255,59,48," + (.25 + Math.sin(t * 12) * .15) + ")"; cx.fillRect(0, H * .3 - 34, W, 70); }
      cx.fillStyle = w.boss ? "#ff6b5e" : "#f3d27a"; cx.font = "900 22px system-ui, sans-serif"; cx.fillText(w.boss ? "⚠ FINAL BOSS ⚠" : `WAVE ${wave + 1}: ${w.name.toUpperCase()}`, W / 2, H * .3);
      cx.fillStyle = "#fbf3ea"; cx.font = "700 13px system-ui, sans-serif"; cx.fillText(w.line, W / 2, H * .3 + 24); cx.globalAlpha = 1;
    }
    if (state !== "play" && state !== "paused" && state !== "count" && party <= 0) {
      cx.textAlign = "center"; cx.fillStyle = "#f3d27a"; cx.font = "900 24px system-ui, sans-serif"; cx.fillText(state === "over" ? (won ? "YOU SAVED THE VILLAGE!" : "GAME OVER") : "NEST DEFENDER", W / 2, H * .36);
      if (state !== "over") { cx.fillStyle = "rgba(251,243,234,.75)"; cx.font = "italic 600 12px system-ui, sans-serif"; cx.fillText("Guard the village. Nothing gets past the nest.", W / 2, H * .36 - 34); }
      else if (won) { cx.fillStyle = "rgba(251,243,234,.85)"; cx.font = "700 13px system-ui, sans-serif"; cx.fillText("The Mega Breach is down. Your privacy is safe. 🔒", W / 2, H * .36 - 34); }
      else if (wave > 0) { cx.fillStyle = "rgba(251,243,234,.75)"; cx.font = "700 13px system-ui, sans-serif"; cx.fillText(`You reached wave ${wave + 1}: ${WAVES[Math.min(wave, WAVES.length - 1)].name}`, W / 2, H * .36 - 34); }
      cx.fillStyle = "rgba(251,243,234,.8)"; cx.font = "700 13px system-ui, sans-serif"; cx.fillText(Math.floor(t * 2) % 2 ? "" : "TAP TO START", W / 2, H * .36 + 28);
    }
    cx.restore();
  }
  const addScore = (n) => { score += n; $("gScore").textContent = score; };
  function crack(who) {
    if (shield > 0) return;
    lives--; paintLives(); hurt = 1.6; shake = .5; sfx.hit(); haptic(70);
    explode(ship.x, ship.y - 6, 22, ["#f3d27a", "#fbf3ea", "#d63a2f"]);
    pops.push({ text: `${who} hit you! -1 life 💔`, x: W / 2, y: ship.y - 60, t: 1.5, bad: true });
    if (lives <= 0) { fell = "ship"; over(); }
  }
  function hurtBase(n, x) {
    if (shield > 0) { sfx.clink(); return; }
    base = Math.max(0, base - n); baseHit = .5;
    if (n > 2) { shake = Math.max(shake, .3); sfx.hit(); haptic(35); explode(x, H - 52, 14, ["#ff6b5e", "#d4af37", "#5a3a36"]); pops.push({ text: `Village hit! -${n} HP`, x: Math.max(60, Math.min(W - 60, x)), y: H - 78, t: 1, bad: true }); }
    if (base <= 0) { fell = "base"; over(); }
  }
  function bossStep(dt) {
    const b = boss; b.t += dt; b.flash = Math.max(0, b.flash - dt);
    if (b.dying) {
      b.dying -= dt; if (Math.random() < .5) explode(b.x + (Math.random() - .5) * b.w, b.y + (Math.random() - .5) * b.h, 10, ["#ff6b5e", "#d4af37", "#fbf3ea"]);
      if (Math.random() < .12) sfx.boom(true);
      if (b.dying <= 0) { boss = null; won = true; shots = []; items = []; rocks.forEach(r => explode(r.x, r.y, 10, ["#d4af37"])); rocks = []; addScore(1000); over(); }
      return;
    }
    const angry = b.hp < BOSS_HP / 2;
    b.y += (120 - b.y) * Math.min(1, dt * 1.2);
    b.ph += dt * (angry ? 1.25 : .8) * (b.charge > 0 || b.beam > 0 ? .25 : 1); b.x = W / 2 + Math.sin(b.ph) * (W / 2 - b.w / 2 - 6);
    // its big move: charge a beam at the base. Land BEAM_HITS shots in time to break it, but don't stay under it when it fires.
    if (b.beam > 0) { b.beam -= dt; if (shield <= 0 && hurt <= 0 && Math.abs(ship.x - b.x) < ship.w / 2 + 6) { crack("The beam"); if (state !== "play") return; } }
    else if (b.charge > 0) {
      b.charge -= dt;
      if (b.hits >= BEAM_HITS) { b.charge = 0; b.beamIn = angry ? 9 : 12; addScore(50); sfx.life(); haptic(30); pops.push({ text: "💥 Beam broken! +50", x: W / 2, y: H * .45, t: 1.5 }); }
      else if (b.charge <= 0) { b.beam = .8; b.beamIn = angry ? 9 : 12; sfx.beam(); shake = .7; hurtBase(25, b.x); if (state !== "play") return; }
    } else if ((b.beamIn -= dt) <= 0) { b.charge = BEAM_TIME; b.hits = 0; sfx.charge(); haptic([30, 50, 30]); }
    if (b.y > 60 && b.charge <= 0 && b.beam <= 0) {
      b.fire -= dt; b.spawn -= dt;
      if (b.fire <= 0) {
        b.fire = angry ? 1.5 : 2; sfx.zap();
        const spread = angry ? [-.45, -.15, .15, .45] : [-.3, 0, .3], base = Math.atan2(ship.y - b.y, ship.x - b.x);
        for (const d of spread) shots.push({ x: b.x, y: b.y + b.h * .3, vx: Math.cos(base + d) * 125, vy: Math.sin(base + d) * 125 });
      }
      if (b.spawn <= 0) { b.spawn = angry ? 2.1 : 2.8; spawnRock(true); }
    }
    for (const bl of bullets) {
      if (bl.gone || Math.abs(bl.x - b.x) > b.w / 2 - 10 || Math.abs(bl.y - b.y) > b.h * .55) continue;
      bl.gone = true; hitBoss(bl.x, bl.y); if (b.dying) break;
    }
  }
  function hitBoss(x, y) {
    const b = boss; b.hp--; b.hits++; b.flash = .05; addScore(5); sfx.bossHit(); explode(x, y, 4, ["#ff8a80", "#fbf3ea"]);
      if (b.hp === Math.floor(BOSS_HP / 2)) { pops.push({ text: "😡 The Mega Breach is furious!", x: W / 2, y: H * .4, t: 1.8, bad: true }); shake = .4; haptic(40); items.push({ type: "logo", x: b.x, y: b.y + 40, vy: 70, ph: 0 }); }
      if (b.hp <= 0) { b.dying = 1.8; b.charge = b.beam = 0; shots = []; shake = 1; haptic([60, 40, 60, 40, 120]); sfx.stopMusic(); }
  }
  function step(now) {
    const dt = Math.max(0, Math.min(0.033, (now - last) / 1000 || 0)); last = now; t += dt;
    for (const s of stars) { s.y += s.z * (state === "play" ? 60 : 20) * dt; if (s.y > H) { s.y = 0; s.x = Math.random() * W; } }
    baseHit = Math.max(0, baseHit - dt);
    if (scene) { scene.a += dt; if (scene.a > scene.beats[scene.i].s + 1.2) nextBeat(); }
    if (state === "play") {
      // auto-fire from the padlock cannon
      fireIn -= dt; rapid = Math.max(0, rapid - dt); shield = Math.max(0, shield - dt);
      if (fireIn <= 0) {
        if (rapid > 0) { bullets.push({ x: ship.x - 8, y: ship.y - 30 }, { x: ship.x + 8, y: ship.y - 30 }); fireIn = FIRE[wave] * (boss ? 1.45 : .75); }
        else { bullets.push({ x: ship.x, y: ship.y - 30 }); fireIn = FIRE[wave]; }
        sfx.pew();
      }
      for (const b of bullets) b.y -= 520 * dt;
      bullets = bullets.filter(b => b.y > -20 && !b.gone);
      // spawn
      rockIn -= dt; keyIn -= dt; logoIn -= dt; banner = Math.max(0, banner - dt); waveT += dt;
      if (!WAVES[wave].boss && waveT >= WAVE_LEN) {
        waveT = 0; wave++; addScore(50); base = Math.min(100, base + 20); pops.push({ text: "Wave cleared! Village +20 HP", x: W / 2, y: H * .45, t: 1.6 });
        if (WAVES[wave].boss) spawnBoss(); else { banner = 2.6; sfx.start(); }
      }
      const kind = WAVES[wave].kind;
      if (rockIn <= 0 && kind !== "boss") { spawnRock(); rockIn = { pw: Math.max(.6, 1.1 - t * .017), site: .82, app: .86, hacker: 1.1 }[kind] + Math.random() * .25; }
      if (boss) bossStep(dt); if (state !== "play") { finish(); return; }
      if (keyIn <= 0) { items.push({ type: "key", x: 30 + Math.random() * (W - 60), y: -20, vy: 80, ph: 0 }); keyIn = (boss ? 13 : 11) + Math.random() * 4; }
      if (logoIn <= 0) { items.push({ type: "logo", x: 30 + Math.random() * (W - 60), y: -20, vy: 70, ph: 0 }); logoIn = 25; }
      if ((shieldIn -= dt) <= 0) { items.push({ type: "shield", x: 30 + Math.random() * (W - 60), y: -20, vy: 78, ph: 0 }); shieldIn = 21 + Math.random() * 4; }
      // move rocks, shots hit rocks
      const popups = [];
      const strike = (r, n) => { // damage an enemy; destroyed ones may drop a spark of energy
        r.hp -= n; r.flash = .08;
        if (r.hp > 0) { sfx.clink(); explode(r.x, r.y, 6, ["#fbf3ea"]); return; }
        r.gone = true; addScore(10 * r.max); sfx.boom(r.big); haptic(r.big ? 25 : 10);
        explode(r.x, r.y, r.big ? 26 : 16, ["#ff8a80", "#d4af37", "#5a3a36", "#fbf3ea"]);
        pops.push({ text: r.quip, x: r.x, y: r.y, t: 1.1 });
        if (laser <= 0) items.push({ type: "spark", x: r.x, y: r.y, x0: r.x, y0: r.y, k: 0, ph: 0 });
        if (r.kind === "site" && Math.random() < .3) popups.push({ x: r.x, y: r.y, dir: -1 }, { x: r.x, y: r.y, dir: 1 });
      };
      if (laser > 0) { // burns everything in its column
        laser -= dt; laserTick -= dt; if (boss?.dying) { laser = 0; sfx.stopLaser(); }
        if (laserTick <= 0) {
          laserTick = boss ? .25 : .14;
          for (const r of rocks) if (!r.gone && r.y < ship.y - 20 && Math.abs(r.x - ship.x) < 20 + r.r * .7) strike(r, 1);
          if (boss && !boss.dying && Math.abs(boss.x - ship.x) < boss.w / 2) hitBoss(ship.x, boss.y + 20);
        }
        shots = shots.filter(p => Math.abs(p.x - ship.x) > 30 || p.y > ship.y);
      }
      for (const r of rocks) {
        r.bounce = Math.max(0, (r.bounce || 0) - dt); r.y += (r.bounce > 0 ? -190 : r.vy) * dt; r.rot += r.vr * dt; r.flash = Math.max(0, r.flash - dt); r.ph += dt;
        if (r.kind === "hacker") {
          r.x = r.x0 + Math.sin(r.ph * 1.6) * 40; r.fire -= dt;
          if (r.fire <= 0 && r.y > 20 && r.y < H * .6) { r.fire = 2.8 + Math.random(); const a = Math.atan2(ship.y - r.y, ship.x - r.x); shots.push({ x: r.x, y: r.y + 10, vx: Math.cos(a) * 150, vy: Math.sin(a) * 150 }); sfx.zap(); }
        } else r.x += r.vx * dt;
        if (r.x < r.r || r.x > W - r.r) { r.vx = Math.abs(r.vx) * (r.x < r.r ? 1 : -1); }
        for (const b of bullets) {
          if (b.gone || Math.hypot(b.x - r.x, b.y - r.y) > r.r) continue;
          b.gone = true; strike(r, 1); break;
        }
        // the shield smashes whatever touches it: 3 damage, and survivors bounce back up
        if (!r.gone && shield > 0 && (r.y > H - 78 || (Math.abs(r.x - ship.x) < ship.w / 2 + r.r * .6 && Math.abs(r.y - ship.y) < 40 + r.r * .5))) { strike(r, 3); if (!r.gone) { r.y -= 14; r.bounce = .55; } }
        // touching the ship costs a life; getting past it hurts the base
        if (!r.gone && hurt <= 0 && r.y + r.r * .7 > ship.y - 26 && r.y - r.r < ship.y + 20 && Math.abs(r.x - ship.x) < ship.w / 2 + r.r * .6) {
          r.gone = true; crack(`"${r.label}"`); if (state !== "play") break;
        }
        if (!r.gone && r.y > H - 58) { r.gone = true; hurtBase(ENEMY_DAMAGE, r.x); if (state !== "play") break; }
      }
      for (const q of popups) spawnRock(true, q);
      if (state !== "play") { finish(); return; }
      rocks = rocks.filter(r => !r.gone);
      if (state === "play") for (const p of shots) {
        p.x += p.vx * dt; p.y += p.vy * dt;
        if (shield > 0 && ((Math.abs(p.x - ship.x) < ship.w / 2 + 12 && Math.abs(p.y - ship.y) < 40) || p.y > H - 72)) { p.gone = true; sfx.clink(); bullets.push({ x: p.x, y: p.y - 8 }); continue; } // the shield sends shots back
        if (hurt <= 0 && Math.abs(p.x - ship.x) < ship.w / 2 - 15 && p.y > ship.y - 30 && p.y < ship.y + 18) { p.gone = true; crack(boss ? "The boss's shot" : "A hacker's shot"); if (state !== "play") break; }
        if (!p.gone && p.y > H - 50 && p.x > 0 && p.x < W) { p.gone = true; hurtBase(1, p.x); if (state !== "play") break; }
        if (p.x < -10 || p.x > W + 10 || p.y < -20) p.gone = true;
      }
      shots = shots.filter(p => !p.gone);
      // energy pickups: fly into them
      for (const it of items) {
        it.ph += dt * 3;
        if (it.type === "spark") { // flies to the energy bar by itself
          it.k += dt * 1.8; it.x = mix(it.x0, W * .8, it.k); it.y = it.y0 + (H - 16 - it.y0) * Math.min(1, it.k * it.k);
          if (it.k >= 1) { it.gone = true; const was = energy; if (laser <= 0) energy = Math.min(100, energy + (boss ? BOSS_SPARK : SPARK)); if (was < 100 && energy >= 100) { sfx.best(); haptic(30); pops.push({ text: "⚡ MAX POWER! Fire your Laser Beam", x: W / 2, y: ship.y - 70, t: 2 }); } }
          continue;
        }
        it.y += it.vy * dt;
        if (Math.abs(it.x - ship.x) < ship.w / 2 + 12 && Math.abs(it.y - (ship.y - 8)) < 30) {
          it.gone = true;
          const say = (text, time = 1.3) => pops.push({ text, x: W / 2, y: ship.y - 70, t: time });
          if (it.type === "key") { rapid = 5; addScore(5); sfx.key(); haptic(15); say("🔑 Double shooter!"); }
          else if (it.type === "shield") { shield = SHIELD_TIME; addScore(10); sfx.life(); haptic(25); say("🛡️ Shield up! Ship and village are safe"); }
          else { const more = lives < MAX_LIVES, fix = base < 100; if (more) lives++; base = Math.min(100, base + 15); paintLives(); addScore(10); sfx.life(); haptic(25); say(more && fix ? "❤️ +1 life, village +15 HP" : more ? "❤️ +1 life!" : fix ? "🔧 Village +15 HP" : "All full! +10", 1.5); }
          explode(it.x, it.y, 14, ["#f3d27a", "#d4af37", "#fbf3ea"]);
        }
        if (it.y > H + 30) it.gone = true;
      }
      items = items.filter(i => !i.gone);
      hurt = Math.max(0, hurt - dt);
      if (!passed && startBest > 0 && score > startBest) { passed = true; burst(40); sfx.best(); pops.push({ text: "🏆 New best! Keep going!", x: W / 2, y: H * .45, t: 1.8 }); haptic(30); }
    }
    finish();
    function finish() {
    shake = Math.max(0, shake - dt);
    for (const p of bits) { p.x += p.vx * dt; p.y += p.vy * dt; p.t -= dt; } bits = bits.filter(p => p.t > 0);
    for (const q of pops) { q.y -= 36 * dt; q.t -= dt; } pops = pops.filter(q => q.t > 0);
    for (const c of confetti) { c.x += c.vx * dt; c.y += c.vy * dt; c.vy += 600 * dt; c.vx *= .99; c.a += c.va * dt; c.t -= dt; } confetti = confetti.filter(c => c.t > 0 && c.y < H + 20);
    if (party > 0) party -= dt;
    draw();
    if ($("gameDlg").open) raf = requestAnimationFrame(step);
    }
  }
  // Pause: everything freezes, sound too. Going back counts 3, 2, 1 so nobody gets hit straight away.
  let countTimer = 0;
  const PLAY_ICON = '<svg viewBox="0 0 24 24"><path d="M8 5l11 7-11 7z" fill="currentColor"/></svg>', PAUSE_ICON = '<svg viewBox="0 0 24 24"><path d="M8 5v14M16 5v14" stroke-width="3.5"/></svg>';
  function paintPause() {
    const stopped = state === "paused" || state === "count", b = $("gPause");
    b.classList.toggle("hidden", state !== "play" && !stopped);
    b.innerHTML = stopped ? PLAY_ICON : PAUSE_ICON; b.setAttribute("aria-label", stopped ? "Continue" : "Pause"); b.title = (stopped ? "Continue" : "Pause") + " (P)";
  }
  function veil(big, small) {
    draw(); cx.save(); cx.fillStyle = "rgba(6,2,4,.66)"; cx.fillRect(0, 0, W, H);
    cx.textAlign = "center"; cx.textBaseline = "middle"; cx.fillStyle = "#f3d27a"; cx.font = "800 40px Inter, system-ui, sans-serif"; cx.fillText(big, W / 2, H / 2 - 12);
    cx.fillStyle = "#fbf3ea"; cx.font = "500 15px Inter, system-ui, sans-serif"; cx.fillText(small, W / 2, H / 2 + 26); cx.restore();
  }
  function pause() {
    if (state !== "play" && state !== "count") return;
    clearTimeout(countTimer); cancelAnimationFrame(raf); state = "paused"; sfx.hold(true); paintPause(); veil("PAUSED", "Tap to continue"); haptic(10);
  }
  function resume(n = 3) {
    if (state !== "paused" && state !== "count") return;
    state = "count"; paintPause();
    if (n) { veil(String(n), "Get ready"); countTimer = setTimeout(() => resume(n - 1), 600); return; }
    state = "play"; sfx.hold(false); paintPause(); last = performance.now(); raf = requestAnimationFrame(step);
  }
  const unpause = () => { clearTimeout(countTimer); sfx.hold(false); };
  $("gPause").onclick = () => { $("gPause").blur(); if (state === "paused") resume(); else pause(); };
  document.addEventListener("visibilitychange", () => { if (document.hidden) pause(); }); // a call or another app: wait for the player
  function over() {
    haptic(60); sfx.stopMusic(); sfx.stopLaser();
    const nb = score > best; if (nb) { best = score; try { localStorage.setItem(GAME_BEST_KEY, String(best)); } catch {} }
    $("gBest").textContent = best;
    playScene(won ? WIN : [fell === "base" ? baseDown : shipDown, ...LOSS[wave]], () => {
      state = "over"; (won ? sfx.victory : nb && score > 0 ? sfx.best : sfx.over)();
      if (won) { party = 3; burst(140); $("gMsg").textContent = `🏆 You beat The Mega Breach! Score: ${score}${nb ? " (new best!)" : ""}. NandNest salutes you. Tap to play again.`; }
      else if (nb && score > 0) { party = 3; burst(120); haptic(80); $("gMsg").textContent = `🎉 New high score: ${score}! ${pick(BEST_LINES)} Tap to play again.`; }
      else $("gMsg").textContent = `Score: ${score}. ${pick(GAME_OVER_LINES)} Tap to play again.`;
    });
  }
  function start() { sfx.wake(); sfx.start(); reset(); state = "play"; paintPause(); sfx.music("main"); $("gMsg").textContent = "Drag to fly. Your ship shoots by itself. Don't let anything reach the Nest Village!"; }
  const moveTo = (clientX) => { const r = cv.getBoundingClientRect(); ship.x = Math.max(ship.w / 2, Math.min(W - ship.w / 2, clientX - r.left)); };
  cv.addEventListener("pointerdown", (e) => {
    e.preventDefault(); sfx.wake();
    if (scene) { // tap = next, SKIP = to the end; a tap left over from playing is ignored
      const r = cv.getBoundingClientRect(); if (e.clientX - r.left > W - 78 && e.clientY - r.top < 44) return endScene();
      return scene.a > .4 ? nextBeat() : undefined;
    }
    if (state === "paused") return resume();
    if (state === "count") return;
    if (state === "play" && energy >= 100) { const r = cv.getBoundingClientRect(), b = LB(), hit = Math.hypot(e.clientX - r.left - b.x, e.clientY - r.top - b.y) < b.r + 8; if (hit || !e.isPrimary || e.pointerType === "mouse") { fireLaser(); return; } }
    if (!e.isPrimary) return;
    if (state === "ready") return playScene(OPENING, start); // the story plays once each time the game is opened
    if (state !== "play") { if (state === "over" && party > 1.5) return; start(); } moveTo(e.clientX); });
  cv.addEventListener("pointermove", (e) => { if (state === "play" && e.isPrimary) moveTo(e.clientX); });
  addEventListener("keydown", (e) => { if (!$("gameDlg").open) return; if (/^p$/i.test(e.key) && !e.repeat) return state === "paused" ? resume() : pause(); if (e.key === " " && state === "paused") { e.preventDefault(); return resume(); } if (state !== "play") return; if (e.key === " ") { e.preventDefault(); fireLaser(); } if (e.key === "ArrowLeft") ship.x = Math.max(ship.w / 2, ship.x - 26); if (e.key === "ArrowRight") ship.x = Math.min(W - ship.w / 2, ship.x + 26); });
  const INTRO = "Guard the Nest Village! 🔑 double shooter, 🛡️ shield, destroy enemies to charge your Laser Beam ⚡, NandNest logo = life + village HP.";
  let backToNest = true;
  window.playGame = (fromNest = true) => {
    backToNest = fromNest; $("nestDlg").close(); $("gameDlg").showModal();
    requestAnimationFrame(() => { unpause(); size(); reset(); state = "ready"; paintPause(); $("gBest").textContent = best; $("gMsg").textContent = INTRO; last = performance.now(); cancelAnimationFrame(raf); raf = requestAnimationFrame(step); });
  };
  $("gameBtn").onclick = () => playGame(true);
  $("gameClose").onclick = () => $("gameDlg").close();
  const paintMute = () => { $("gMute").textContent = sfx.muted ? "🔇" : "🔊"; $("gMute").setAttribute("aria-label", sfx.muted ? "Sound off" : "Sound on"); };
  $("gMute").onclick = () => { sfx.toggle(); sfx.wake(); paintMute(); if (!sfx.muted) sfx.key(); }; paintMute();
  $("gameDlg").addEventListener("close", () => { cancelAnimationFrame(raf); unpause(); state = "ready"; paintPause(); scene = null; sfx.stopMusic(); sfx.stopLaser(); setTimeout(() => { if (backToNest && session && !$("nestDlg").open) $("nestDlg").showModal(); }, 50); });
})();

// ---------- first-time tour: points at each thing where it lives ----------
// v2: people who saw the first tour get this one once too, because much has been added since. They can skip it.
const TOUR_KEY = "nandnest.tour.v2", OLD_TOUR_KEY = "nandnest.tour.v1";
function startTour(replay) {
  if (document.querySelector(".tour") || $("vaultView").classList.contains("hidden")) return;
  const back = !replay && !!localStorage.getItem(OLD_TOUR_KEY), row = (p) => document.querySelector(`#menuHome [data-panel=${p}]`);
  const loginRow = () => [...document.querySelectorAll("#list .item:not(.typed)")].map(x => x.closest(".swipe")).find(Boolean);
  const steps = [
    { on: back, center: true, title: "NandNest has grown", text: "Cards, sharing, a lost phone lock and more. Here's a quick look at where everything lives now." },
    { el: () => $("addBtn"), title: "Save more than logins", text: "Tap + Add to save a login, bank card, ID or Wi-Fi. Wi-Fi gets a QR code for guests, and cards and IDs remind you before they expire." },
    { el: () => $("search"), title: "Find anything", text: "Type a name, like Instagram or Passport, and it pops up. Star the ones you use most to keep them near the top." },
    { el: loginRow, title: "Copy in one tap", text: "Tap Copy password, then paste it where you log in. Shortcut: swipe right to copy, or left to edit.", nudge: true },
    { el: () => loginRow()?.querySelector('[title="Share this login"]'), title: "Share a login safely", text: "This makes a private link and a separate code. You choose how long it works, and you can cancel it before it's opened." },
    { on: !loginRow(), el: () => $("list").querySelector(".empty") || $("list"), title: "Your logins show up here", text: "Copy a password in one tap, or tap the share icon to send one login with a private link and a separate code." },
    { el: () => $("syncBadge"), title: "Use it on all your devices", text: syncIsOn(session?.data)
        ? "Sync is on. To add your phone or laptop, tap here, then Link a new device, and scan the QR code with NandNest there."
        : "Tap here and Turn on sync (one tap, no account). Then Link a new device shows a QR code: scan it with NandNest on your phone or laptop." },
    { menu: true, el: () => $("healthBtn"), title: "Fix weak passwords", text: "Health check finds weak, reused and leaked passwords. Then Fix my passwords helps you change them one by one." },
    { menu: true, el: () => row("devGroup"), title: "Lost a phone?", text: "Once your devices are linked, open Sync here and tap I lost it. The next time NandNest opens there with internet, it erases itself." + (IS_ANDROID ? " Autofill, passkeys and fingerprint unlock are here too." : "") },
    { menu: true, el: () => row("safeGroup"), title: "Never get locked out", text: "Keep your recovery key safe: it's the only way back in if you forget your vault password. Backups and the extra second lock are here too." },
    { el: () => document.querySelector("#vaultView .top h1"), title: "Only you hold the key", text: "Everything is locked with your vault password. Nobody else can open it, not even us, and NandNest locks itself after 5 minutes. See this tour again in Menu, Around the Nest." },
  ].filter(s => s.on !== false && (s.center || s.el()));
  if (!steps.length) return;
  window.scrollTo(0, 0);
  const t = document.createElement("div"); t.className = "tour";
  t.innerHTML = '<div class="tour-hole"></div><div class="tour-tip" role="dialog" aria-live="polite"><div class="tour-dots"></div><strong></strong><p></p><div class="tour-row"><button type="button" class="tour-skip"' + (replay || back ? "" : " hidden") + '>Skip</button><button type="button" class="tour-next primary">Next</button></div></div>';
  document.body.appendChild(t);
  const hole = t.querySelector(".tour-hole"), tip = t.querySelector(".tour-tip"), dots = t.querySelector(".tour-dots");
  dots.innerHTML = steps.map(() => "<i></i>").join("");
  let i = 0;
  // Some steps point inside the menu. It's opened behind the tour (not as a modal, which would block the tour's buttons).
  const menu = (on) => { const m = $("menuDlg"); if (on === m.classList.contains("intour")) return; if (on) { menuShow(null); m.classList.add("intour"); m.show(); m.scrollTop = 0; } else { m.close(); setTimeout(() => m.classList.remove("intour"), 200); } };
  const esc = (e) => { if (e.key === "Escape") { e.preventDefault(); end(); } };
  const end = () => { if (window.endTour !== end) return; window.endTour = null; localStorage.setItem(TOUR_KEY, "1"); menu(false); t.classList.add("out"); setTimeout(() => t.remove(), 200); removeEventListener("resize", place); removeEventListener("keydown", esc, true); };
  window.endTour = end; addEventListener("keydown", esc, true);
  function place() {
    const s = steps[i], pad = 6;
    tip.classList.toggle("mid", !!s.center); t.classList.toggle("dim", !!s.center);
    if (s.center) { hole.style.cssText = `left:50%;top:50%;width:0;height:0`; tip.style.top = ""; tip.style.bottom = ""; tip.classList.remove("up"); return; }
    const el = s.el(); if (!el) return; // the list was redrawn without it
    const r = el.getBoundingClientRect();
    hole.style.cssText = `left:${r.left - pad}px;top:${r.top - pad}px;width:${r.width + pad * 2}px;height:${r.height + pad * 2}px`;
    const below = r.top + r.height / 2 < innerHeight / 2;
    tip.style.top = below ? `${r.bottom + 16}px` : ""; tip.style.bottom = below ? "" : `${innerHeight - r.top + 16}px`;
    tip.classList.toggle("up", below);
    const b = tip.getBoundingClientRect(); // never let the text run off a small screen
    if (b.top < 8) { tip.style.bottom = ""; tip.style.top = "8px"; } else if (b.bottom > innerHeight - 8) { tip.style.top = ""; tip.style.bottom = "8px"; }
  }
  function go(n) {
    i = n; const s = steps[i]; menu(!!s.menu);
    document.querySelectorAll(".item.tnudge").forEach(c => { c.classList.remove("tnudge"); c.parentElement.classList.remove("toright"); }); // the swipe demo moves the row
    setTimeout(() => window.endTour === end && place(), 300); // once everything has settled
    if (s.menu) s.el()?.scrollIntoView({ block: "nearest" });
    tip.querySelector("strong").textContent = s.title; tip.querySelector("p").textContent = s.text; tip.classList.toggle("teaser", !!s.teaser);
    [...dots.children].forEach((d, k) => d.classList.toggle("on", k === i));
    t.querySelector(".tour-next").textContent = i === steps.length - 1 ? "Got it" : "Next";
    place(); tip.classList.remove("pop"); void tip.offsetWidth; tip.classList.add("pop");
    if (s.nudge) { const rowEl = s.el(), c = rowEl?.querySelector(".item"); if (c) { c.classList.remove("tnudge"); void c.offsetWidth; c.classList.add("tnudge"); rowEl.classList.add("toright"); setTimeout(() => { c.classList.remove("tnudge"); rowEl.classList.remove("toright"); }, 1700); } }
    haptic(8);
  }
  t.querySelector(".tour-next").onclick = () => i < steps.length - 1 ? go(i + 1) : (end(), setTimeout(() => toast(pick(TOUR_END_LINES)), 250));
  t.querySelector(".tour-skip").onclick = end;
  t.addEventListener("click", e => { if (e.target === t || e.target === hole) (i < steps.length - 1 ? go(i + 1) : end()); });
  addEventListener("resize", place);
  go(0);
}
$("tourBtn").onclick = () => { $("menuDlg").close(); setTimeout(() => startTour(true), 260); };

// ---------- pull down on the list: fresh funny line (and a sync, if it's on) ----------
(() => {
  const ind = document.createElement("div"); ind.className = "ptr"; ind.innerHTML = '<img src="icon.svg" alt="">'; document.body.appendChild(ind);
  let y0 = 0, x0 = 0, dy = 0, on = false, live = false, busy = false; const T = 72, list = $("list");
  const back = () => { list.style.transition = "transform .42s cubic-bezier(.34,1.3,.64,1)"; list.style.transform = ""; };
  const can = () => !busy && !$("vaultView").classList.contains("hidden") && !document.querySelector("dialog[open], .tour") && window.scrollY <= 0;
  const top = () => { const t = document.querySelector("#vaultView .top"); return t ? t.getBoundingClientRect().bottom : 0; };
  addEventListener("touchstart", e => { on = e.touches.length === 1 && can() && !e.target.closest("input, textarea, select"); live = false; dy = 0; if (on) { y0 = e.touches[0].clientY; x0 = e.touches[0].clientX; } }, { passive: true });
  addEventListener("touchmove", e => {
    if (!on) return;
    const my = e.touches[0].clientY - y0, mx = e.touches[0].clientX - x0;
    if (!live) { if (my > 10 && my > Math.abs(mx) * 1.5 && window.scrollY <= 0) { live = true; ind.style.top = top() + "px"; ind.classList.add("on"); } else if (Math.abs(my) > 10 || Math.abs(mx) > 10) { on = false; return; } }
    if (!live) return;
    e.preventDefault();
    dy = Math.min(140, my * .55);
    const p = Math.min(1, dy / T);
    ind.style.transform = `translate(-50%, ${dy / 2 - 8}px) rotate(${p * 300}deg) scale(${.55 + p * .45})`; ind.style.opacity = String(p);
    list.style.transition = "none"; list.style.transform = `translateY(${dy}px)`;
    ind.classList.toggle("ready", dy >= T); if (dy >= T && !ind.dataset.buzz) { haptic(10); ind.dataset.buzz = "1"; } if (dy < T) delete ind.dataset.buzz;
  }, { passive: false });
  const end = () => {
    if (!on) return; on = false; if (!live) return; live = false; delete ind.dataset.buzz;
    if (dy >= T) {
      busy = true; ind.classList.add("spin"); ind.style.transform = `translate(-50%, ${T / 2 - 8}px)`;
      list.style.transition = "transform .25s ease-out"; list.style.transform = `translateY(${T}px)`;
      freshLines(); if (session) { render(); if (syncIsOn(session.data)) syncNow(); }
      setTimeout(() => { back(); ind.classList.remove("spin", "ready"); ind.style.transform = "translate(-50%, -46px) scale(.55)"; ind.style.opacity = "0"; setTimeout(() => { ind.classList.remove("on"); busy = false; }, 260); }, 750);
    } else { back(); ind.style.transform = "translate(-50%, -46px) scale(.55)"; ind.style.opacity = "0"; ind.classList.remove("ready"); setTimeout(() => ind.classList.remove("on"), 260); }
  };
  addEventListener("touchend", end); addEventListener("touchcancel", end);
})();

// ---------- X close button on sheets + "Discard changes?" so nobody loses what they typed ----------
const X_DLGS = ["entryDlg", "genDlg", "healthDlg", "fixDlg", "lostDlg", "pwDlg", "syncDlg", "joinDlg", "recoverDlg", "rkDlg", "bioDlg", "skDlg", "addDlg", "itemDlg", "viewDlg", "shareDlg", "gotDlg"];
const snap = d => [...d.querySelectorAll("input, textarea, select")].map(i => i.type === "checkbox" || i.type === "radio" ? i.checked : i.value).join("\u0001");
const isDirty = d => d.querySelector("form") && d.id !== "genDlg" && d._snap != null && snap(d) !== d._snap;
async function tryClose(d) {
  if (!d || !d.open) return;
  if (isDirty(d)) {
    const discard = await confirmBox("Discard changes?", "You've typed something here. If you close now, it won't be saved.", "Discard", "Keep editing");
    if (!discard) return false;
  }
  const back = d._fromMenu; d._fromMenu = null; d.close();
  if (back) openMenu(back.panel);
  return true;
}
window.nandnestTryClose = tryClose; window.isDirtySheet = isDirty;
for (const id of X_DLGS) {
  const d = $(id); if (!d) continue;
  const b = document.createElement("button"); b.type = "button"; b.className = "xclose"; b.setAttribute("aria-label", "Close"); b.title = "Close"; b.innerHTML = ICON.close;
  b.onclick = () => tryClose(d);
  (d.querySelector(".card") || d).prepend(b);
}
// remember what the form held when it opened
(() => { const P = HTMLDialogElement.prototype, sm = P.showModal;
  P.showModal = function () { const r = sm.call(this); const d = this; d._snap = null; setTimeout(() => { if (d.open) d._snap = snap(d); }, 0); return r; }; })();
