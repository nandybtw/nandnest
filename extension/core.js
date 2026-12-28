"use strict";
/*
 * NandNest core: shared by the web app, the Chrome extension (popup + background) and the Android app.
 * Security design (see README for the full version):
 *  - Key: PBKDF2-HMAC-SHA256, 600,000 iterations, random 16-byte salt, from the vault password,
 *    mixed with a random second key kept on your devices if the second lock is on.
 *  - Cipher: AES-256-GCM with a fresh random 12-byte IV on every save. GCM also detects tampering
 *    and a wrong vault password (decryption fails).
 *  - Only the encrypted blob is stored (localStorage). The vault password and key never leave memory,
 *    and the key is marked non-extractable.
 *  - Network access is limited to the NandNest sync server and api.github.com (optional sync) and api.pwnedpasswords.com (leak check,
 *    only when asked, sending just a 5-character SHA-1 prefix: k-anonymity).
 */
const APP_BUILD = 24; // raise with every release; tools/build-extension.sh copies it to version.json
const STORE_KEY = "myvault.v1";
const KDF_ITERATIONS = 600000;
const AUTO_LOCK_MS = 5 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 100 * 1000;
const enc = new TextEncoder(), dec = new TextDecoder();
// ---------- crypto ----------
const b64 = {
  to: (buf) => { let s = ""; const b = new Uint8Array(buf); for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s); },
  from: (str) => Uint8Array.from(atob(str), c => c.charCodeAt(0)),
};
// ---------- light / dark (a display preference, not secret) ----------
const THEME_KEY = "nandnest.theme";
function themePref() { try { return localStorage.getItem(THEME_KEY) || "system"; } catch { return "system"; } }
function applyTheme() {
  const pref = themePref(), sysDark = window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches;
  const dark = pref === "dark" || (pref === "system" && sysDark);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  const m = document.querySelector('meta[name="theme-color"]'); if (m) m.content = dark ? "#000000" : "#800404";
  window.dispatchEvent(new Event("nandnest-theme"));
}
function setThemePref(p) { try { localStorage.setItem(THEME_KEY, p); } catch {} applyTheme(); }
if (typeof document !== "undefined") { applyTheme(); if (window.matchMedia) matchMedia("(prefers-color-scheme: dark)").addEventListener("change", applyTheme); }
// In the extension the raw key bytes are handed to the background worker (chrome.storage.session,
// memory only, cleared when the browser closes) so it can fill and save logins while unlocked.
const IS_EXT = typeof chrome !== "undefined" && !!(chrome.runtime && chrome.runtime.id && chrome.storage);
// Low-end phones get "lite glass" (no blur on list cards) so scrolling stays smooth.
try { const m = navigator.deviceMemory, c = navigator.hardwareConcurrency; if ((m && m <= 2) || (c && c <= 4) || /[?&]lite=1/.test(location.search)) document.documentElement.classList.add("lite"); } catch {}
const IS_ANDROID = typeof NandNestAndroid !== "undefined"; // the Android app (WebView bridge)
const RAW = new WeakMap();
async function keyFromRaw(raw) {
  const key = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  if (IS_EXT || IS_ANDROID) RAW.set(key, new Uint8Array(raw));
  return key;
}
async function deriveRaw(password, salt, iterations) {
  const base = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, base, 256));
}
async function deriveKey(password, salt, iterations) {
  const raw = await deriveRaw(password, salt, iterations);
  const key = await keyFromRaw(raw);
  raw.fill(0);
  return key;
}
// ---------- second lock (optional) ----------
// A random 128-bit second key, kept on your devices and never sent to the sync server. With it on, the vault key
// is HKDF(PBKDF2(vault password), second key), so the synced copy and backup files can't be opened with the
// vault password alone. It doesn't protect against someone who controls one of your devices: the key is there.
// data.sk = { id, secret } inside the vault; the blob carries only the id, so a device knows which key it needs.
const SK_KEY = "nandnest.sk";
async function newSecondKey() { return secondKeyFrom(crypto.getRandomValues(new Uint8Array(16))); }
async function secondKeyFrom(bytes) {
  const h = await crypto.subtle.digest("SHA-256", new Uint8Array([...enc.encode("nandnest-sk-id"), ...bytes]));
  return { id: b64.to(new Uint8Array(h).slice(0, 6)), secret: b64.to(bytes) };
}
async function mixSecondKey(raw, secret) {
  const base = await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: b64.from(secret), info: enc.encode("nandnest-second-lock-1") }, base, 256));
}
// This device's copy of the second key.
const skStore = {
  async all() {
    try {
      if (IS_ANDROID) return JSON.parse(NandNestAndroid.loadSk() || "{}");
      if (IS_EXT) return (await chrome.storage.local.get(SK_KEY))[SK_KEY] || {};
      return JSON.parse(localStorage.getItem(SK_KEY) || "{}");
    } catch { return {}; }
  },
  async get(id) { const m = await this.all(); return Object.prototype.hasOwnProperty.call(m, id) ? m[id] : null; },
  async put(sk) {
    const m = await this.all(); if (m[sk.id] === sk.secret) return;
    m[sk.id] = sk.secret; const s = JSON.stringify(m);
    if (IS_ANDROID) NandNestAndroid.saveSk(s); else if (IS_EXT) await chrome.storage.local.set({ [SK_KEY]: m }); else localStorage.setItem(SK_KEY, s);
  },
  async clear() { if (IS_ANDROID) NandNestAndroid.saveSk(""); else if (IS_EXT) await chrome.storage.local.remove(SK_KEY); else localStorage.removeItem(SK_KEY); },
};
// The vault key for a password, and for the second key if the vault has one.
async function vaultRaw(password, salt, iterations, secret) {
  const raw = await deriveRaw(password, salt, iterations);
  if (!secret) return raw;
  const mixed = await mixSecondKey(raw, secret); raw.fill(0);
  return mixed;
}
// The same for an existing vault. Throws "secondkey" when this device doesn't have the second key.
async function rawFor(password, blob) {
  const secret = blob.sk ? await skStore.get(blob.sk) : null;
  if (blob.sk && !secret) throw new Error("secondkey");
  return vaultRaw(password, b64.from(blob.salt), blob.iter, secret);
}
// ---------- recovery key ----------
// A random 160-bit code shown once to the user ("NEST-XXXX-..."). The vault key is also stored wrapped
// (AES-GCM) under a key derived from this code, so the code alone can reopen the vault and set a new
// vault password. The code itself is kept inside the encrypted vault data so the wrap can be redone
// whenever the vault password changes. No server is involved.
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", RECOVERY_ITERATIONS = 200000;
function newRecoverySecret() {
  const b = crypto.getRandomValues(new Uint8Array(20)); let bits = 0, val = 0, out = "";
  for (const x of b) { val = (val << 8) | x; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  return out; // 32 characters
}
function formatRecovery(s) { return "NEST-" + s.match(/.{4}/g).join("-"); }
function normRecovery(code) { return (code || "").toUpperCase().replace(/^\s*NEST/, "").replace(/[^A-Z2-7]/g, ""); }
async function recoveryKek(secret, salt, iter) {
  const base = await crypto.subtle.importKey("raw", enc.encode(normRecovery(secret)), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function wrapForRecovery(secret, raw) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await recoveryKek(secret, salt, RECOVERY_ITERATIONS), raw);
  return { salt: b64.to(salt), iter: RECOVERY_ITERATIONS, iv: b64.to(iv), ct: b64.to(ct) };
}
async function unwrapRecovery(code, rk) {
  const kek = await recoveryKek(code, b64.from(rk.salt), rk.iter);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64.from(rk.iv) }, kek, b64.from(rk.ct)));
}
// After the vault password changes, re-wrap the vault key for the existing recovery code.
async function rewrapRecovery(data, raw) {
  if (data.keyMeta?.secret) data.keyMeta = { ...data.keyMeta, rk: await wrapForRecovery(data.keyMeta.secret, raw), updated: new Date().toISOString() };
}
const blobAad = (h) => enc.encode(JSON.stringify([h.app, h.v, h.kdf, h.iter, h.salt, ...(h.v === 2 ? [h.sk] : [])]));
const knownBlob = (b) => !!b && b.app === "myvault" && (b.v === 1 ? !b.sk : b.v === 2 && typeof b.sk === "string" && !!b.sk);
async function encryptVault(key, salt, iterations, data) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const header = { app: "myvault", v: data.sk ? 2 : 1, kdf: "PBKDF2-SHA256", iter: iterations, salt: b64.to(salt), iv: b64.to(iv) };
  if (data.sk) header.sk = data.sk.id;
  // Bind the header to the ciphertext so nobody can swap the salt/iterations unnoticed.
  const aad = blobAad(header);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, enc.encode(JSON.stringify(data)));
  const out = { ...header, ct: b64.to(ct) };
  // Readable while locked: the recovery-wrapped key (outside the AAD on purpose). Hints were removed (2026-12-15).
  if (data.keyMeta?.rk) out.rk = data.keyMeta.rk;
  return out;
}
async function decryptWithKey(key, blob) {
  if (!knownBlob(blob)) throw new Error("format");
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64.from(blob.iv), additionalData: blobAad(blob) }, key, b64.from(blob.ct));
  return JSON.parse(dec.decode(pt));
}
async function decryptVault(password, blob) {
  if (!knownBlob(blob)) throw new Error("format");
  const salt = b64.from(blob.salt), raw = await rawFor(password, blob), key = await keyFromRaw(raw);
  raw.fill(0);
  return { key, salt, iter: blob.iter, data: await decryptWithKey(key, blob) };
}
const sameKdf = (blob, s) => blob.salt === b64.to(s.salt) && blob.iter === s.iter;

// ---------- merge (for sync) ----------
// Each login has an id and an "updated" time; deletions leave a small marker {id: time}.
// The newest version of each login wins, and a deletion wins over older edits.
function canon(d) {
  const e = [...(d.entries || [])].sort((a, b) => a.id < b.id ? -1 : 1);
  const del = Object.keys(d.deleted || {}).sort().map(k => [k, d.deleted[k]]);
  const bin = [...(d.bin || [])].sort((a, b) => a.id < b.id ? -1 : 1);
  const pur = Object.keys(d.purged || {}).sort().map(k => [k, d.purged[k]]);
  const dev = Object.keys(d.devices || {}).sort().map(k => [k, d.devices[k].t, !!d.devices[k].gone]);
  return JSON.stringify([e, del, bin, pur, dev]);
}
const BIN_DAYS = 30;
// Move a login to the recycle bin (it syncs as deleted, and the bin copy can be restored for 30 days).
function binEntry(data, id) {
  const x = (data.entries || []).find(e => e.id === id); if (!x) return null;
  const now = new Date().toISOString();
  data.entries = data.entries.filter(e => e.id !== id);
  (data.deleted ||= {})[id] = now;
  (data.bin ||= []).push({ ...x, binned: now });
  return x;
}
function restoreEntry(data, id) {
  const x = (data.bin || []).find(e => e.id === id); if (!x) return null;
  const { binned, ...rest } = x;
  data.bin = data.bin.filter(e => e.id !== id);
  const back = { ...rest, updated: new Date().toISOString() };
  (data.entries ||= []).push(back);
  return back;
}
function purgeBin(data, ids) {
  const now = new Date().toISOString(), set = new Set(ids || (data.bin || []).map(x => x.id));
  for (const id of set) (data.purged ||= {})[id] = now;
  data.bin = (data.bin || []).filter(x => !set.has(x.id));
}
// Logins older than 30 days in the bin are removed for good. Returns true if anything changed.
function expireBin(data) {
  const cut = Date.now() - BIN_DAYS * 864e5, old = (data.bin || []).filter(x => Date.parse(x.binned || 0) < cut).map(x => x.id);
  if (old.length) purgeBin(data, old);
  return old.length > 0;
}
// Passkeys can't be reset like a password, so two devices changing the same login must never lose one:
// keep the passkeys from both copies, except those removed on purpose (pkGone).
function unitePasskeys(x, y) {
  if (!x || !y || x === y || !(x.passkeys || x.pkGone || y.passkeys || y.pkGone)) return x;
  const gone = { ...(y.pkGone || {}), ...(x.pkGone || {}) }, byId = new Map();
  for (const k of [...(y.passkeys || []), ...(x.passkeys || [])]) if (!gone[k.id]) byId.set(k.id, k);
  const all = [...byId.values()].sort((a, b) => a.id < b.id ? -1 : 1), ids = (l) => JSON.stringify((l || []).map(k => k.id).sort()), keys = (o) => JSON.stringify(Object.keys(o || {}).sort());
  if (ids(all) === ids(x.passkeys) && keys(gone) === keys(x.pkGone)) return x;
  const out = { ...x, passkeys: all }; if (Object.keys(gone).length) out.pkGone = gone;
  return out;
}
function mergeData(local, remote) {
  const deleted = { ...(remote.deleted || {}) };
  for (const [id, t] of Object.entries(local.deleted || {})) if (!deleted[id] || t > deleted[id]) deleted[id] = t;
  const byId = new Map();
  for (const x of [...(remote.entries || []), ...(local.entries || [])]) {
    const cur = byId.get(x.id);
    if (!cur) byId.set(x.id, x);
    else byId.set(x.id, (x.updated || "") > (cur.updated || "") ? unitePasskeys(x, cur) : unitePasskeys(cur, x));
  }
  const entries = [...byId.values()].filter(x => !(deleted[x.id] && deleted[x.id] >= (x.updated || "")));
  // Recycle bin: deleted logins wait here 30 days. Newest "binned" time wins; a restore (login back in entries,
  // edited after it was binned) or an "empty bin" (purged marker) takes it out on every device.
  const purged = { ...(remote.purged || {}) };
  for (const [id, t] of Object.entries(local.purged || {})) if (!purged[id] || t > purged[id]) purged[id] = t;
  const binById = new Map();
  for (const x of [...(remote.bin || []), ...(local.bin || [])]) { const cur = binById.get(x.id); if (!cur || (x.binned || "") > (cur.binned || "")) binById.set(x.id, x); }
  const live = new Map(entries.map(x => [x.id, x.updated || ""]));
  const bin = [...binById.values()].filter(x => !(purged[x.id] && purged[x.id] >= (x.binned || "")) && !(live.has(x.id) && live.get(x.id) > (x.binned || ""))).map(x => unitePasskeys(x, byId.get(x.id)));
  const merged = { ...remote, ...local, entries, deleted, bin, purged };
  // These belong to the key this device is using, so they never mix in from an older copy.
  for (const k of ["sk", "keyAt"]) { if (local[k] === undefined) delete merged[k]; else merged[k] = local[k]; }
  const km = [local.keyMeta, remote.keyMeta].filter(Boolean).sort((a, b) => (b.updated || "").localeCompare(a.updated || ""))[0];
  if (km) merged.keyMeta = km;
  // Linked devices: the newest note about each device wins (added, or gone).
  const devices = { ...(remote.devices || {}) };
  for (const [id, d] of Object.entries(local.devices || {})) if (!devices[id] || (d.t || "") > (devices[id].t || "")) devices[id] = d;
  if (Object.keys(devices).length) merged.devices = devices;
  // Earlier places the synced vault lived, waiting to be cleaned up.
  const olds = new Map();
  for (const o of [...(remote.oldSync || []), ...(local.oldSync || [])]) { const cur = olds.get(o.id); if (!cur || o.wiped) olds.set(o.id, o); }
  if (olds.size) merged.oldSync = [...olds.values()];
  return { merged, localChanged: canon(merged) !== canon(local), remoteChanged: canon(merged) !== canon(remote) };
}
const GH = "https://api.github.com", GIST_FILE = "myvault.json", GIST_DESC = "NandNest encrypted sync (please don't edit)";
async function ghFetch(token, path, opts = {}) {
  let res;
  try {
    res = await fetch(GH + path, { ...opts, cache: "no-store", headers: {
      Authorization: "Bearer " + token, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
      ...(opts.body ? { "Content-Type": "application/json" } : {}) } });
  } catch { throw new Error("offline"); }
  if (res.status === 401 || res.status === 403) throw new Error("auth");
  if (!res.ok) throw new Error("http " + res.status);
  return res.json();
}
const gist = {
  async find(token) {
    for (let page = 1; page <= 10; page++) {
      const list = await ghFetch(token, `/gists?per_page=100&page=${page}`);
      const hit = list.find(g => g.files && g.files[GIST_FILE]);
      if (hit) return hit.id;
      if (list.length < 100) return null;
    }
    return null;
  },
  async read(token, id) {
    const g = await ghFetch(token, `/gists/${id}`);
    const f = g.files && g.files[GIST_FILE];
    if (!f) return null;
    if (f.truncated) throw new Error("too big");
    return JSON.parse(f.content);
  },
  async create(token, blob) {
    const g = await ghFetch(token, "/gists", { method: "POST", body: JSON.stringify({ description: GIST_DESC, public: false, files: { [GIST_FILE]: { content: JSON.stringify(blob) } } }) });
    return g.id;
  },
  async write(token, id, blob) {
    await ghFetch(token, `/gists/${id}`, { method: "PATCH", body: JSON.stringify({ files: { [GIST_FILE]: { content: JSON.stringify(blob) } } }) });
  },
};

// ---------- NandNest sync server (Cloudflare; see sync-server/) ----------
// The server keeps only the encrypted vault, at a random id that only devices knowing its random secret can use.
const NEST_URL = (typeof window !== "undefined" && window.NN_NEST_URL) || "https://nandnest-sync.nandnest.workers.dev";
const b64u = (bytes) => b64.to(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const b64uFrom = (s) => b64.from(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
async function nestFetch(path, opts = {}) {
  let res;
  try { res = await fetch(NEST_URL + path, { ...opts, cache: "no-store", headers: { ...(opts.headers || {}), ...(opts.body ? { "Content-Type": "application/json" } : {}) } }); }
  catch { throw new Error("offline"); }
  if (res.status === 401 || res.status === 403) throw new Error("auth");
  if (res.status === 409) throw new Error("conflict");
  if (res.status === 410) throw new Error("gone"); // removed from another device
  if (res.status === 429) throw new Error("busy");
  if (res.status === 404) return null;
  if (!res.ok) throw new Error("http " + res.status);
  return res.json();
}
const nest = {
  newLink() { return { kind: "nest", id: b64u(crypto.getRandomValues(new Uint8Array(16))), secret: b64u(crypto.getRandomValues(new Uint8Array(32))) }; },
  auth(s) { return { Authorization: "Bearer " + s.secret }; },
  async read(s) { const r = await nestFetch("/v1/vault/" + s.id, { headers: this.auth(s) }); return r && r.blob ? r : null; },
  async write(s, blob, rev) { const r = await nestFetch("/v1/vault/" + s.id, { method: "PUT", headers: this.auth(s), body: JSON.stringify({ blob, rev }) }); return r.rev; },
  async wipe(s) { await nestFetch("/v1/vault/" + s.id, { method: "DELETE", headers: this.auth(s) }); },
  // Lost devices. Each device keeps only a fingerprint (id) of a random secret; the secret itself is in the encrypted
  // vault. "Lost" means handing the server that secret, so neither the server nor anyone else can make a device erase itself.
  async lostId(secret) { return b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(secret))).slice(0, 16)); },
  async lostMark(secret) { await nestFetch("/v1/lost/" + await this.lostId(secret), { method: "PUT", headers: this.auth({ secret }) }); },
  async lostRead(id) { return nestFetch("/v1/lost/" + id); },
  async lostErased(id) { await nestFetch("/v1/lost/" + id, { method: "POST" }); },
  // One shared login (see "Share one login" below).
  async sharePut(id, own, body) { return nestFetch("/v1/share/" + id, { method: "PUT", headers: this.auth({ secret: own }), body: JSON.stringify(body) }); },
  async shareTake(id, proof) { return nestFetch("/v1/share/" + id, { method: "POST", headers: this.auth({ secret: proof }) }); },
  async shareStatus(id, own) { return nestFetch("/v1/share/" + id, { headers: this.auth({ secret: own }) }); },
  async shareCancel(id, own) { return nestFetch("/v1/share/" + id, { method: "DELETE", headers: this.auth({ secret: own }) }); },
  async pairCreate(payload) { return nestFetch("/v1/pair", { method: "POST", body: JSON.stringify({ payload }) }); },
  async pairTake(code) { const r = await nestFetch("/v1/pair/" + encodeURIComponent(code)); return r && r.payload; },
};
// One place that knows how to read and write the synced copy, for either kind of sync.
function syncAdapter(s) {
  if (s && s.kind === "nest" && s.id && s.secret) return {
    read: () => nest.read(s),
    write: (blob, cur) => nest.write(s, blob, cur ? cur.rev : 0),
  };
  if (s && s.token) return {
    async read() { if (!s.gistId) s.gistId = await gist.find(s.token); const blob = s.gistId ? await gist.read(s.token, s.gistId) : null; return blob ? { blob } : null; },
    async write(blob) { if (s.gistId) await gist.write(s.token, s.gistId, blob); else s.gistId = await gist.create(s.token, blob); },
  };
  return null;
}
function syncIsOn(data) { return !!syncAdapter(data && data.sync); }

// ---------- Share one login ----------
// The link carries a random 128-bit key after the #, which browsers never send to any server. The 6-digit code travels
// separately. The place on the server comes from the key; what opens it, and what decrypts it, need the key AND the code.
// The server counts wrong codes, and can't test codes by itself because it never sees the key.
const SHARE_BASE = "https://nandybtw.github.io/nandnest/", SHARE_PREFIX = "NNs1.";
async function shareKeys(key, code) {
  const base = await crypto.subtle.importKey("raw", b64uFrom(key), "HKDF", false, ["deriveBits", "deriveKey"]);
  const how = (salt, info) => ({ name: "HKDF", hash: "SHA-256", salt: enc.encode(salt), info: enc.encode("nandnest-share-1 " + info) });
  const id = b64u(new Uint8Array(await crypto.subtle.deriveBits(how("", "id"), base, 128)));
  if (!code) return { id };
  const proof = b64u(new Uint8Array(await crypto.subtle.deriveBits(how(code, "proof"), base, 256)));
  return { id, proof, aes: await crypto.subtle.deriveKey(how(code, "login"), base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]) };
}
const shareLink = (key) => SHARE_BASE + "#share=" + SHARE_PREFIX + key;
function parseShareLink(text) { const m = String(text || "").match(/share=NNs1\.([A-Za-z0-9_-]{22})(?![A-Za-z0-9_-])/); return m ? m[1] : null; }
async function createShare(login, seconds, opens) {
  const key = b64u(crypto.getRandomValues(new Uint8Array(16))), own = b64u(crypto.getRandomValues(new Uint8Array(32)));
  let n; do { n = crypto.getRandomValues(new Uint32Array(1))[0]; } while (n >= 4294000000); // even odds for every code
  const code = String(n % 1000000).padStart(6, "0"), k = await shareKeys(key, code);
  let text = JSON.stringify(login); text = text.padEnd(Math.ceil(text.length / 256) * 256); // hide how long the password is
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k.aes, enc.encode(text)));
  const r = await nest.sharePut(k.id, own, { blob: b64u(new Uint8Array([...iv, ...ct])), proof: k.proof, opens, ttl: seconds });
  if (!r) throw new Error("old server");
  return { key, code, own, opens, exp: r.exp };
}
// Returns { login, left }, { wrong, left }, or null when the link is used up, cancelled or too old.
async function openShare(key, code) {
  const k = await shareKeys(key, code), r = await nest.shareTake(k.id, k.proof);
  if (!r || r.wrong) return r;
  const b = b64uFrom(r.blob);
  const d = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.slice(0, 12) }, k.aes, b.slice(12))));
  const s = (v) => typeof v === "string" ? v : "";
  return { left: r.left, login: { site: s(d.site), url: s(d.url), user: s(d.user), pw: s(d.pw), totp: s(d.totp) } };
}

// ---------- "Link a new device" ----------
// The link (where the synced vault lives, and its secret) is encrypted with the vault key, so a QR code or
// short code is useless without the vault password. It also expires after 2 minutes.
const LINK_PREFIX = "NN2.", LINK_SK_PREFIX = "NN3q.", LINK_TTL = 2 * 60 * 1000, LINK_AAD = enc.encode("nandnest-link-2");
// Packed small so the QR code stays easy to scan: salt(16) iter(4) iv(12) then the encrypted
// [kind(1) expiry-seconds(4) then id(16)+secret(32) for the sync server, or JSON for GitHub].
async function makeLinkPayload(sess) {
  const s = sess.data.sync, exp = Math.floor((Date.now() + LINK_TTL) / 1000);
  const body = s.kind === "nest" ? new Uint8Array([...b64uFrom(s.id), ...b64uFrom(s.secret)]) : enc.encode(JSON.stringify({ token: s.token, gistId: s.gistId || null }));
  const inner = new Uint8Array(5 + body.length); inner[0] = s.kind === "nest" ? 1 : 2; new DataView(inner.buffer).setUint32(1, exp); inner.set(body, 5);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: LINK_AAD }, sess.key, inner));
  const out = new Uint8Array(32 + ct.length); out.set(sess.salt, 0); new DataView(out.buffer).setUint32(16, sess.iter); out.set(iv, 20); out.set(ct, 32);
  // With the second lock on, the QR code also carries the second key, straight from screen to camera.
  if (sess.data.sk) return LINK_SK_PREFIX + b64u(new Uint8Array([...b64.from(sess.data.sk.secret), ...out]));
  return LINK_PREFIX + b64u(out);
}
function parseLinkPayload(text) { // accepts the bare payload or a link that carries it after #link=
  const m = String(text || "").trim().match(/(NN2\.|NN3q\.)([A-Za-z0-9_-]+)/);
  if (!m) return null;
  try {
    let b = b64uFrom(m[2]), sk = null;
    if (m[1] === LINK_SK_PREFIX) { sk = b64.to(b.slice(0, 16)); b = b.slice(16); }
    if (b.length < 32 + 16 + 5) return null;
    return { raw: m[0], sk, salt: b.slice(0, 16), iter: new DataView(b.buffer, b.byteOffset).getUint32(16), iv: b.slice(20, 32), ct: b.slice(32) }; } catch { return null; }
}
// The typed code goes through the sync server, which must never see the second key. So with the second lock on,
// the code is longer: 6 characters the server knows, and 10 it never gets (50 bits), which lock the payload.
const CODE_CHARS = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ", CODE_EXTRA = 10;
async function codeKey(extra, salt) {
  const base = await crypto.subtle.importKey("raw", enc.encode(extra), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: KDF_ITERATIONS }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function lockForCode(payload) {
  const extra = [...crypto.getRandomValues(new Uint8Array(CODE_EXTRA))].map(b => CODE_CHARS[b % 32]).join("");
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await codeKey(extra, salt), enc.encode(payload)));
  return { extra, sealed: "NN3c." + b64u(new Uint8Array([...salt, ...iv, ...ct])) };
}
async function openWithCode(extra, sealed) { // null if the code is wrong
  try {
    const b = b64uFrom(sealed.slice(5));
    return dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.slice(16, 28) }, await codeKey(extra, b.slice(0, 16)), b.slice(28)));
  } catch { return null; }
}
async function openLinkPayload(password, p) { // throws "password" or "expired"
  const key = await keyFromRaw(await vaultRaw(password, p.salt, p.iter, p.sk));
  let inner;
  try { inner = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: p.iv, additionalData: LINK_AAD }, key, p.ct)); }
  catch { throw new Error("password"); }
  const exp = new DataView(inner.buffer).getUint32(1) * 1000;
  if (Date.now() > exp + 60 * 1000) throw new Error("expired");
  if (inner[0] === 1) return { kind: "nest", id: b64u(inner.slice(5, 21)), secret: b64u(inner.slice(21, 53)) };
  const g = JSON.parse(dec.decode(inner.slice(5)));
  return { token: g.token, gistId: g.gistId || undefined };
}

// ---------- storage (localStorage on the web, chrome.storage.local in the extension) ----------
const store = {
  cache: null,
  async init() {
    if (IS_ANDROID) { try { this.cache = JSON.parse(NandNestAndroid.loadBlob() || "null"); } catch { this.cache = null; } }
    else if (IS_EXT) { const r = await chrome.storage.local.get(STORE_KEY); this.cache = r[STORE_KEY] || null; }
    else { try { this.cache = JSON.parse(localStorage.getItem(STORE_KEY)); } catch { this.cache = null; } }
    return this.cache;
  },
  get() { return this.cache; },
  async set(blob) { this.cache = blob; if (IS_ANDROID) NandNestAndroid.saveBlob(JSON.stringify(blob)); else if (IS_EXT) await chrome.storage.local.set({ [STORE_KEY]: blob }); else localStorage.setItem(STORE_KEY, JSON.stringify(blob)); },
  async remove() { this.cache = null; if (IS_ANDROID) NandNestAndroid.saveBlob(""); else if (IS_EXT) await chrome.storage.local.remove(STORE_KEY); else localStorage.removeItem(STORE_KEY); },
};

// ---------- matching logins to websites ----------
function hostOf(url) {
  if (!url) return "";
  try { return new URL(/^[a-z][\w+.-]*:\/\//i.test(url) ? url : "https://" + url).hostname.replace(/^www\./, "").toLowerCase(); } catch { return ""; }
}
// The part of an address one owner controls: "accounts.google.co.in" -> "google.co.in", "me.github.io" -> "me.github.io"
// (everyone on github.io is a different person). Uses the Public Suffix List in lib/sitedata.js.
const SITES = (typeof self !== "undefined" && self.NN_SITES) || { psl: "", known: {} };
const PSL = new Set(SITES.psl.split(" "));
const isIp = (h) => /^[\d.]+$/.test(h) || h.includes(":");
function baseDomain(host) {
  if (isIp(host)) return host;
  const p = host.split(".");
  let ending = 1; // labels in the public ending: ".com" is 1, ".co.in" is 2
  for (let n = p.length; n >= 1; n--) {
    const s = p.slice(-n).join(".");
    if (PSL.has("!" + s)) { ending = n - 1; break; }
    if (PSL.has(s) || (n > 1 && PSL.has("*." + p.slice(-n + 1).join(".")))) { ending = n; break; }
  }
  return p.slice(-(ending + 1)).join(".");
}
// The sites a login belongs to: its web address, or for a login with only a name, the real address of a well-known app.
function entryHosts(x) {
  if (x.type) return []; // cards, IDs and Wi-Fi never belong to a website
  const h = hostOf(x.url); if (h) return [h];
  const name = (x.site || "").trim().toLowerCase();
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(name)) return [hostOf(name)].filter(Boolean);
  const k = name.replace(/\s+/g, "");
  return Object.prototype.hasOwnProperty.call(SITES.known, k) ? SITES.known[k] : [];
}
function entryMatchesHost(x, host) {
  host = host.replace(/^www\./, "").toLowerCase(); if (!host) return false;
  const base = baseDomain(host);
  return entryHosts(x).some(h => baseDomain(h) === base);
}
// How well a login fits the page on screen. Only "yes" is ever offered on a page by itself.
//  "insecure": right site, but the page is plain http and the login wasn't saved for http.
//  "name": the login has no web address and only its name looks like the site; the person must confirm it.
function matchKind(x, host, proto) {
  host = host.replace(/^www\./, "").toLowerCase(); if (!host || x.type) return "";
  if (entryMatchesHost(x, host)) return proto === "http:" && !/^http:\/\//i.test(x.url || "") && host !== "localhost" ? "insecure" : "yes";
  if (entryHosts(x).length) return "";
  const base = baseDomain(host), label = base.split(".")[0], name = (x.site || "").toLowerCase().replace(/\s+/g, "");
  return label.length > 2 && name === label ? "name" : "";
}
// ---------- passkeys (WebAuthn) ----------
// NandNest makes and keeps the passkey itself: an ECDSA P-256 key inside the encrypted vault, on the login it belongs to
// (x.passkeys = [{ id, rpId, user, name, display, key, created }]). The website only ever gets the public key and signatures.
// Requests come from the extension's background worker or from Android, which say which site is really asking.
const PK_AAGUID = Uint8Array.from([0x6e, 0x61, 0x6e, 0x64, 0x6e, 0x65, 0x43, 0x74, 0x8a, 0x1d, 0x5c, 0x2b, 0x90, 0xe7, 0x4f, 0x36]); // names NandNest as the maker
function isPublicSuffix(h) {
  const i = h.indexOf("."); if (i < 0) return h !== "localhost";
  return !PSL.has("!" + h) && (PSL.has(h) || PSL.has("*." + h.slice(i + 1)));
}
// May this page use passkeys for rpId? Its own address or a parent of it, never a shared ending like co.in or github.io.
function rpIdFits(rpId, host) {
  return typeof rpId === "string" && !!rpId && !isIp(host) && (host === rpId || host.endsWith("." + rpId)) && !isPublicSuffix(rpId);
}
// Turns a website's request into what NandNest needs, or null if NandNest should stay out of it (the browser handles it).
// chosen: the person already picked NandNest for this (Android), so extras NandNest can't do are simply left out.
function pkRequest(kind, o, host, chosen = false) {
  if (!o || typeof o.challenge !== "string") return null;
  if (kind === "create") {
    const rpId = o.rp?.id || host, params = o.pubKeyCredParams || [], sel = o.authenticatorSelection || {}, ext = o.extensions || {};
    if (!rpIdFits(rpId, host) || !o.user?.id || (!chosen && (sel.authenticatorAttachment === "cross-platform" || ext.prf || ext.largeBlob))) return null;
    if (params.length && !params.some(p => p.type === "public-key" && p.alg === -7)) return null;
    return { kind, rpId, challenge: o.challenge, rpName: String(o.rp?.name || rpId).slice(0, 80), user: String(o.user.id), name: String(o.user.name || "").slice(0, 200), display: String(o.user.displayName || "").slice(0, 200),
      not: (o.excludeCredentials || []).map(c => c.id), credProps: !!ext.credProps };
  }
  const rpId = o.rpId || host; if (!chosen && o.extensions?.prf) return null; // e.g. NandNest's own fingerprint unlock on the web
  return rpIdFits(rpId, host) ? { kind, rpId, challenge: o.challenge, allow: (o.allowCredentials || []).map(c => c.id) } : null;
}
// Saved passkeys that fit a sign-in request, as [{ x, k }].
function pkMatches(data, req) {
  const out = [];
  for (const x of data.entries || []) for (const k of x.passkeys || []) if (k.rpId === req.rpId && (!req.allow.length || req.allow.includes(k.id))) out.push({ x, k });
  return out;
}
const pkExists = (data, req) => (data.entries || []).some(x => (x.passkeys || []).some(k => k.rpId === req.rpId && req.not.includes(k.id)));
const joinBytes = (...a) => { const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { out.set(x, i); i += x.length; } return out; };
const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));
function pkClientData(req, type) { return enc.encode(`{"type":"${type}","challenge":${JSON.stringify(req.challenge)},"origin":${JSON.stringify(req.origin)},"crossOrigin":false}`); }
// Flags: you confirmed it (1), your vault was unlocked (4), it can sync (8), it is synced (16).
async function pkAuthData(rpId, synced, credential) {
  return joinBytes(await sha256(enc.encode(rpId)), new Uint8Array([1 | 4 | 8 | (synced ? 16 : 0) | (credential ? 64 : 0), 0, 0, 0, 0]), credential || new Uint8Array());
}
// Makes a passkey and puts it on the matching login, or on a new one. Save the vault before giving response to the site.
async function pkCreate(data, req) {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const point = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)), spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  const id = crypto.getRandomValues(new Uint8Array(32)), now = new Date().toISOString();
  // COSE key: { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y }
  const cose = joinBytes(new Uint8Array([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]), point.slice(1, 33), new Uint8Array([0x22, 0x58, 32]), point.slice(33));
  const auth = await pkAuthData(req.rpId, syncIsOn(data), joinBytes(PK_AAGUID, new Uint8Array([0, id.length]), id, cose));
  // CBOR { fmt: "none", attStmt: {}, authData }
  const att = joinBytes(new Uint8Array([0xa3, 0x63]), enc.encode("fmt"), new Uint8Array([0x64]), enc.encode("none"), new Uint8Array([0x67]), enc.encode("attStmt"), new Uint8Array([0xa0, 0x68]), enc.encode("authData"), new Uint8Array([0x58, auth.length]), auth);
  const passkey = { id: b64u(id), rpId: req.rpId, user: req.user, name: req.name, display: req.display, key: b64.to(await crypto.subtle.exportKey("pkcs8", pair.privateKey)), created: now };
  const same = (x) => (x.user || "").trim().toLowerCase() === req.name.trim().toLowerCase();
  let x = data.entries.find(x => entryMatchesHost(x, req.rpId) && same(x)), added = false;
  if (!x) { x = { id: uid(), created: now, updated: now, pwChanged: now, site: siteNameFor(req.rpId), url: "https://" + req.rpId, user: req.name, pw: "", notes: "", folder: "", totp: "", fav: false }; data.entries.push(x); added = true; }
  // The same account making a new passkey here replaces the old one, as the WebAuthn rules say.
  for (const k of x.passkeys || []) if (k.rpId === req.rpId && k.user === req.user) (x.pkGone ||= {})[k.id] = now;
  x.passkeys = [...(x.passkeys || []).filter(k => !x.pkGone?.[k.id]), passkey]; x.updated = now;
  return { x, added, response: { id: passkey.id, rawId: passkey.id, type: "public-key", authenticatorAttachment: "platform", clientExtensionResults: req.credProps ? { credProps: { rk: true } } : {},
    response: { clientDataJSON: b64u(pkClientData(req, "webauthn.create")), attestationObject: b64u(att), authenticatorData: b64u(auth), publicKey: b64u(spki), publicKeyAlgorithm: -7, transports: ["internal", "hybrid"] } } };
}
function derSignature(raw) { // WebCrypto gives r and s back to back; WebAuthn wants them in DER
  const int = (b) => { let i = 0; while (i < b.length - 1 && !b[i]) i++; b = b.slice(i); if (b[0] & 128) b = joinBytes(new Uint8Array([0]), b); return joinBytes(new Uint8Array([2, b.length]), b); };
  const body = joinBytes(int(raw.slice(0, 32)), int(raw.slice(32)));
  return joinBytes(new Uint8Array([0x30, body.length]), body);
}
async function pkSign(data, k, req) {
  const auth = await pkAuthData(req.rpId, syncIsOn(data)), client = pkClientData(req, "webauthn.get");
  const hash = req.clientDataHash ? b64uFrom(req.clientDataHash) : await sha256(client); // Android browsers make the client data themselves
  const key = await crypto.subtle.importKey("pkcs8", b64.from(k.key), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = derSignature(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, joinBytes(auth, hash))));
  return { id: k.id, rawId: k.id, type: "public-key", authenticatorAttachment: "platform", clientExtensionResults: {},
    response: { clientDataJSON: b64u(client), authenticatorData: b64u(auth), signature: b64u(sig), userHandle: k.user } };
}
function siteNameFor(host) { const l = baseDomain(host).split(".")[0]; return l ? l[0].toUpperCase() + l.slice(1) : host; }

// ---------- background-safe sync (no UI): merge with the synced copy and upload ----------
// Returns { status: "ok" | "ok-changed" | "off" | "rekey", remote } or throws ("offline", "auth", ...).
// "rekey" means the synced copy uses another vault password; the app will ask for it.
async function syncOnce(sess, saveLocalFn) {
  if (!syncIsOn(sess.data)) return { status: "off" };
  for (let attempt = 0; attempt < 4; attempt++) {
    if (sess.data.rekey) await finishRekey(sess, saveLocalFn);
    const ad = syncAdapter(sess.data.sync); if (!ad) return { status: "off" };
    const cur = await ad.read();
    try {
      if (!cur) { const blob = await saveLocalFn(); await ad.write(blob, null); await saveLocalFn(); return { status: "ok" }; }
      if (!sameKdf(cur.blob, sess)) return { status: "rekey", remote: cur.blob };
      const remoteData = await decryptWithKey(sess.key, cur.blob);
      const { merged, localChanged, remoteChanged } = mergeData(sess.data, remoteData);
      sess.data = merged;
      const blob = await saveLocalFn();
      if (remoteChanged) await ad.write(blob, cur);
      return { status: localChanged ? "ok-changed" : "ok" };
    } catch (e) {
      if (e.message === "conflict") continue; // another device saved first: fetch its copy, merge and try again
      throw e;
    }
  }
  throw new Error("busy");
}
// ---------- changing the vault password while syncing ----------
// The vault gets a new key and, on the NandNest server, a new home with a new secret, so a lost phone that knows
// the old secret can't touch it. The old home keeps a last copy, locked with the new password, which tells
// your other devices where to go once you type the new password there. If the upload fails (offline), data.rekey
// remembers what's left to do, inside the encrypted vault, and the next sync finishes it.
function startRekey(data, oldRaw, oldSalt, oldIter) {
  if (!syncIsOn(data)) { data.keyAt = new Date().toISOString(); return; }
  // A change on top of an unfinished one: the synced copy still uses the first old key.
  if (!data.rekey) data.rekey = { raw: b64.to(oldRaw), salt: b64.to(oldSalt), iter: oldIter, from: { ...data.sync }, keyAt: data.keyAt };
  if (data.sync.kind === "nest") data.sync = nest.newLink();
  data.keyAt = new Date().toISOString(); // when this key was made, so an older synced copy can't bring an old key back
}
async function finishRekey(sess, saveLocalFn) {
  const rk = sess.data.rekey, from = syncAdapter(rk.from), moved = rk.from.kind === "nest";
  for (let attempt = 0; attempt < 4; attempt++) {
    const cur = await from.read();
    if (cur && cur.blob.salt === rk.salt && cur.blob.iter === rk.iter) { // still the old key: keep changes other devices made meanwhile
      const old = await decryptWithKey(await keyFromRaw(b64.from(rk.raw)), cur.blob);
      const keyMeta = sess.data.keyMeta; // its recovery copy opens the new key; one made elsewhere meanwhile opens only the old key
      sess.data = mergeData(sess.data, old).merged; if (keyMeta) sess.data.keyMeta = keyMeta;
    } else if (cur && !sameKdf(cur.blob, sess)) { // another device changed the password too: go back and ask for that one
      sess.data.sync = rk.from; delete sess.data.rekey; if (rk.keyAt) sess.data.keyAt = rk.keyAt; else delete sess.data.keyAt; await saveLocalFn(); return;
    }
    const up = { ...sess.data }; delete up.rekey;
    const blob = await encryptVault(sess.key, sess.salt, sess.iter, up);
    try {
      if (moved) { const to = syncAdapter(sess.data.sync); await to.write(blob, await to.read()); }
      await from.write(blob, cur);
    } catch (e) { if (e.message === "conflict") continue; throw e; }
    delete sess.data.rekey;
    if (moved) (sess.data.oldSync ||= []).push({ id: rk.from.id, secret: rk.from.secret, since: new Date().toISOString() });
    await saveLocalFn(); return;
  }
  throw new Error("busy");
}
// After typing the new vault password on another device: join it there, following the vault to its new home.
// Throws "old" if the synced copy is from before this device's key (a server handing out an old copy).
function adoptRekey(data, remote) {
  if ((remote.keyAt || "") < (data.keyAt || "")) throw new Error("old");
  const { merged } = mergeData(data, remote);
  for (const k of ["sk", "keyAt"]) { if (remote[k] === undefined) delete merged[k]; else merged[k] = remote[k]; }
  if (remote.keyMeta) merged.keyMeta = remote.keyMeta; // the recovery copy that opens the key we're joining
  if (remote.sync?.kind === "nest" && data.sync?.kind === "nest") merged.sync = remote.sync;
  return merged;
}
// Move the synced vault to a new home and close the old one, so every other device drops out.
async function syncMoveAway(sess, saveLocalFn, me) {
  await syncOnce(sess, saveLocalFn);
  const old = sess.data.sync, link = nest.newLink(), mine = sess.data.devices?.[me];
  const now = new Date().toISOString();
  const devices = {}; for (const [id, d] of Object.entries(sess.data.devices || {})) devices[id] = id === me ? d : { ...d, gone: true, t: now };
  if (mine) devices[me] = mine;
  const next = { ...sess.data, sync: link, devices };
  await nest.write(link, await encryptVault(sess.key, sess.salt, sess.iter, next), 0);
  sess.data = { ...sess.data, sync: link, devices, oldSync: [...(sess.data.oldSync || []), { id: old.id, secret: old.secret, since: new Date(0).toISOString() }] };
  await saveLocalFn();
  await wipeOldHomes(sess, saveLocalFn, true);
}
// Close earlier homes of the synced vault: after 30 days, or right away with all = true. Throws if one couldn't be closed and all is set.
async function wipeOldHomes(sess, saveLocalFn, all) {
  let changed = false, failed = null;
  for (const o of sess.data.oldSync || []) {
    if (o.wiped || (!all && Date.now() - Date.parse(o.since || 0) < BIN_DAYS * 864e5)) continue;
    try { await nest.wipe(o); } catch (e) { if (e.message !== "gone") { failed = e; continue; } }
    o.wiped = true; changed = true;
  }
  if (changed) await saveLocalFn();
  if (failed && all) throw failed;
}

function uid() { return b64.to(crypto.getRandomValues(new Uint8Array(9))).replace(/[+/=]/g, ""); }

// Save or update a login captured from a website (used by the extension). Returns "added", "updated" or "same".
function applySave(data, item) {
  const now = new Date().toISOString();
  const host = hostOf(item.url) || item.host || "";
  const user = (item.username || "").trim();
  const url = host ? (item.proto === "http:" ? "http://" : "https://") + host : "";
  const sameUser = (x) => (x.user || "").toLowerCase() === user.toLowerCase();
  const fits = (x) => item.app ? x.android === item.app && (!x.androidSig || !item.appSig || x.androidSig === item.appSig) : entryMatchesHost(x, host);
  const same = data.entries.find(x => fits(x) && sameUser(x));
  if (same) {
    if (item.app && item.appSig && !same.androidSig) { same.androidSig = item.appSig; same.updated = now; if (same.pw === item.password) return "updated"; }
    if (same.pw === item.password) return "same";
    if (same.pw) { (same.history ||= []).unshift({ pw: same.pw, until: now }); same.history.splice(5); }
    same.pw = item.password; same.pwChanged = now; same.updated = now; delete same.leaked; delete same.nextPw;
    return "updated";
  }
  // The same username and password are already saved under this name, just not tied to this site or app yet: tie them.
  const label = item.app ? (item.siteName || "").toLowerCase().replace(/\s+/g, "") : baseDomain(host).split(".")[0];
  const twin = data.entries.find(x => sameUser(x) && x.pw === item.password && (x.site || "").toLowerCase().replace(/\s+/g, "") === label && (item.app ? !x.android : !entryHosts(x).length));
  if (twin) {
    if (item.app) { twin.android = item.app; if (item.appSig) twin.androidSig = item.appSig; } else twin.url = url;
    twin.updated = now; return "updated";
  }
  const e = { id: uid(), created: now, updated: now, pwChanged: now, site: item.siteName || siteNameFor(host), url,
    user, pw: item.password, notes: "", folder: "", totp: "", fav: false };
  if (item.app) { e.android = item.app; if (item.appSig) e.androidSig = item.appSig; }
  data.entries.push(e);
  return "added";
}
