"use strict";
/*
 * NandNest core: shared by the web app, the Chrome extension (popup + background) and the Android app.
 * Security design (see README for the full version):
 *  - Key: PBKDF2-HMAC-SHA256, 600,000 iterations, random 16-byte salt, from the master password.
 *  - Cipher: AES-256-GCM with a fresh random 12-byte IV on every save. GCM also detects tampering
 *    and a wrong master password (decryption fails).
 *  - Only the encrypted blob is stored (localStorage). The master password and key never leave memory,
 *    and the key is marked non-extractable.
 *  - Network access is limited to api.github.com (optional sync) and api.pwnedpasswords.com (leak check,
 *    only when asked, sending just a 5-character SHA-1 prefix: k-anonymity).
 */
const STORE_KEY = "myvault.v1";
const KDF_ITERATIONS = 600000;
const AUTO_LOCK_MS = 5 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 30 * 1000;
const enc = new TextEncoder(), dec = new TextDecoder();
// ---------- crypto ----------
const b64 = {
  to: (buf) => { let s = ""; const b = new Uint8Array(buf); for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s); },
  from: (str) => Uint8Array.from(atob(str), c => c.charCodeAt(0)),
};
// In the extension the raw key bytes are handed to the background worker (chrome.storage.session,
// memory only, cleared when the browser closes) so it can fill and save logins while unlocked.
const IS_EXT = typeof chrome !== "undefined" && !!(chrome.runtime && chrome.runtime.id && chrome.storage);
const IS_ANDROID = typeof NandNestAndroid !== "undefined"; // the Android app (WebView bridge)
const RAW = new WeakMap();
async function keyFromRaw(raw) {
  const key = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  if (IS_EXT || IS_ANDROID) RAW.set(key, new Uint8Array(raw));
  return key;
}
async function deriveKey(password, salt, iterations) {
  const base = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const raw = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, base, 256));
  const key = await keyFromRaw(raw);
  raw.fill(0);
  return key;
}
async function encryptVault(key, salt, iterations, data) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const header = { app: "myvault", v: 1, kdf: "PBKDF2-SHA256", iter: iterations, salt: b64.to(salt), iv: b64.to(iv) };
  // Bind the header to the ciphertext so nobody can swap the salt/iterations unnoticed.
  const aad = enc.encode(JSON.stringify([header.app, header.v, header.kdf, header.iter, header.salt]));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, enc.encode(JSON.stringify(data)));
  return { ...header, ct: b64.to(ct) };
}
async function decryptWithKey(key, blob) {
  if (!blob || blob.app !== "myvault" || blob.v !== 1) throw new Error("format");
  const aad = enc.encode(JSON.stringify([blob.app, blob.v, blob.kdf, blob.iter, blob.salt]));
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64.from(blob.iv), additionalData: aad }, key, b64.from(blob.ct));
  return JSON.parse(dec.decode(pt));
}
async function decryptVault(password, blob) {
  if (!blob || blob.app !== "myvault" || blob.v !== 1) throw new Error("format");
  const salt = b64.from(blob.salt);
  const key = await deriveKey(password, salt, blob.iter);
  return { key, salt, iter: blob.iter, data: await decryptWithKey(key, blob) };
}
const sameKdf = (blob, s) => blob.salt === b64.to(s.salt) && blob.iter === s.iter;

// ---------- merge (for sync) ----------
// Each login has an id and an "updated" time; deletions leave a small marker {id: time}.
// The newest version of each login wins, and a deletion wins over older edits.
function canon(d) {
  const e = [...(d.entries || [])].sort((a, b) => a.id < b.id ? -1 : 1);
  const del = Object.keys(d.deleted || {}).sort().map(k => [k, d.deleted[k]]);
  return JSON.stringify([e, del]);
}
function mergeData(local, remote) {
  const deleted = { ...(remote.deleted || {}) };
  for (const [id, t] of Object.entries(local.deleted || {})) if (!deleted[id] || t > deleted[id]) deleted[id] = t;
  const byId = new Map();
  for (const x of [...(remote.entries || []), ...(local.entries || [])]) {
    const cur = byId.get(x.id);
    if (!cur || (x.updated || "") > (cur.updated || "")) byId.set(x.id, x);
  }
  const entries = [...byId.values()].filter(x => !(deleted[x.id] && deleted[x.id] >= (x.updated || "")));
  const merged = { ...remote, ...local, entries, deleted };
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
// "accounts.google.co.in" -> "google.co.in", "m.facebook.com" -> "facebook.com"
function baseDomain(host) {
  const p = host.split(".");
  if (p.length <= 2) return host;
  const sld = p[p.length - 2];
  const twoPart = p[p.length - 1].length === 2 && /^(co|com|net|org|gov|ac|edu|ltd|plc|nic|res|gen|firm|ind)$/.test(sld);
  return p.slice(twoPart ? -3 : -2).join(".");
}
function entryMatchesHost(x, host) {
  host = host.replace(/^www\./, "").toLowerCase();
  const eh = hostOf(x.url);
  if (eh) return baseDomain(eh) === baseDomain(host);
  const label = baseDomain(host).split(".")[0];
  const name = (x.site || "").toLowerCase().replace(/\s+/g, "");
  return !!label && label.length > 2 && (name === label || name === baseDomain(host) || name === host);
}
function siteNameFor(host) { const l = baseDomain(host).split(".")[0]; return l ? l[0].toUpperCase() + l.slice(1) : host; }

// ---------- background-safe sync (no UI): merge with the synced copy and upload ----------
// Returns "ok", "off", "rekey" (synced copy uses another master password; the app will ask), or throws.
async function syncOnce(sess, saveLocalFn) {
  const s = sess.data.sync; if (!s || !s.token) return "off";
  if (!s.gistId) s.gistId = await gist.find(s.token);
  const remote = s.gistId ? await gist.read(s.token, s.gistId) : null;
  if (!remote) {
    const blob = await saveLocalFn();
    if (s.gistId) await gist.write(s.token, s.gistId, blob); else { s.gistId = await gist.create(s.token, blob); await saveLocalFn(); }
    return "ok";
  }
  if (!sameKdf(remote, sess)) return "rekey";
  const remoteData = await decryptWithKey(sess.key, remote);
  const { merged, localChanged, remoteChanged } = mergeData(sess.data, remoteData);
  sess.data = merged;
  const blob = await saveLocalFn();
  if (remoteChanged) await gist.write(s.token, s.gistId, blob);
  return localChanged ? "ok-changed" : "ok";
}

function uid() { return b64.to(crypto.getRandomValues(new Uint8Array(9))).replace(/[+/=]/g, ""); }

// Save or update a login captured from a website (used by the extension). Returns "added", "updated" or "same".
function applySave(data, item) {
  const now = new Date().toISOString();
  const host = hostOf(item.url) || item.host || "";
  const user = (item.username || "").trim();
  const fits = (x) => item.app ? (x.android === item.app || (!!host && entryMatchesHost(x, host)) || (!!hostOf(x.url) && baseDomain(hostOf(x.url)) === item.app.split(".").slice(0, 2).reverse().join("."))) : entryMatchesHost(x, host);
  const same = data.entries.find(x => fits(x) && (x.user || "").toLowerCase() === user.toLowerCase());
  if (same) {
    if (same.pw === item.password) return "same";
    if (same.pw) { (same.history ||= []).unshift({ pw: same.pw, until: now }); same.history.splice(5); }
    same.pw = item.password; same.pwChanged = now; same.updated = now; delete same.leaked;
    if (item.app) same.android = item.app;
    return "updated";
  }
  const e = { id: uid(), created: now, updated: now, pwChanged: now, site: item.siteName || siteNameFor(host), url: host ? "https://" + host : "",
    user, pw: item.password, notes: "", folder: "", totp: "", fav: false };
  if (item.app) e.android = item.app;
  data.entries.push(e);
  return "added";
}
