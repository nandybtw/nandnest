// NandNest sync server.
//
// It only ever stores vaults that are already encrypted on the device with the user's vault password
// (AES-256-GCM, key from PBKDF2). The server can't read them. There are no user accounts:
//  - each synced vault lives at a random id, and only devices that know its random secret can read or change it;
//  - "Link a new device" codes are short-lived (2 minutes), single-use, and carry a payload that is itself
//    encrypted with the vault key, so a code alone is useless without the vault password;
//  - a shared login is encrypted with a key that is only in the link (after the #, which browsers never send),
//    needs a separate 6-digit code, and is deleted after it's opened or when its time is up.
import { DurableObject } from "cloudflare:workers";

const MAX_BLOB = 1_500_000;      // characters of encrypted JSON (a vault with thousands of logins is ~1 MB)
const MAX_PAIR = 4_000;
const MAX_SHARE = 12_000;           // one encrypted login
const SHARE_MAX_MS = 7 * 24 * 60 * 60 * 1000;
const SHARE_TRIES = 5;             // wrong codes before a shared login is thrown away
const PAIR_TTL_MS = 2 * 60 * 1000;
const CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"; // no 0/O, 1/I
const ID_RE = /^[A-Za-z0-9_-]{22}$/;      // 16 random bytes, base64url
const SECRET_RE = /^[A-Za-z0-9_-]{43}$/;  // 32 random bytes, base64url

const CORS = {
  "Access-Control-Allow-Origin": "*", // auth is a bearer secret, never cookies, so any origin is fine
  "Access-Control-Allow-Methods": "GET, PUT, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Max-Age": "86400",
};
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { ...CORS, "Content-Type": "application/json", "Cache-Control": "no-store" } });

async function sha256hex(s) {
  const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(h)].map(b => b.toString(16).padStart(2, "0")).join("");
}
async function fingerprint(s) { // first 16 bytes of SHA-256, base64url
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))).slice(0, 16);
  return btoa(String.fromCharCode(...h)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function sameStr(a, b) { // constant-time-ish compare of equal-length hex strings
  if (a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// Request limits. Each count is kept by Cloudflare for a minute, in memory; NandNest stores no addresses.
async function over(limiter, key) {
  if (!limiter) return false;
  try { return !(await limiter.limit({ key })).success; } catch { return false; } // never lock people out because the counter failed
}
const slow = () => json({ error: "slow down" }, 429);
// Reads the body but gives up as soon as it passes the size limit.
async function readBody(req, max) {
  if (+(req.headers.get("Content-Length") || 0) > max * 3) return null;
  const rd = req.body?.getReader(); if (!rd) return "";
  const parts = []; let size = 0;
  for (;;) {
    const { done, value } = await rd.read(); if (done) break;
    size += value.length; if (size > max * 3) { await rd.cancel(); return null; }
    parts.push(value);
  }
  const all = new Uint8Array(size); let at = 0; for (const p of parts) { all.set(p, at); at += p.length; }
  const text = new TextDecoder().decode(all);
  return text.length > max ? null : text;
}

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    const url = new URL(req.url);
    const parts = url.pathname.split("/").filter(Boolean); // ["v1", "vault", id] | ["v1", "pair"] | ["v1", "pair", code]
    const ip = req.headers.get("CF-Connecting-IP") || "unknown";
    try {
      if (await over(env.LIMIT_ALL, ip)) return slow();
      if (parts[0] !== "v1") return parts.length === 0 ? json({ app: "nandnest-sync", ok: true }) : json({ error: "not found" }, 404);

      if (parts[1] === "vault" && parts.length === 3) {
        const id = parts[2];
        if (!ID_RE.test(id)) return json({ error: "bad id" }, 400);
        const secret = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
        if (!SECRET_RE.test(secret)) return json({ error: "auth" }, 401);
        const stub = env.VAULT.get(env.VAULT.idFromName(id));
        const hash = await sha256hex(secret);
        if (req.method === "GET") return json(...await stub.read(hash));
        if (req.method === "PUT") {
          const body = await readBody(req, MAX_BLOB + 100);
          if (body === null) return json({ error: "too big" }, 413);
          let p; try { p = JSON.parse(body); } catch { return json({ error: "bad json" }, 400); }
          if (!p || !p.blob || typeof p.blob !== "object" || Array.isArray(p.blob) || !Number.isInteger(p.rev) || p.rev < 0) return json({ error: "bad request" }, 400);
          if (p.rev === 0 && await over(env.LIMIT_NEW, "vault:" + ip)) return slow(); // new vaults
          return json(...await stub.write(hash, JSON.stringify(p.blob), p.rev));
        }
        if (req.method === "DELETE") return json(...await stub.wipe(hash));
        return json({ error: "method" }, 405);
      }

      // A lost device. Its id is a fingerprint of a random secret that only its owner's other devices know.
      // PUT with that secret marks it lost; the device then reads the secret here, checks it, and erases itself.
      if (parts[1] === "lost" && parts.length === 3) {
        const id = parts[2];
        if (!ID_RE.test(id)) return json({ error: "bad id" }, 400);
        const stub = env.VAULT.get(env.VAULT.idFromName("lost:" + id));
        if (req.method === "GET") return json(...await stub.lostRead());
        if (req.method === "POST") return json(...await stub.lostErased());
        if (req.method === "PUT") {
          const secret = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
          if (!SECRET_RE.test(secret) || !sameStr(await fingerprint(secret), id)) return json({ error: "auth" }, 401);
          if (await over(env.LIMIT_NEW, "lost:" + ip)) return slow();
          return json(...await stub.lostMark(secret));
        }
        return json({ error: "method" }, 405);
      }

      // One shared login. The person sharing it holds "own" (to watch or cancel it). The person opening it sends a proof
      // made from the link's key and the code, so neither the link nor the code alone gets anything out.
      if (parts[1] === "share" && parts.length === 3) {
        const id = parts[2];
        if (!ID_RE.test(id)) return json({ error: "bad id" }, 400);
        const secret = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
        if (!SECRET_RE.test(secret)) return json({ error: "auth" }, 401);
        const stub = env.PAIR.get(env.PAIR.idFromName("share:" + id));
        const hash = await sha256hex(secret);
        if (req.method === "GET") return json(...await stub.shareStatus(hash));
        if (req.method === "DELETE") return json(...await stub.shareCancel(hash));
        if (await over(env.LIMIT_NEW, "share:" + ip)) return slow();
        if (req.method === "POST") return json(...await stub.shareTake(hash));
        if (req.method === "PUT") {
          const body = await readBody(req, MAX_SHARE);
          if (body === null) return json({ error: "too big" }, 413);
          let p; try { p = JSON.parse(body); } catch { return json({ error: "bad json" }, 400); }
          if (typeof p?.blob !== "string" || !p.blob || !SECRET_RE.test(p.proof || "") || !Number.isInteger(p.opens) || p.opens < 1 || p.opens > 5
            || !Number.isInteger(p.ttl) || p.ttl < 60 || p.ttl * 1000 > SHARE_MAX_MS) return json({ error: "bad request" }, 400);
          return json(...await stub.sharePut(hash, await sha256hex(p.proof), p.blob, p.opens, p.ttl * 1000));
        }
        return json({ error: "method" }, 405);
      }

      if (parts[1] === "pair" && parts.length === 2 && req.method === "POST") {
        if (await over(env.LIMIT_NEW, "pair:" + ip)) return slow();
        const body = await readBody(req, MAX_PAIR);
        if (body === null) return json({ error: "too big" }, 413);
        let p; try { p = JSON.parse(body); } catch { return json({ error: "bad json" }, 400); }
        if (typeof p?.payload !== "string" || !p.payload) return json({ error: "bad request" }, 400);
        for (let tries = 0; tries < 5; tries++) {
          const rnd = crypto.getRandomValues(new Uint8Array(6));
          const code = [...rnd].map(b => CODE_ALPHABET[b % 32]).join("");
          const ok = await env.PAIR.get(env.PAIR.idFromName(code)).put(p.payload, PAIR_TTL_MS);
          if (ok) return json({ code, expiresIn: PAIR_TTL_MS / 1000 });
        }
        return json({ error: "busy" }, 503);
      }
      if (parts[1] === "pair" && parts.length === 3 && req.method === "GET") {
        const code = parts[2].toUpperCase().replace(/[^0-9A-Z]/g, "");
        if (code.length !== 6) return json({ error: "bad code" }, 400);
        if (await over(env.LIMIT_NEW, "take:" + ip)) return slow(); // nobody gets to guess codes quickly
        const payload = await env.PAIR.get(env.PAIR.idFromName(code)).take();
        return payload ? json({ payload }) : json({ error: "not found" }, 404);
      }
      return json({ error: "not found" }, 404);
    } catch (e) {
      return json({ error: "server" }, 500);
    }
  },
};

// One Durable Object per synced vault: strongly consistent, so two devices can't overwrite each other.
// A write must name the revision it was based on; if another device wrote first the device gets 409,
// downloads the newer copy, merges and tries again.
// blockConcurrencyWhile: checking and changing happen in one go, so two requests at the same moment can't both pass the check.
export class Vault extends DurableObject {
  async read(hash) {
    const s = this.ctx.storage;
    const owner = await s.get("hash");
    if (!owner) return [{ error: "not found" }, 404];
    if (!sameStr(owner, hash)) return [{ error: "auth" }, 403];
    if (await s.get("gone")) return [{ error: "gone" }, 410];
    return [{ rev: (await s.get("rev")) || 0, blob: JSON.parse((await s.get("blob")) || "null") }, 200];
  }
  async write(hash, blobStr, rev) {
    return this.ctx.blockConcurrencyWhile(async () => {
      if (blobStr.length > MAX_BLOB) return [{ error: "too big" }, 413];
      const s = this.ctx.storage;
      const owner = await s.get("hash");
      if (owner && !sameStr(owner, hash)) return [{ error: "auth" }, 403];
      if (owner && await s.get("gone")) return [{ error: "gone" }, 410];
      const cur = owner ? (await s.get("rev")) || 0 : 0;
      if (rev !== cur) return [{ error: "conflict", rev: cur }, 409];
      await s.put({ hash, rev: cur + 1, blob: blobStr, updated: Date.now() });
      return [{ rev: cur + 1 }, 200];
    });
  }
  async wipe(hash) {
    const s = this.ctx.storage;
    const owner = await s.get("hash");
    if (!owner) return [{ ok: true }, 200];
    if (!sameStr(owner, hash)) return [{ error: "auth" }, 403];
    // Everything goes except a small "closed" note, so a removed device can't quietly start it again.
    await s.deleteAll();
    await s.put({ hash: owner, gone: true });
    return [{ ok: true }, 200];
  }
  // Used by the objects named "lost:<id>" only.
  async lostRead() {
    const lost = await this.ctx.storage.get("lost");
    return lost ? [{ lost, erased: (await this.ctx.storage.get("erased")) || null }, 200] : [{ error: "not found" }, 404];
  }
  async lostMark(secret) { await this.ctx.storage.put("lost", secret); return [{ ok: true }, 200]; }
  async lostErased() {
    const s = this.ctx.storage;
    if (!(await s.get("lost"))) return [{ error: "not found" }, 404];
    if (!(await s.get("erased"))) await s.put("erased", Date.now());
    return [{ ok: true }, 200];
  }
}

// One tiny Durable Object per link code. It forgets the payload after it's read once or after 2 minutes.
export class Pair extends DurableObject {
  async put(payload, ttl) {
    return this.ctx.blockConcurrencyWhile(async () => {
      const s = this.ctx.storage;
      const exp = await s.get("exp");
      if (exp && exp > Date.now()) return false; // code already in use
      await s.put({ payload, exp: Date.now() + ttl });
      await s.setAlarm(Date.now() + ttl);
      return true;
    });
  }
  async take() {
    return this.ctx.blockConcurrencyWhile(async () => {
      const s = this.ctx.storage;
      const [payload, exp] = [await s.get("payload"), await s.get("exp")];
      await s.deleteAll();
      return payload && exp > Date.now() ? payload : null;
    });
  }
  // Used by the objects named "share:<id>" only: one encrypted login, gone after its last opening or when its time is up.
  async sharePut(own, proof, blob, opens, ttl) {
    return this.ctx.blockConcurrencyWhile(async () => {
      const s = this.ctx.storage;
      if (await s.get("own")) return [{ error: "conflict" }, 409];
      const exp = Date.now() + ttl;
      await s.put({ own, proof, blob, left: opens, tries: 0, opened: 0, exp });
      await s.setAlarm(exp);
      return [{ exp }, 200];
    });
  }
  async shareTake(proof) {
    return this.ctx.blockConcurrencyWhile(async () => {
      const s = this.ctx.storage, m = await s.get(["proof", "blob", "left", "tries", "opened", "exp"]);
      if (!m.get("blob") || m.get("exp") <= Date.now()) return [{ error: "not found" }, 404];
      if (!sameStr(m.get("proof"), proof)) {
        const tries = m.get("tries") + 1;
        await s.put("tries", tries);
        if (tries >= SHARE_TRIES) await s.delete("blob");
        return [{ wrong: true, left: SHARE_TRIES - tries }, 200];
      }
      const left = m.get("left") - 1;
      await s.put({ left, tries: 0, opened: m.get("opened") + 1 });
      if (left <= 0) await s.delete("blob");
      return [{ blob: m.get("blob"), left }, 200];
    });
  }
  async shareStatus(own) {
    const m = await this.ctx.storage.get(["own", "blob", "left", "tries", "opened", "exp"]);
    if (!m.get("own") || m.get("exp") <= Date.now()) return [{ error: "not found" }, 404];
    if (!sameStr(m.get("own"), own)) return [{ error: "auth" }, 403];
    return [{ live: !!m.get("blob"), left: m.get("left"), opened: m.get("opened"), blocked: m.get("tries") >= SHARE_TRIES, exp: m.get("exp") }, 200];
  }
  async shareCancel(own) {
    const s = this.ctx.storage, owner = await s.get("own");
    if (!owner) return [{ ok: true }, 200];
    if (!sameStr(owner, own)) return [{ error: "auth" }, 403];
    await s.deleteAlarm(); await s.deleteAll();
    return [{ ok: true }, 200];
  }
  async alarm() { await this.ctx.storage.deleteAll(); }
}
