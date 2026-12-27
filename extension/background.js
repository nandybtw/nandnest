// NandNest background worker. Holds the unlocked key in chrome.storage.session (memory only, never written
// to disk, only readable by NandNest's own pages) so it can fill and save logins while you browse.
importScripts("lib/sitedata.js", "core.js");
const SESSION = "khSession", PENDING = "khPending", CAPTURED = "khCaptured", HINTS = "khHints", NEVER = "khNever", PK_REQ = "khPasskey", PK_HAS = "khHasPasskeys";
const LOCK_MINUTES = 15, CAPTURE_TTL = 3 * 60 * 1000;

function bump() { chrome.alarms.create("lock", { delayInMinutes: LOCK_MINUTES }); }
chrome.alarms.onAlarm.addListener((a) => { if (a.name === "lock") chrome.storage.session.remove(SESSION); });

async function getSession() {
  const s = (await chrome.storage.session.get(SESSION))[SESSION];
  const blob = await store.init();
  if (!s || !blob || s.salt !== blob.salt || s.iter !== blob.iter) return null;
  try {
    const key = await keyFromRaw(b64.from(s.raw));
    return { key, salt: b64.from(s.salt), iter: s.iter, data: await decryptWithKey(key, blob) };
  } catch { return null; }
}
async function saveSession(sess) { const blob = await encryptVault(sess.key, sess.salt, sess.iter, sess.data); await store.set(blob); return blob; }
async function getMap(name) { return (await chrome.storage.session.get(name))[name] || {}; }
async function setMap(name, v) { await chrome.storage.session.set({ [name]: v }); }

function syncLater(sess) {
  if (!syncIsOn(sess.data)) return;
  syncOnce(sess, () => saveSession(sess)).catch(() => {}); // the app retries and reports problems
}

// The passkey window was closed without an answer: tell the page it was cancelled.
chrome.windows.onRemoved.addListener(async (win) => {
  const q = (await chrome.storage.session.get(PK_REQ))[PK_REQ];
  if (!q || q.win !== win) return;
  await chrome.storage.session.remove(PK_REQ);
  chrome.tabs.sendMessage(q.tab, { type: "pkResult", id: q.id, result: { error: "NotAllowedError" } }, { documentId: q.doc }).catch(() => {});
});

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  handle(msg, sender).then(reply, (e) => reply({ error: String(e && e.message || e) }));
  return true;
});

async function handle(msg, sender) {
  // Messages from websites come only from NandNest's content script in the top frame of a tab.
  const fromPage = !!sender.tab;
  if (fromPage && sender.frameId !== 0) return { error: "frame" };
  const host = fromPage ? hostOf(sender.url) : "";
  const proto = fromPage ? (/^[a-z]+:/.exec(sender.url || "") || [""])[0] : "";
  const tabId = fromPage ? sender.tab.id : null;

  switch (msg.type) {
    case "activity": bump(); return { ok: true };

    case "lookup": { // which saved logins fit this site (no passwords)
      if (!fromPage || !host) return { items: [] };
      const sess = await getSession();
      if (!sess) return { locked: true, hasVault: !!store.get() };
      // Not a sign that you're here (a page can focus boxes by itself), so it doesn't put off the lock.
      return { items: sess.data.entries.filter(x => x.pw && matchKind(x, host, proto) === "yes").map(x => ({ id: x.id, site: x.site, user: x.user || "" })) };
    }

    case "fill": { // the person picked a login in the dropdown on this page
      if (!fromPage) return { error: "nope" };
      const sess = await getSession(); if (!sess) return { locked: true };
      const x = sess.data.entries.find(e => e.id === msg.id);
      if (!x || matchKind(x, host, proto) !== "yes") return { error: "nomatch" };
      bump();
      return { user: x.user || "", pw: x.pw || "" };
    }

    // ----- passkeys -----
    case "pkReady": return { ready: fromPage && !!(await store.init()) };

    case "pkRequest": { // a site wants to save a passkey or sign in with one: ask in NandNest's own window
      const url = new URL(sender.url || "about:blank");
      if (!fromPage || !(url.protocol === "https:" || url.hostname === "localhost") || !sender.documentId) return { native: true };
      const req = pkRequest(msg.kind, msg.options, url.hostname);
      if (!req || !(await store.init())) return { native: true };
      const local = await chrome.storage.local.get([NEVER, PK_HAS]);
      if (req.kind === "create" && (local[NEVER] || []).includes(baseDomain(url.hostname))) return { native: true };
      const sess = await getSession();
      if (req.kind === "get" && !(sess ? pkMatches(sess.data, req).length : local[PK_HAS])) return { native: true }; // nothing of ours here
      const old = (await chrome.storage.session.get(PK_REQ))[PK_REQ];
      if (old) { try { await chrome.windows.update(old.win, { focused: true }); return { busy: true }; } catch {} } // one question at a time
      const id = b64u(crypto.getRandomValues(new Uint8Array(16)));
      const entry = { ...req, id, origin: url.origin, host: url.hostname, tab: tabId, doc: sender.documentId };
      await chrome.storage.session.set({ [PK_REQ]: entry });
      try {
        const at = await chrome.windows.get(sender.tab.windowId).catch(() => null), W = 420, H = 600;
        const win = await chrome.windows.create({ url: "index.html?passkey=" + id, type: "popup", width: W, height: H, focused: true,
          ...(at && at.width ? { left: Math.max(0, Math.round(at.left + (at.width - W) / 2)), top: Math.max(0, at.top + 80) } : {}) });
        await chrome.storage.session.set({ [PK_REQ]: { ...entry, win: win.id } });
        return { id };
      } catch { await chrome.storage.session.remove(PK_REQ); return { native: true }; }
    }

    case "pkCancel": { // the site gave up
      const q = (await chrome.storage.session.get(PK_REQ))[PK_REQ];
      if (!fromPage || !q || q.id !== msg.id || q.tab !== tabId) return {};
      await chrome.storage.session.remove(PK_REQ); chrome.windows.remove(q.win).catch(() => {});
      return {};
    }

    case "syncSoon": { // NandNest's window saved something and is closing
      if (fromPage && !(sender.url || "").startsWith(chrome.runtime.getURL(""))) return {};
      const sess = await getSession(); if (sess) syncLater(sess);
      return {};
    }

    case "openPopup": { try { await chrome.action.openPopup(); return { ok: true }; } catch { return { ok: false }; } }

    case "hint": { // a username typed on this site (for two-step logins where the password comes on the next page)
      if (!fromPage || !msg.username) return {};
      const h = await getMap(HINTS); h[baseDomain(host)] = { username: msg.username, time: Date.now() }; await setMap(HINTS, h);
      return {};
    }

    case "captured": { // a login form was submitted
      if (!fromPage || !host || !msg.password) return {};
      const never = (await chrome.storage.local.get(NEVER))[NEVER] || [];
      if (never.includes(baseDomain(host))) return { ignored: true };
      let username = msg.username || "";
      if (!username) { const h = (await getMap(HINTS))[baseDomain(host)]; if (h && Date.now() - h.time < 10 * 60 * 1000) username = h.username; }
      const c = await getMap(CAPTURED); c[tabId] = { host, proto, username, password: msg.password, time: Date.now() }; await setMap(CAPTURED, c);
      return { ok: true };
    }

    case "pending": { // should this page show "Save login?"
      if (!fromPage) return {};
      const c = await getMap(CAPTURED), item = c[tabId];
      if (!item || Date.now() - item.time > CAPTURE_TTL || baseDomain(item.host) !== baseDomain(host)) return {};
      const sess = await getSession();
      if (sess) {
        const same = sess.data.entries.find(x => entryMatchesHost(x, item.host) && (x.user || "").toLowerCase() === item.username.toLowerCase());
        if (same && same.pw === item.password) { delete c[tabId]; await setMap(CAPTURED, c); return {}; }
        return { show: true, host: item.host, username: item.username, mode: same ? "update" : "save" };
      }
      return { show: true, host: item.host, username: item.username, mode: "save", locked: true };
    }

    case "save": {
      const c = await getMap(CAPTURED), item = c[tabId];
      if (!item) return { error: "gone" };
      delete c[tabId]; await setMap(CAPTURED, c);
      const sess = await getSession();
      if (!sess) { // keep it until NandNest is unlocked
        const p = (await chrome.storage.session.get(PENDING))[PENDING] || []; p.push(item);
        await chrome.storage.session.set({ [PENDING]: p });
        let opened = false; try { await chrome.action.openPopup(); opened = true; } catch {}
        return { locked: true, opened };
      }
      const result = applySave(sess.data, item);
      await saveSession(sess); bump(); syncLater(sess);
      return { result };
    }

    case "dismiss": {
      const c = await getMap(CAPTURED), item = c[tabId]; delete c[tabId]; await setMap(CAPTURED, c);
      if (msg.never && item) { const n = (await chrome.storage.local.get(NEVER))[NEVER] || []; n.push(baseDomain(item.host)); await chrome.storage.local.set({ [NEVER]: [...new Set(n)] }); }
      return { ok: true };
    }
  }
  return { error: "unknown" };
}
