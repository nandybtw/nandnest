// Carries passkey requests from the page to NandNest's background worker, and the answer back.
// The page can put anything in these messages, so the background trusts only what Chrome says about the tab.
(() => {
  if (window.__nandnestPk || !window.isSecureContext) return; window.__nandnestPk = true;
  const TAG = "nandnest-passkey"; let open = null; // { n, id }
  const back = (n, m) => window.postMessage({ tag: TAG, dir: "in", n, ...m }, location.origin);
  window.addEventListener("message", async (e) => {
    const m = e.data; if (e.source !== window || !m || m.tag !== TAG || m.dir !== "out") return;
    e.stopImmediatePropagation();
    try {
      if (m.kind === "cancel") { if (open && open.n === m.n) { chrome.runtime.sendMessage({ type: "pkCancel", id: open.id }); open = null; } return; }
      if (m.kind === "ready") { const r = await chrome.runtime.sendMessage({ type: "pkReady" }); return back(m.n, { response: !!(r && r.ready) }); }
      if (m.kind !== "create" && m.kind !== "get") return;
      back(m.n, { ack: true });
      // No click or key press on this page yet: a site can't pop NandNest up by itself.
      if (!navigator.userActivation?.hasBeenActive || JSON.stringify(m.options).length > 60000) return back(m.n, { native: true });
      const r = await chrome.runtime.sendMessage({ type: "pkRequest", kind: m.kind, options: m.options });
      if (r && r.id) open = { n: m.n, id: r.id }; else back(m.n, r && r.busy ? { error: "NotAllowedError" } : { native: true });
    } catch { back(m.n, { native: true }); }
  }, true);
  chrome.runtime.onMessage.addListener((m, sender) => {
    if (sender.id !== chrome.runtime.id || m.type !== "pkResult" || !open || open.id !== m.id) return;
    const n = open.n; open = null; back(n, m.result);
  });
})();
