// Runs inside the website, before its own code, so "create a passkey" and "sign in with a passkey" can go to NandNest.
// It holds nothing secret: it only passes the request to NandNest and hands back what you approved in NandNest's own
// window. If NandNest isn't involved, or you choose "Use another way", the browser's own passkeys work as before.
(() => {
  const C = navigator.credentials;
  if (!C || !window.PublicKeyCredential || !window.isSecureContext || window.top !== window) return;
  const native = { create: C.create.bind(C), get: C.get.bind(C) }, TAG = "nandnest-passkey";
  const U8 = Uint8Array, bytes = (v) => v instanceof ArrayBuffer ? new U8(v) : ArrayBuffer.isView(v) ? new U8(v.buffer, v.byteOffset, v.byteLength) : (() => { throw new TypeError("bytes"); })();
  const to = (v) => { let s = ""; for (const b of bytes(v)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
  const from = (s) => U8.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0)).buffer;
  const creds = (l) => l ? Array.from(l, c => ({ type: String(c.type), id: to(c.id) })) : [];
  const str = (v) => v == null ? undefined : String(v);

  let n = 0; const waiting = new Map();
  window.addEventListener("message", (e) => {
    if (e.source !== window || !e.data || e.data.tag !== TAG || e.data.dir !== "in") return;
    const w = waiting.get(e.data.n); if (w) { e.stopImmediatePropagation(); w(e.data); }
  }, true);
  // Resolves with { native: true }, { error } or { response }. If nobody answers (NandNest was just updated), use the browser.
  function ask(kind, options, signal) {
    return new Promise((done) => {
      const id = ++n, end = (r) => { clearTimeout(t); waiting.delete(id); done(r); };
      let t = setTimeout(() => end({ native: true }), 2000);
      waiting.set(id, (m) => { if (m.ack) return clearTimeout(t); end(m); });
      if (signal) signal.addEventListener("abort", () => { window.postMessage({ tag: TAG, dir: "out", n: id, kind: "cancel" }, location.origin); end({ aborted: true }); }, { once: true });
      window.postMessage({ tag: TAG, dir: "out", n: id, kind, options }, location.origin);
    });
  }
  const show = (o, props) => { for (const [k, v] of Object.entries(props)) Object.defineProperty(o, k, { value: v, enumerable: true, configurable: true }); return o; };
  function credential(json) {
    const r = json.response, made = !!r.attestationObject, proto = made ? window.AuthenticatorAttestationResponse : window.AuthenticatorAssertionResponse;
    const response = show(Object.create(proto.prototype), made
      ? { clientDataJSON: from(r.clientDataJSON), attestationObject: from(r.attestationObject), getTransports: () => [...r.transports], getAuthenticatorData: () => from(r.authenticatorData), getPublicKey: () => from(r.publicKey), getPublicKeyAlgorithm: () => r.publicKeyAlgorithm }
      : { clientDataJSON: from(r.clientDataJSON), authenticatorData: from(r.authenticatorData), signature: from(r.signature), userHandle: from(r.userHandle) });
    return show(Object.create(PublicKeyCredential.prototype), { id: json.id, rawId: from(json.rawId), type: json.type, authenticatorAttachment: json.authenticatorAttachment, response,
      getClientExtensionResults: () => structuredClone(json.clientExtensionResults), toJSON: () => structuredClone(json) });
  }
  async function viaNandNest(kind, opts, options) {
    const signal = opts.signal;
    if (signal && signal.aborted) return native[kind](opts);
    const r = await ask(kind, options, signal);
    if (r.aborted) throw signal.reason;
    if (r.error) throw new DOMException(r.error === "InvalidStateError" ? "A passkey for this account is already saved." : "The operation was cancelled.", r.error === "InvalidStateError" ? "InvalidStateError" : "NotAllowedError");
    return r.response ? credential(r.response) : native[kind](opts);
  }
  async function create(opts) {
    let o; const p = opts && opts.publicKey;
    if (!p) return native.create(opts);
    try {
      const s = p.authenticatorSelection || {}, x = p.extensions || {};
      o = { challenge: to(p.challenge), rp: { id: str(p.rp.id), name: str(p.rp.name) }, user: { id: to(p.user.id), name: str(p.user.name), displayName: str(p.user.displayName) },
        pubKeyCredParams: Array.from(p.pubKeyCredParams || [], a => ({ type: String(a.type), alg: Number(a.alg) })), excludeCredentials: creds(p.excludeCredentials),
        authenticatorSelection: { authenticatorAttachment: str(s.authenticatorAttachment) }, extensions: { credProps: !!x.credProps, prf: !!x.prf, largeBlob: !!x.largeBlob } };
    } catch { return native.create(opts); }
    if (opts.mediation === "conditional") return native.create(opts);
    return viaNandNest("create", opts, o);
  }
  async function get(opts) {
    let o; const p = opts && opts.publicKey;
    if (!p || opts.mediation === "conditional" || opts.mediation === "silent") return native.get(opts);
    try { o = { challenge: to(p.challenge), rpId: str(p.rpId), allowCredentials: creds(p.allowCredentials), extensions: { prf: !!(p.extensions || {}).prf } }; } catch { return native.get(opts); }
    return viaNandNest("get", opts, o);
  }
  try {
    Object.defineProperty(C, "create", { value: create, writable: true, configurable: true });
    Object.defineProperty(C, "get", { value: get, writable: true, configurable: true });
    // Sites ask this before offering passkeys. With NandNest the answer is yes, even on computers without a fingerprint reader.
    const has = PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable.bind(PublicKeyCredential);
    PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => (await has().catch(() => false)) || (await ask("ready", null)).response === true;
  } catch {}
})();
