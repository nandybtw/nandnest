package app.nandnest

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.provider.Settings
import androidx.annotation.RequiresApi
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.domerrors.DomError
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotAllowedError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import org.json.JSONArray
import org.json.JSONObject
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.net.ssl.HttpsURLConnection
import kotlin.concurrent.thread

/** Settings and small helpers for passkeys. The passkeys themselves are made and used in core.js. */
object Passkeys {
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("nandnest_passkeys", Context.MODE_PRIVATE)
    /** Only a yes or no, so a locked NandNest knows whether offering to unlock makes sense. */
    fun note(ctx: Context, yes: Boolean) = prefs(ctx).edit().putBoolean("has", yes).apply()
    fun any(ctx: Context) = prefs(ctx).getBoolean("has", false)

    fun state(ctx: Context): String {
        if (Build.VERSION.SDK_INT < 34) return ""
        val cm = ctx.getSystemService(android.credentials.CredentialManager::class.java) ?: return ""
        return if (runCatching { cm.isEnabledCredentialProviderService(ComponentName(ctx, PasskeyService::class.java)) }.getOrDefault(false)) "on" else "off"
    }
    fun openSettings(ctx: Context) {
        if (Build.VERSION.SDK_INT < 34) return
        runCatching { ctx.startActivity(Intent(Settings.ACTION_CREDENTIAL_PROVIDER).setData(Uri.parse("package:${ctx.packageName}"))) }
            .onFailure { runCatching { ctx.startActivity(Intent(Settings.ACTION_SETTINGS)) } }
    }

    private fun list(a: JSONArray?) = (0 until (a?.length() ?: 0)).map { a!!.getJSONObject(it) }

    /** Saved passkeys for a sign-in request: login and passkey pairs. */
    fun matches(entries: JSONArray, options: JSONObject): List<Pair<JSONObject, JSONObject>> {
        val rpId = options.optString("rpId"); if (rpId.isEmpty()) return emptyList()
        val allow = list(options.optJSONArray("allowCredentials")).map { it.optString("id") }
        return list(entries).flatMap { e -> list(e.optJSONArray("passkeys")).filter { it.optString("rpId") == rpId && (allow.isEmpty() || it.optString("id") in allow) }.map { e to it } }
    }

    /** NandNest makes ES256 passkeys, which practically every site accepts. */
    fun canMake(options: JSONObject): Boolean {
        val p = options.optJSONArray("pubKeyCredParams"); return p == null || p.length() == 0 || list(p).any { it.optInt("alg") == -7 }
    }

    /** The trusted browsers in Browsers.kt, in the form Android wants. Only they may speak for a website. */
    val browserList: String by lazy {
        val apps = JSONArray()
        for ((pkg, certs) in Browsers.CERTS) {
            val sigs = JSONArray()
            for (c in certs) sigs.put(JSONObject().put("build", "release").put("cert_fingerprint_sha256", c.uppercase().chunked(2).joinToString(":")))
            apps.put(JSONObject().put("type", "android").put("info", JSONObject().put("package_name", pkg).put("signatures", sigs)))
        }
        JSONObject().put("apps", apps).toString()
    }

    /** Does this website's own file say that this app, signed with this certificate, may use its logins? */
    fun linked(json: String, pkg: String, certs: Collection<String>): Boolean = runCatching {
        list(JSONArray(json)).any { s ->
            val rel = s.optJSONArray("relation"); val t = s.optJSONObject("target") ?: return@any false
            val prints = t.optJSONArray("sha256_cert_fingerprints")
            (0 until (rel?.length() ?: 0)).any { rel!!.optString(it) == "delegate_permission/common.get_login_creds" } &&
                t.optString("namespace") == "android_app" && t.optString("package_name") == pkg &&
                (0 until (prints?.length() ?: 0)).any { prints!!.optString(it).replace(":", "").lowercase() in certs }
        }
    }.getOrDefault(false)

    fun assetLinks(rpId: String): String? = runCatching {
        if (!Regex("^[a-z0-9-]+(\\.[a-z0-9-]+)+$").matches(rpId)) return null
        val c = URL("https://$rpId/.well-known/assetlinks.json").openConnection() as HttpsURLConnection
        c.instanceFollowRedirects = false; c.connectTimeout = 8000; c.readTimeout = 8000
        try {
            if (c.responseCode != 200) return null
            val b = c.inputStream.use { s -> val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(8192); while (out.size() < 1_000_000) { val n = s.read(buf); if (n < 0) break; out.write(buf, 0, n) }; out }
            b.toString("UTF-8")
        } finally { c.disconnect() }
    }.getOrNull()

    fun b64u(b: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
}

/** Android asks this service which passkeys NandNest has. It answers with names only; PasskeyActivity does the rest. */
@RequiresApi(34)
class PasskeyService : CredentialProviderService() {
    private fun ticket(what: String, id: String? = null): PendingIntent = PendingIntent.getActivity(this, SecureRandom().nextInt(),
        Intent(this, PasskeyActivity::class.java).putExtra(PasskeyActivity.WHAT, what).putExtra(PasskeyActivity.PASSKEY, id),
        PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT) // Android adds the request to it

    override fun onBeginCreateCredentialRequest(request: BeginCreateCredentialRequest, cancellationSignal: CancellationSignal,
                                                callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>) {
        val out = BeginCreateCredentialResponse.Builder()
        val ok = request is BeginCreatePublicKeyCredentialRequest && VaultSession.readBlob(this) != null &&
            runCatching { Passkeys.canMake(JSONObject(request.requestJson)) }.getOrDefault(false)
        if (ok) out.addCreateEntry(CreateEntry.Builder("NandNest", ticket(PasskeyActivity.CREATE)).setDescription("Save it in your vault.").build())
        callback.onResult(out.build())
    }

    override fun onBeginGetCredentialRequest(request: BeginGetCredentialRequest, cancellationSignal: CancellationSignal,
                                             callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>) {
        callback.onResult(answer(this, request, ::ticket))
    }

    override fun onClearCredentialStateRequest(request: ProviderClearCredentialStateRequest, cancellationSignal: CancellationSignal,
                                               callback: OutcomeReceiver<Void?, ClearCredentialException>) { callback.onResult(null) }

    companion object {
        fun answer(ctx: Context, request: BeginGetCredentialRequest, ticket: (String, String?) -> PendingIntent): BeginGetCredentialResponse {
            val out = BeginGetCredentialResponse.Builder()
            val asks = request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()
            if (asks.isEmpty() || !Passkeys.any(ctx)) return out.build()
            val entries = VaultSession.entries(ctx) ?: return out.addAuthenticationAction(AuthenticationAction("Unlock NandNest", ticket(PasskeyActivity.UNLOCK, null))).build()
            for (o in asks) for ((e, k) in runCatching { Passkeys.matches(entries, JSONObject(o.requestJson)) }.getOrDefault(emptyList())) {
                val name = k.optString("name").ifEmpty { e.optString("user") }.ifEmpty { e.optString("site") }.ifEmpty { "Your account" }
                out.addCredentialEntry(PublicKeyCredentialEntry.Builder(ctx, name, ticket(PasskeyActivity.GET, k.optString("id")), o).setDisplayName("NandNest").build())
            }
            return out.build()
        }
    }
}

/** NandNest's passkey screen: unlock, then save or use one passkey. Private: only Android can open it, through a ticket from PasskeyService. */
@RequiresApi(34)
class PasskeyActivity : MainActivity() {
    companion object {
        const val WHAT = "nandnest_passkey"; const val PASSKEY = "nandnest_passkey_id"
        const val CREATE = "create"; const val GET = "get"; const val UNLOCK = "unlock"
    }
    private val what get() = intent.getStringExtra(WHAT) ?: ""
    private var question = ""
    private var ready = false
    private val lock = Object()

    override fun onCreate(savedInstanceState: Bundle?) {
        setResult(RESULT_CANCELED)
        super.onCreate(savedInstanceState)
        if (what == UNLOCK) { ready = true; return }
        // Checking an app's link to the website needs the internet, so not on the main thread. The page waits in passkeyQuestion.
        thread {
            val q = runCatching { prepare() }.getOrNull()
            if (q == null) runOnUiThread { fail(SecurityError()) }
            synchronized(lock) { question = q ?: ""; ready = true; lock.notifyAll() }
        }
    }

    /** The checked request, or null when the caller has no right to this website's passkeys. */
    private fun prepare(): String? {
        val app: CallingAppInfo; val json: String; val hash: ByteArray?
        if (what == CREATE) {
            val r = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: return null
            val c = r.callingRequest as? CreatePublicKeyCredentialRequest ?: return null
            app = r.callingAppInfo; json = c.requestJson; hash = c.clientDataHash
        } else {
            val r = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return null
            val c = r.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull() ?: return null
            app = r.callingAppInfo; json = c.requestJson; hash = c.clientDataHash
        }
        val options = JSONObject(json)
        // A browser, speaking for a website. getOrigin throws unless it is one we trust, signed by its real maker.
        val site = if (app.isOriginPopulated()) app.getOrigin(Passkeys.browserList) ?: return null else null
        val rpId = (if (what == CREATE) options.optJSONObject("rp")?.optString("id") else options.optString("rpId")).orEmpty()
            .ifEmpty { site?.let { Uri.parse(it).host }.orEmpty() }
        if (rpId.isEmpty()) return null
        val q = JSONObject().put("kind", what).put("options", options).put("host", rpId)
        if (site != null) {
            q.put("origin", site)
            if (hash != null) q.put("clientDataHash", Passkeys.b64u(hash))
        } else {
            val certs = Trust.certs(this, app.packageName)
            if (certs.isEmpty() || !Passkeys.linked(Passkeys.assetLinks(rpId) ?: return null, app.packageName, certs)) return null
            val cert = app.signingInfo.apkContentsSigners.first().toByteArray()
            q.put("origin", "android:apk-key-hash:" + Passkeys.b64u(MessageDigest.getInstance("SHA-256").digest(cert))).put("appName", Trust.label(this, app.packageName))
        }
        intent.getStringExtra(PASSKEY)?.let { q.put("only", it) }
        return q.toString()
    }

    override fun passkeyQuestion(): String {
        synchronized(lock) { while (!ready) lock.wait(1000) }
        return question
    }

    /** Unlocked from Android's list: show the passkeys there now. */
    override fun vaultOpened() {
        if (what != UNLOCK || isFinishing) return
        val request = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent) ?: return finish()
        val response = PasskeyService.answer(this, request) { w, id -> PendingIntent.getActivity(this, SecureRandom().nextInt(),
            Intent(this, PasskeyActivity::class.java).putExtra(WHAT, w).putExtra(PASSKEY, id), PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT) }
        val out = Intent(); PendingIntentHandler.setBeginGetCredentialResponse(out, response)
        setResult(RESULT_OK, out); finish()
    }

    private fun fail(e: DomError?) {
        if (isFinishing) return
        val out = Intent()
        if (what == CREATE) PendingIntentHandler.setCreateCredentialException(out, if (e == null) CreateCredentialCancellationException() else CreatePublicKeyCredentialDomException(e))
        else PendingIntentHandler.setGetCredentialException(out, if (e == null) GetCredentialCancellationException() else GetPublicKeyCredentialDomException(e))
        setResult(RESULT_OK, out); finish()
    }

    override fun passkeyAnswered(json: String) {
        if (isFinishing || what == UNLOCK) return
        val a = JSONObject(json); val r = a.optJSONObject("response")
        if (r == null) return fail(when (a.optString("error")) { "" -> null; "InvalidStateError" -> InvalidStateError(); "NotSupportedError" -> NotSupportedError(); else -> NotAllowedError() })
        val out = Intent()
        if (what == CREATE) PendingIntentHandler.setCreateCredentialResponse(out, CreatePublicKeyCredentialResponse(r.toString()))
        else PendingIntentHandler.setGetCredentialResponse(out, GetCredentialResponse(PublicKeyCredential(r.toString())))
        setResult(RESULT_OK, out); finish()
    }
}
