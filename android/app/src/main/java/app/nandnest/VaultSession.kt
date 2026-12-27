package app.nandnest

import android.content.Context
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Holds the unlocked vault key in memory only (never written to disk) for a few minutes, so the
 * autofill service can fill logins. The encrypted vault itself lives in the app's private files.
 */
object VaultSession {
    private const val TIMEOUT_MS = 5 * 60 * 1000L
    @Volatile private var raw: ByteArray? = null
    @Volatile var salt: String? = null; private set
    @Volatile var iter: Int = 0; private set
    @Volatile private var expires = 0L
    private val pending = mutableListOf<JSONObject>()

    fun unlock(rawB64: String, saltB64: String, iterations: Int) {
        lock()
        raw = Base64.getDecoder().decode(rawB64); salt = saltB64; iter = iterations; touch()
    }
    fun lock() { raw?.fill(0); raw = null; salt = null }
    fun touch() { expires = SystemClock.elapsedRealtime() + TIMEOUT_MS }
    private fun rawIfValid(): ByteArray? {
        if (raw != null && SystemClock.elapsedRealtime() > expires) lock()
        return raw
    }
    /** For a new screen of the app to open without asking again while still unlocked. */
    fun sessionJson(): String {
        val r = rawIfValid() ?: return ""
        return JSONObject().put("raw", Base64.getEncoder().encodeToString(r)).put("salt", salt).put("iter", iter).toString()
    }

    private fun file(ctx: Context) = File(ctx.filesDir, "vault.json")
    fun readBlobText(ctx: Context): String = file(ctx).takeIf { it.exists() }?.readText() ?: ""
    fun readBlob(ctx: Context): JSONObject? = readBlobText(ctx).takeIf { it.isNotBlank() }?.let { runCatching { JSONObject(it) }.getOrNull() }
    fun writeBlob(ctx: Context, json: String) {
        val f = file(ctx)
        if (json.isBlank()) { f.delete(); return }
        val tmp = File(ctx.filesDir, "vault.json.tmp")
        tmp.writeText(json); tmp.renameTo(f)
    }

    /** Decrypted logins, or null when locked. */
    fun entries(ctx: Context): JSONArray? {
        val r = rawIfValid() ?: return null
        val blob = readBlob(ctx) ?: return null
        if (blob.optString("salt") != salt || blob.optInt("iter") != iter) return null
        return runCatching { decrypt(r, blob).optJSONArray("entries") ?: JSONArray() }.getOrNull()
    }

    // Must match blobAad in core.js: AES-256-GCM, AAD = JSON.stringify([app, v, kdf, iter, salt]), plus the
    // second key's id for version 2 (second lock on). The key we hold already has the second key mixed in.
    private fun decrypt(key: ByteArray, blob: JSONObject): JSONObject {
        val dec = Base64.getDecoder()
        val aad = "[\"${blob.getString("app")}\",${blob.getInt("v")},\"${blob.getString("kdf")}\",${blob.getInt("iter")},\"${blob.getString("salt")}\"${if (blob.getInt("v") == 2) ",\"${blob.getString("sk")}\"" else ""}]"
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, dec.decode(blob.getString("iv"))))
        c.updateAAD(aad.toByteArray(Charsets.UTF_8))
        return JSONObject(String(c.doFinal(dec.decode(blob.getString("ct"))), Charsets.UTF_8))
    }

    @Synchronized fun addPending(item: JSONObject) { pending.add(item) }
    @Synchronized fun takePending(): String { val a = JSONArray(pending); pending.clear(); return a.toString() }
}
