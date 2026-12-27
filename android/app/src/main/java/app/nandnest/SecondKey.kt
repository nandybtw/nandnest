package app.nandnest

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * This phone's copy of the second lock's key (see core.js). It is encrypted with a key that never leaves Android's
 * secure hardware, so a copy of the app's files alone doesn't reveal it.
 */
object SecondKey {
    private const val ALIAS = "nandnest_second_lock"
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("nandnest_second_lock", Context.MODE_PRIVATE)

    private fun key(create: Boolean): SecretKey? {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        if (!create) return null
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(spec) }.generateKey()
    }

    fun load(ctx: Context): String = runCatching {
        val p = prefs(ctx); val ct = p.getString("ct", null) ?: return ""
        val c = Cipher.getInstance("AES/GCM/NoPadding"); val dec = Base64.getDecoder()
        c.init(Cipher.DECRYPT_MODE, key(false) ?: return "", GCMParameterSpec(128, dec.decode(p.getString("iv", ""))))
        String(c.doFinal(dec.decode(ct)), Charsets.UTF_8)
    }.getOrDefault("")

    /** The page reads it back after saving, so a phone that can't keep it never turns the second lock on. */
    fun save(ctx: Context, json: String) {
        if (json.isBlank()) { prefs(ctx).edit().clear().commit(); return }
        runCatching {
            val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE, key(true)); val enc = Base64.getEncoder()
            val ct = enc.encodeToString(c.doFinal(json.toByteArray()))
            prefs(ctx).edit().putString("ct", ct).putString("iv", enc.encodeToString(c.iv)).commit()
        }
    }
}
