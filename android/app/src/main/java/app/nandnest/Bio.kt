package app.nandnest

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Fingerprint unlock: the vault key is encrypted with a key inside Android's secure hardware (Keystore)
 * that can only be used right after a fingerprint/face check. New fingerprints added to the phone invalidate it.
 */
object Bio {
    private const val ALIAS = "nandnest_bio"
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("nandnest_bio", Context.MODE_PRIVATE)

    fun available(ctx: Context) =
        BiometricManager.from(ctx).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    fun enrolled(ctx: Context, salt: String): Boolean {
        val p = prefs(ctx)
        if (!p.contains("ct")) return false
        if (p.getString("salt", "") != salt) { off(ctx); return false }
        return true
    }

    fun off(ctx: Context) {
        prefs(ctx).edit().clear().apply()
        runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(ALIAS) }
    }

    private fun key(create: Boolean): SecretKey? {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        if (!create) return null
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= 30) spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(spec.build()) }.generateKey()
    }

    private fun prompt(activity: FragmentActivity, title: String, cipher: Cipher, done: (Cipher?, String?) -> Unit) {
        val cb = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) { done(result.cryptoObject?.cipher, null) }
            override fun onAuthenticationError(code: Int, msg: CharSequence) { done(null, msg.toString()) }
        }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title).setNegativeButtonText("Use master password")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG).build()
        BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), cb).authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    fun enroll(activity: FragmentActivity, rawB64: String, salt: String, done: (Boolean, String) -> Unit) {
        try {
            off(activity)
            val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE, key(true))
            prompt(activity, "Turn on fingerprint unlock", c) { cipher, err ->
                if (cipher == null) { done(false, err ?: "Cancelled"); return@prompt }
                try {
                    val ct = cipher.doFinal(Base64.getDecoder().decode(rawB64))
                    val enc = Base64.getEncoder()
                    prefs(activity).edit().putString("ct", enc.encodeToString(ct)).putString("iv", enc.encodeToString(cipher.iv)).putString("salt", salt).apply()
                    done(true, "")
                } catch (e: Exception) { done(false, e.message ?: "Error") }
            }
        } catch (e: Exception) { done(false, e.message ?: "This phone can't do it") }
    }

    fun unlock(activity: FragmentActivity, done: (String?) -> Unit) {
        try {
            val p = prefs(activity); val dec = Base64.getDecoder()
            val k = key(false) ?: run { off(activity); done(null); return }
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, k, GCMParameterSpec(128, dec.decode(p.getString("iv", ""))))
            prompt(activity, "Unlock NandNest", c) { cipher, _ ->
                if (cipher == null) { done(null); return@prompt }
                try { done(Base64.getEncoder().encodeToString(cipher.doFinal(dec.decode(p.getString("ct", ""))))) } catch (e: Exception) { done(null) }
            }
        } catch (e: android.security.keystore.KeyPermanentlyInvalidatedException) { off(activity); done(null) }
        catch (e: Exception) { done(null) }
    }
}
