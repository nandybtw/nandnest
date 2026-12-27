package app.nandnest

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONObject
import java.security.MessageDigest

/**
 * Decides whether an app really is what it says. Any app can claim to show instagram.com or call itself
 * com.instagram.something, but it can't copy the real app's signing certificate.
 */
object Trust {
    enum class Fit { NO, ASK, YES }

    private fun hex(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

    /** SHA-256 of the certificates an app is signed with, the current one last. Empty if Android won't say. */
    fun certs(ctx: Context, pkg: String): List<String> = runCatching {
        val info = ctx.packageManager.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo ?: return emptyList()
        val sigs = if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
        sigs?.map { hex(it.toByteArray()) } ?: emptyList()
    }.getOrDefault(emptyList())

    fun current(ctx: Context, pkg: String): String = certs(ctx, pkg).lastOrNull() ?: ""

    /** A well-known browser, signed by its real maker: its word on which website is open can be believed. */
    fun isBrowser(ctx: Context, pkg: String): Boolean {
        val ok = Browsers.CERTS[pkg] ?: return false
        return certs(ctx, pkg).any { it in ok }
    }

    // "Yes, this is the real app" answers, kept on this phone. They hold only for the same app with the same certificate.
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("nandnest_trust", Context.MODE_PRIVATE)
    private fun approval(ctx: Context, pkg: String, target: String): String? {
        val sig = current(ctx, pkg); return if (sig.isEmpty()) null else "$pkg|$sig|$target"
    }
    private fun approved(ctx: Context, pkg: String, target: String) = approval(ctx, pkg, target)?.let { prefs(ctx).getBoolean(it, false) } ?: false
    fun approve(ctx: Context, pkg: String, target: String) { approval(ctx, pkg, target)?.let { prefs(ctx).edit().putBoolean(it, true).apply() } }

    /** What an approval is about: this website in this app, or this login in this app. */
    fun target(e: JSONObject, form: ParsedForm) = form.webDomain?.let { "web:" + Match.baseDomain(it) } ?: ("login:" + e.optString("id"))

    fun fit(ctx: Context, e: JSONObject, form: ParsedForm): Fit {
        val pkg = form.packageName; if (pkg.isEmpty()) return Fit.NO
        val web = form.webDomain
        if (!web.isNullOrBlank()) {
            if (!Match.matchesWeb(e, web)) return Fit.NO
            return if (isBrowser(ctx, pkg) || approved(ctx, pkg, target(e, form))) Fit.YES else Fit.ASK
        }
        if (pkg in Browsers.CERTS) return Fit.NO // a browser, but no website: don't guess
        val saved = e.optString("android") == pkg
        val sig = e.optString("androidSig")
        if (saved && sig.isNotEmpty()) return if (sig in certs(ctx, pkg)) Fit.YES else Fit.NO // same name, different maker
        if (!saved && !Match.looksLikeApp(e, pkg)) return Fit.NO
        return if (approved(ctx, pkg, target(e, form))) Fit.YES else Fit.ASK
    }

    fun label(ctx: Context, pkg: String): String = runCatching {
        ctx.packageManager.getApplicationLabel(ctx.packageManager.getApplicationInfo(pkg, 0)).toString()
    }.getOrDefault(pkg)

    fun fromPlayStore(ctx: Context, pkg: String): Boolean = runCatching {
        val by = if (Build.VERSION.SDK_INT >= 30) ctx.packageManager.getInstallSourceInfo(pkg).installingPackageName
                 else @Suppress("DEPRECATION") ctx.packageManager.getInstallerPackageName(pkg)
        by == "com.android.vending"
    }.getOrDefault(false)
}
