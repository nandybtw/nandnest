package app.nandnest

import android.app.AlertDialog
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import androidx.fragment.app.FragmentActivity

/**
 * The NandNest screen Android opens to unlock-and-fill or to save a login. It is private (not exported):
 * only NandNest itself can hand out the ticket that opens it, so other apps can't ask it for logins.
 */
class FillActivity : MainActivity() {
    override val forAutofill get() = true
}

/** Asks once before filling a login into an app NandNest can't vouch for. Private, like FillActivity. */
class CheckActivity : FragmentActivity() {
    companion object {
        const val EXTRA_ENTRY = "entry"; const val EXTRA_PKG = "pkg"; const val EXTRA_WEB = "web"
        const val EXTRA_USER_ID = "userId"; const val EXTRA_PW_ID = "pwId"
    }
    @Suppress("DEPRECATION")
    private fun id(name: String): AutofillId? =
        if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(name, AutofillId::class.java) else intent.getParcelableExtra(name)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED)
        val pkg = intent.getStringExtra(EXTRA_PKG) ?: return finish()
        val web = intent.getStringExtra(EXTRA_WEB)
        val list = VaultSession.entries(this) ?: return finish()
        val e = (0 until list.length()).map { list.getJSONObject(it) }.firstOrNull { it.optString("id") == intent.getStringExtra(EXTRA_ENTRY) } ?: return finish()
        val site = e.optString("site")
        val app = Trust.label(this, pkg)
        val origin = if (Trust.fromPlayStore(this, pkg)) "It was installed from the Play Store." else "It was NOT installed from the Play Store, so be extra careful."
        val dialog = AlertDialog.Builder(this)
            .setTitle(if (web != null) "Trust this app with $site?" else "Is this the real $site app?")
            .setMessage("\"$app\" ($pkg) is asking for your $site login" + (if (web != null) " and says it is showing $web" else "") +
                ". NandNest can't check that by itself.\n\n$origin\n\nIf you say yes, NandNest won't ask again for this app.")
            .setPositiveButton("Yes, fill it") { _, _ ->
                val form = ParsedForm().apply { packageName = pkg; webDomain = web; usernameId = id(EXTRA_USER_ID); passwordId = id(EXTRA_PW_ID) }
                Trust.approve(this, pkg, Trust.target(e, form))
                FillBuilder.dataset(this, e, form)?.let { setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, it)) }
                finish()
            }
            .setNegativeButton("No") { _, _ -> finish() }
            .setOnCancelListener { finish() }
            .create()
        dialog.show()
        // Ignore taps while another app draws something over this question.
        dialog.window?.decorView?.filterTouchesWhenObscured = true
        dialog.getButton(AlertDialog.BUTTON_POSITIVE)?.filterTouchesWhenObscured = true
    }
}
