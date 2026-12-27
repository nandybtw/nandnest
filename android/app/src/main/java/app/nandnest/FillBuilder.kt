package app.nandnest

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.service.autofill.SaveInfo
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicInteger

/** Builds the suggestions Android shows under a login box. */
object FillBuilder {
    fun presentation(ctx: Context, title: String, subtitle: String) =
        RemoteViews(ctx.packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.title, title); setTextViewText(R.id.subtitle, subtitle)
        }

    /** One login, ready to fill. */
    fun dataset(ctx: Context, e: JSONObject, form: ParsedForm): Dataset? {
        val user = e.optString("user")
        if (form.passwordId == null && user.isEmpty()) return null
        val p = presentation(ctx, user.ifEmpty { "(no username)" }, "NandNest · " + e.optString("site"))
        val ds = Dataset.Builder(); var any = false
        form.usernameId?.let { if (user.isNotEmpty()) { ds.setValue(it, AutofillValue.forText(user), p); any = true } }
        form.passwordId?.let { ds.setValue(it, AutofillValue.forText(e.optString("pw")), p); any = true }
        return if (any) ds.build() else null
    }

    private val codes = AtomicInteger(1000)
    /** A login for an app NandNest can't vouch for: tapping it asks first, and nothing secret is in here yet. */
    private fun askDataset(ctx: Context, e: JSONObject, form: ParsedForm): Dataset {
        val intent = Intent(ctx, CheckActivity::class.java).putExtra(CheckActivity.EXTRA_ENTRY, e.optString("id"))
            .putExtra(CheckActivity.EXTRA_PKG, form.packageName).putExtra(CheckActivity.EXTRA_WEB, form.webDomain)
            .putExtra(CheckActivity.EXTRA_USER_ID, form.usernameId).putExtra(CheckActivity.EXTRA_PW_ID, form.passwordId)
        val pi = PendingIntent.getActivity(ctx, codes.incrementAndGet(), intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE)
        val p = presentation(ctx, e.optString("site").ifEmpty { "Saved login" }, "NandNest · Tap to check this app first")
        val ds = Dataset.Builder()
        listOfNotNull(form.usernameId, form.passwordId).forEach { ds.setValue(it, null, p) }
        return ds.setAuthentication(pi.intentSender).build()
    }

    fun build(ctx: Context, form: ParsedForm, requestCode: Int = 1): FillResponse? {
        if (form.packageName == ctx.packageName) return null
        val ids = listOfNotNull(form.usernameId, form.passwordId)
        if (ids.isEmpty()) return null
        val builder = FillResponse.Builder()
        var hasContent = false
        val entries = VaultSession.entries(ctx)
        if (entries == null) {
            if (VaultSession.readBlob(ctx) == null) return null
            val intent = Intent(ctx, FillActivity::class.java).putExtra(MainActivity.EXTRA_AUTH, true)
            val pi = PendingIntent.getActivity(ctx, requestCode, intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE)
            builder.setAuthentication(ids.toTypedArray(), pi.intentSender, presentation(ctx, "NandNest is locked", "Tap to unlock and fill"))
            hasContent = true
        } else {
            Match.load(ctx)
            val matches = (0 until entries.length()).map { entries.getJSONObject(it) }
                .filter { it.optString("pw").isNotEmpty() }.map { it to Trust.fit(ctx, it, form) }.filter { it.second != Trust.Fit.NO }
                .sortedByDescending { (if (it.second == Trust.Fit.YES) 2 else 0) + (if (it.first.optBoolean("fav")) 1 else 0) }
            for ((e, fit) in matches.take(6)) {
                val ds = if (fit == Trust.Fit.YES) dataset(ctx, e, form) else askDataset(ctx, e, form)
                if (ds != null) { builder.addDataset(ds); hasContent = true }
            }
        }
        form.passwordId?.let { pw ->
            var type = SaveInfo.SAVE_DATA_TYPE_PASSWORD
            if (form.usernameId != null) type = type or SaveInfo.SAVE_DATA_TYPE_USERNAME
            val save = SaveInfo.Builder(type, arrayOf(pw))
            form.usernameId?.let { save.setOptionalIds(arrayOf<AutofillId>(it)) }
            save.setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
            builder.setSaveInfo(save.build()); hasContent = true
        }
        return if (hasContent) builder.build() else null
    }
}
