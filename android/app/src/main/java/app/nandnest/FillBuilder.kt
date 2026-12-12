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

/** Builds the suggestions Android shows under a login box. */
object FillBuilder {
    fun presentation(ctx: Context, title: String, subtitle: String) =
        RemoteViews(ctx.packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.title, title); setTextViewText(R.id.subtitle, subtitle)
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
            val intent = Intent(ctx, MainActivity::class.java).putExtra(MainActivity.EXTRA_AUTH, true)
            val pi = PendingIntent.getActivity(ctx, requestCode, intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE)
            builder.setAuthentication(ids.toTypedArray(), pi.intentSender, presentation(ctx, "NandNest is locked", "Tap to unlock and fill"))
            hasContent = true
        } else {
            VaultSession.touch()
            val matches = (0 until entries.length()).map { entries.getJSONObject(it) }
                .filter { it.optString("pw").isNotEmpty() && Match.matches(it, form.packageName, form.webDomain) }
                .sortedByDescending { if (it.optBoolean("fav")) 1 else 0 }
            for (e in matches.take(6)) {
                val user = e.optString("user")
                val p = presentation(ctx, user.ifEmpty { "(no username)" }, "NandNest · " + e.optString("site"))
                val ds = Dataset.Builder()
                form.usernameId?.let { if (user.isNotEmpty()) ds.setValue(it, AutofillValue.forText(user), p) }
                form.passwordId?.let { ds.setValue(it, AutofillValue.forText(e.optString("pw")), p) }
                if (form.passwordId != null || user.isNotEmpty()) { builder.addDataset(ds.build()); hasContent = true }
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
