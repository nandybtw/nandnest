package app.nandnest

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import org.json.JSONObject

class NandNestAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        try {
            val form = StructureParser.parse(request.fillContexts.last().structure)
            callback.onSuccess(FillBuilder.build(this, form, request.id))
        } catch (e: Exception) { callback.onSuccess(null) }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        try {
            val form = StructureParser.parse(request.fillContexts.last().structure)
            val pw = form.passwordValue
            if (pw.isNullOrEmpty() || form.packageName == packageName) { callback.onSuccess(); return }
            val item = JSONObject().put("username", form.usernameValue ?: "").put("password", pw)
            val web = form.webDomain
            if (!web.isNullOrBlank()) item.put("host", web.lowercase().removePrefix("www."))
            else item.put("app", form.packageName).put("appSig", Trust.current(this, form.packageName)).put("siteName", Trust.label(this, form.packageName))
            VaultSession.addPending(item)
            // Open NandNest to finish saving (it asks to unlock if needed), then return to the app.
            val intent = Intent(this, FillActivity::class.java).putExtra(MainActivity.EXTRA_SAVE, true)
            val pi = PendingIntent.getActivity(this, 2, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            callback.onSuccess(pi.intentSender)
        } catch (e: Exception) { callback.onFailure("NandNest couldn't save this login") }
    }
}
