package app.nandnest

import android.annotation.SuppressLint
import android.app.assist.AssistStructure
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.Settings
import android.view.WindowManager
import android.widget.FrameLayout
import android.view.autofill.AutofillManager
import android.Manifest
import android.content.pm.PackageManager
import android.webkit.JavascriptInterface
import android.webkit.PermissionRequest
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.fragment.app.FragmentActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.webkit.WebViewAssetLoader
import org.json.JSONObject

/** The NandNest app: the same vault screens as the website, plus a bridge to Android autofill. */
open class MainActivity : FragmentActivity() {
    /** True only in FillActivity, which other apps can't open. The autofill extras are ignored everywhere else. */
    protected open val forAutofill get() = false

    companion object {
        const val EXTRA_AUTH = "nandnest_autofill_auth"
        const val EXTRA_SAVE = "nandnest_autofill_save"
        private const val ORIGIN_HOST = "appassets.androidplatform.net"
    }

    private lateinit var web: WebView
    private val main = Handler(Looper.getMainLooper())
    private var fileCallback: ValueCallback<Array<Uri>>? = null
    private var pendingBackup: String? = null

    // Camera for scanning the "Link a new device" QR code: ask Android, then answer the page's request.
    private var camRequest: PermissionRequest? = null
    private val askCamera = registerForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        val r = camRequest; camRequest = null
        if (r != null) { if (ok) r.grant(arrayOf(PermissionRequest.RESOURCE_VIDEO_CAPTURE)) else r.deny() }
    }
    private val pickFile = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        fileCallback?.onReceiveValue(if (uri != null) arrayOf(uri) else null); fileCallback = null
    }
    private val createDoc = registerForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        val data = pendingBackup; pendingBackup = null
        if (uri != null && data != null) {
            val ok = runCatching { contentResolver.openOutputStream(uri)!!.use { it.write(data.toByteArray()) } }.isSuccess
            js("khAndroidBackupDone($ok)")
        }
    }

    @SuppressLint("SetJavaScriptEnabled", "JavascriptInterface")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // No screenshots or previews of your passwords in the recent apps list.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val loader = WebViewAssetLoader.Builder().setDomain(ORIGIN_HOST)
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this)).build()
        web = WebView(this)
        web.settings.apply {
            javaScriptEnabled = true; domStorageEnabled = true
            allowFileAccess = false; allowContentAccess = false
            setSupportMultipleWindows(false)
        }
        web.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? =
                loader.shouldInterceptRequest(request.url)
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                if (request.url.host == ORIGIN_HOST) return false
                runCatching { startActivity(Intent(Intent.ACTION_VIEW, request.url)) } // e.g. the GitHub sync-code page
                return true
            }
        }
        web.webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(view: WebView, cb: ValueCallback<Array<Uri>>, params: FileChooserParams): Boolean {
                fileCallback?.onReceiveValue(null); fileCallback = cb
                pickFile.launch(arrayOf("application/json", "text/csv", "text/comma-separated-values", "text/plain", "*/*"))
                return true
            }
            override fun onPermissionRequest(request: PermissionRequest) {
                val onlyCamera = request.resources.all { it == PermissionRequest.RESOURCE_VIDEO_CAPTURE }
                if (request.origin.host != ORIGIN_HOST || !onlyCamera) { request.deny(); return }
                if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
                    request.grant(arrayOf(PermissionRequest.RESOURCE_VIDEO_CAPTURE))
                } else { camRequest?.deny(); camRequest = request; askCamera.launch(Manifest.permission.CAMERA) }
            }
        }
        web.addJavascriptInterface(Bridge(), "NandNestAndroid")
        // Android 15 draws apps edge to edge, under the status bar, the navigation bar and the
        // keyboard. Pad the page by those areas so nothing hides behind them, and so the page
        // shrinks (and scrolls to the field you're typing in) when the keyboard opens.
        val root = FrameLayout(this).apply { addView(web, FrameLayout.LayoutParams(-1, -1)) }
        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            val ime = insets.getInsets(WindowInsetsCompat.Type.ime())
            v.setPadding(bars.left, bars.top, bars.right, maxOf(bars.bottom, ime.bottom))
            WindowInsetsCompat.CONSUMED
        }
        root.setBackgroundColor(0xFF800404.toInt())
        setContentView(root)
        // Back button: let the page close an open menu or sheet first; leave the app only when nothing is open.
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                web.evaluateJavascript("(window.nandnestBack && window.nandnestBack()) ? 1 : 0") { r ->
                    if (r != "1") { isEnabled = false; onBackPressedDispatcher.onBackPressed(); isEnabled = true }
                }
            }
        })
        web.loadUrl("https://$ORIGIN_HOST/assets/index.html")
    }

    private fun js(code: String) = main.post { if (!isFinishing) web.evaluateJavascript(code, null) }

    /** A waiting passkey question and its answer. Only PasskeyActivity, which other apps can't open, has one. */
    protected open fun passkeyQuestion(): String = ""
    protected open fun passkeyAnswered(json: String) {}
    protected open fun vaultOpened() {}

    /** Called after you unlock when Android asked NandNest to fill another app. */
    private fun finishAutofillAuth() {
        @Suppress("DEPRECATION")
        val structure: AssistStructure? = if (Build.VERSION.SDK_INT >= 33)
            intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
        else intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        val response = structure?.let { FillBuilder.build(this, StructureParser.parse(it)) }
        if (response != null) setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response))
        else setResult(RESULT_CANCELED)
        finish()
    }

    inner class Bridge {
        @JavascriptInterface fun loadBlob(): String = VaultSession.readBlobText(this@MainActivity)
        @JavascriptInterface fun saveBlob(json: String) = VaultSession.writeBlob(this@MainActivity, json)
        /** The second lock's key for this phone, encrypted by Android's secure hardware. */
        @JavascriptInterface fun loadSk(): String = SecondKey.load(this@MainActivity)
        @JavascriptInterface fun saveSk(json: String) = SecondKey.save(this@MainActivity, json)
        @JavascriptInterface fun passkeyAsk(): String = passkeyQuestion()
        @JavascriptInterface fun passkeyAnswer(json: String) { main.post { passkeyAnswered(json) } }
        @JavascriptInterface fun hasPasskeys(yes: Boolean) = Passkeys.note(this@MainActivity, yes)
        @JavascriptInterface fun passkeysState(): String = Passkeys.state(this@MainActivity)
        @JavascriptInterface fun enablePasskeys() = main.post { Passkeys.openSettings(this@MainActivity) }
        @JavascriptInterface fun session(): String = VaultSession.sessionJson()
        @JavascriptInterface fun takePending(): String = VaultSession.takePending()
        @JavascriptInterface fun isSaveFlow(): Boolean = forAutofill && intent.getBooleanExtra(EXTRA_SAVE, false)
        @JavascriptInterface fun locked() = VaultSession.lock()
        @JavascriptInterface fun unlocked(raw: String, salt: String, iter: Int) {
            VaultSession.unlock(raw, salt, iter)
            if (forAutofill && intent.getBooleanExtra(EXTRA_AUTH, false)) main.post { finishAutofillAuth() }
            main.post { vaultOpened() }
        }
        /** Screenshots stay blocked everywhere except the recovery-key screen, so people can save their key. */
        @JavascriptInterface fun allowScreenshots(on: Boolean) = main.post {
            if (on) window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            else window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        @JavascriptInterface fun saveDone() {
            if (forAutofill && intent.getBooleanExtra(EXTRA_SAVE, false)) main.postDelayed({ finish() }, 1400)
        }
        @JavascriptInterface fun copy(text: String, sensitive: Boolean) = main.post {
            val cm = getSystemService(ClipboardManager::class.java)
            val clip = ClipData.newPlainText("NandNest", text)
            if (sensitive) clip.description.extras = PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
            cm.setPrimaryClip(clip)
            if (sensitive) main.postDelayed({
                runCatching { if (cm.primaryClip?.getItemAt(0)?.text?.toString() == text) cm.clearPrimaryClip() }
            }, 100_000)
        }
        @JavascriptInterface fun saveBackup(json: String) = main.post {
            pendingBackup = json
            createDoc.launch("nandnest-backup-" + java.time.LocalDate.now() + ".json")
        }
        @JavascriptInterface fun autofillEnabled(): Boolean =
            getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true
        @JavascriptInterface fun enableAutofill() = main.post {
            runCatching { startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).setData(Uri.parse("package:$packageName"))) }
                .onFailure { runCatching { startActivity(Intent(Settings.ACTION_SETTINGS)) } }
        }
        @JavascriptInterface fun bioAvailable(): Boolean = Bio.available(this@MainActivity)
        @JavascriptInterface fun bioEnrolled(salt: String): Boolean = Bio.enrolled(this@MainActivity, salt)
        @JavascriptInterface fun bioOff() = Bio.off(this@MainActivity)
        @JavascriptInterface fun bioEnroll(raw: String, salt: String) = main.post {
            Bio.enroll(this@MainActivity, raw, salt) { ok, msg -> js("khAndroidBioDone(${ok}, ${JSONObject.quote(msg)})") }
        }
        @JavascriptInterface fun bioUnlock() = main.post {
            Bio.unlock(this@MainActivity) { raw -> js("khAndroidBioResult(${if (raw == null) "null" else JSONObject.quote(raw)})") }
        }
    }

    override fun onResume() {
        super.onResume()
        js("window.khAndroidResume && khAndroidResume()")
    }
}
