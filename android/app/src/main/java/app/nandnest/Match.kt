package app.nandnest

import org.json.JSONObject
import java.net.URI

/** Matches saved logins to websites (by domain) and apps (by package name). Mirrors core.js. */
object Match {
    private val twoPart = Regex("^(co|com|net|org|gov|ac|edu|ltd|plc|nic|res|gen|firm|ind)$")

    fun baseDomain(hostIn: String): String {
        val host = hostIn.lowercase().removePrefix("www.")
        val p = host.split(".")
        if (p.size <= 2) return host
        val two = p.last().length == 2 && twoPart.matches(p[p.size - 2])
        return p.takeLast(if (two) 3 else 2).joinToString(".")
    }

    fun hostOf(url: String?): String {
        if (url.isNullOrBlank()) return ""
        val u = if (Regex("^[a-zA-Z][\\w+.-]*://").containsMatchIn(url)) url else "https://$url"
        return runCatching { URI(u).host?.lowercase()?.removePrefix("www.") ?: "" }.getOrDefault("")
    }

    fun matches(e: JSONObject, pkg: String?, webDomain: String?): Boolean {
        if (!webDomain.isNullOrBlank()) {
            val eh = hostOf(e.optString("url"))
            val base = baseDomain(webDomain)
            if (eh.isNotEmpty()) return baseDomain(eh) == base
            val label = base.substringBefore(".")
            val name = e.optString("site").lowercase().replace(Regex("\\s+"), "")
            return label.length > 2 && (name == label || name == base)
        }
        if (pkg.isNullOrBlank()) return false
        if (e.optString("android") == pkg) return true
        // com.instagram.android -> instagram.com ; com.google.android.gm -> google.com
        val parts = pkg.lowercase().split(".")
        if (parts.size < 2) return false
        val reverse = "${parts[1]}.${parts[0]}"
        val eh = hostOf(e.optString("url"))
        return eh.isNotEmpty() && baseDomain(eh) == reverse
    }
}
