package app.nandnest

import android.content.Context
import org.json.JSONObject
import java.net.URI

/** Matches saved logins to websites. Mirrors core.js, and reads the same lib/sitedata.js. */
object Match {
    @Volatile private var psl: Set<String> = emptySet()
    @Volatile private var known: JSONObject = JSONObject()

    fun load(ctx: Context) {
        if (psl.isEmpty()) loadText(ctx.applicationContext.assets.open("lib/sitedata.js").bufferedReader().use { it.readText() })
    }
    @Synchronized fun loadText(js: String) {
        val j = JSONObject(js.substring(js.indexOf('{'), js.lastIndexOf('}') + 1))
        known = j.getJSONObject("known"); psl = j.getString("psl").split(" ").toHashSet()
    }

    /** The part of an address one owner controls: accounts.google.co.in -> google.co.in, me.github.io -> me.github.io */
    fun baseDomain(hostIn: String): String {
        val host = hostIn.lowercase().removePrefix("www.")
        if (host.contains(":") || host.all { it.isDigit() || it == '.' }) return host
        val p = host.split(".")
        var ending = 1
        for (n in p.size downTo 1) {
            val s = p.takeLast(n).joinToString(".")
            if ("!$s" in psl) { ending = n - 1; break }
            if (s in psl || (n > 1 && "*." + p.takeLast(n - 1).joinToString(".") in psl)) { ending = n; break }
        }
        return p.takeLast(ending + 1).joinToString(".")
    }

    fun hostOf(url: String?): String {
        if (url.isNullOrBlank()) return ""
        val u = if (Regex("^[a-zA-Z][\\w+.-]*://").containsMatchIn(url)) url else "https://$url"
        return runCatching { URI(u).host?.lowercase()?.removePrefix("www.") ?: "" }.getOrDefault("")
    }

    private fun entryHosts(e: JSONObject): List<String> {
        val h = hostOf(e.optString("url")); if (h.isNotEmpty()) return listOf(h)
        val name = e.optString("site").trim().lowercase()
        if (Regex("^[a-z0-9-]+(\\.[a-z0-9-]+)+$").matches(name)) return listOf(hostOf(name)).filter { it.isNotEmpty() }
        val a = known.optJSONArray(name.replace(Regex("\\s+"), "")) ?: return emptyList()
        return (0 until a.length()).map { a.getString(it) }
    }

    fun matchesWeb(e: JSONObject, webDomain: String): Boolean {
        val base = baseDomain(webDomain)
        return base.isNotEmpty() && entryHosts(e).any { baseDomain(it) == base }
    }

    /** com.instagram.android looks like it belongs to instagram.com. Only a guess: anyone can pick a package name. */
    fun looksLikeApp(e: JSONObject, pkg: String): Boolean {
        val parts = pkg.lowercase().split("."); if (parts.size < 2) return false
        val reverse = "${parts[1]}.${parts[0]}"
        return entryHosts(e).any { baseDomain(it) == reverse }
    }
}
