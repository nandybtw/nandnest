package app.nandnest

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

class ParsedForm {
    var packageName: String = ""
    var webDomain: String? = null
    var usernameId: AutofillId? = null
    var passwordId: AutofillId? = null
    var usernameValue: String? = null
    var passwordValue: String? = null
}

/** Finds the username and password boxes on the screen another app is showing. */
object StructureParser {
    private val userWords = Regex("user|e-?mail|login|account|phone|mobile|identifier", RegexOption.IGNORE_CASE)
    private val passWords = Regex("pass(word|wd|code)?\\b|pwd", RegexOption.IGNORE_CASE)

    fun parse(structure: AssistStructure): ParsedForm {
        val form = ParsedForm()
        form.packageName = structure.activityComponent?.packageName ?: ""
        val fields = mutableListOf<AssistStructure.ViewNode>()
        val site = HashMap<AssistStructure.ViewNode, String?>() // the website each box belongs to
        var first: String? = null
        fun walk(node: AssistStructure.ViewNode, inherited: String?) {
            val here = node.webDomain?.takeIf { it.isNotBlank() }
            if (here != null && first == null) first = here
            val domain = here ?: inherited
            if (node.autofillId != null && node.autofillType == View.AUTOFILL_TYPE_TEXT && node.visibility == View.VISIBLE) { fields.add(node); site[node] = domain }
            for (i in 0 until node.childCount) walk(node.getChildAt(i), domain)
        }
        for (i in 0 until structure.windowNodeCount) walk(structure.getWindowNodeAt(i).rootViewNode, null)
        val pw = fields.firstOrNull { isPassword(it) }
        val user = fields.firstOrNull { it !== pw && isUsername(it) }
            ?: pw?.let { p -> fields.takeWhile { it !== p }.lastOrNull { !isPassword(it) && isTextish(it) } }
        // Take the website from the box itself: a page can show another site inside it. Some browsers only name the
        // website in their address bar, so fall back to that when the box doesn't say.
        val main = pw ?: user
        form.webDomain = main?.let { site[it] } ?: first
        val sameSite = user == null || pw == null || site[user] == site[pw]
        form.passwordId = pw?.autofillId
        form.usernameId = if (sameSite) user?.autofillId else null
        form.passwordValue = pw?.autofillValue?.takeIf { it.isText }?.textValue?.toString()
        form.usernameValue = user?.takeIf { sameSite }?.autofillValue?.takeIf { it.isText }?.textValue?.toString()
        return form
    }

    private fun hints(n: AssistStructure.ViewNode) = n.autofillHints?.map { it.lowercase() } ?: emptyList()
    private fun htmlType(n: AssistStructure.ViewNode) = n.htmlInfo?.attributes?.firstOrNull { it.first == "type" }?.second?.lowercase()
    private fun words(n: AssistStructure.ViewNode) = listOfNotNull(n.idEntry, n.hint?.toString(),
        n.htmlInfo?.attributes?.firstOrNull { it.first == "name" }?.second,
        n.htmlInfo?.attributes?.firstOrNull { it.first == "autocomplete" }?.second).joinToString(" ")

    private fun isPassword(n: AssistStructure.ViewNode): Boolean {
        if (hints(n).any { it.contains("password") }) return true
        val t = n.inputType
        val cls = t and InputType.TYPE_MASK_CLASS
        val v = t and InputType.TYPE_MASK_VARIATION
        if (cls == InputType.TYPE_CLASS_TEXT && (v == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                    v == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD || v == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD)) return true
        if (cls == InputType.TYPE_CLASS_NUMBER && v == InputType.TYPE_NUMBER_VARIATION_PASSWORD) return true
        if (htmlType(n) == "password") return true
        return passWords.containsMatchIn(words(n)) && !userWords.containsMatchIn(words(n))
    }

    private fun isTextish(n: AssistStructure.ViewNode): Boolean {
        val ht = htmlType(n)
        if (ht != null) return ht in listOf("text", "email", "tel", "")
        return (n.inputType and InputType.TYPE_MASK_CLASS) in listOf(InputType.TYPE_CLASS_TEXT, InputType.TYPE_CLASS_PHONE) || n.inputType == 0
    }

    private fun isUsername(n: AssistStructure.ViewNode): Boolean {
        val h = hints(n)
        if (h.any { it.contains("username") || it.contains("email") || it == "phone" }) return true
        val v = n.inputType and InputType.TYPE_MASK_VARIATION
        if ((n.inputType and InputType.TYPE_MASK_CLASS) == InputType.TYPE_CLASS_TEXT &&
            (v == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || v == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)) return true
        if (htmlType(n) == "email") return true
        return isTextish(n) && userWords.containsMatchIn(words(n))
    }
}
