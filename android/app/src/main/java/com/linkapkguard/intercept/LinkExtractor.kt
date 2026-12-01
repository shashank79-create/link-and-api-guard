package com.linkapkguard.intercept

/** Pulls the link out of whatever an app handed us: a tapped link, shared text or selected text. */
object LinkExtractor {

    private val URL_RE = Regex("""(?i)\b(?:https?://|www\.)[^\s<>"'`]+""")
    private val TRAILING = charArrayOf('.', ',', ';', ':', '!', '?', '\'', '"', '*', '_')

    /** The link to check for an incoming intent, or null if there is none. */
    fun fromIntentParts(data: String?, sharedText: CharSequence?, selectedText: CharSequence?): String? {
        data?.takeIf { it.isNotBlank() }?.let { return normalizeScheme(it.trim()) }
        return fromText(sharedText?.toString()) ?: fromText(selectedText?.toString())
    }

    /** First http(s) or www. link in free text, e.g. "Your KYC expires! Update: https://x.y/z." */
    fun fromText(text: String?): String? {
        if (text.isNullOrBlank()) return null
        val raw = URL_RE.find(text)?.value ?: return null
        val trimmed = trimTrailing(raw)
        val withScheme = if (trimmed.startsWith("www.", ignoreCase = true)) "http://$trimmed" else trimmed
        return normalizeScheme(withScheme)
    }

    /** "HTTPS://Example.com" -> "https://Example.com" (some apps send odd-case schemes). */
    fun normalizeScheme(url: String): String {
        val i = url.indexOf("://")
        if (i <= 0) return url
        return url.substring(0, i).lowercase() + url.substring(i)
    }

    private fun trimTrailing(s: String): String {
        var end = s.length
        while (end > 0) {
            val c = s[end - 1]
            if (c in TRAILING) { end--; continue }
            // Drop a closing bracket only if it has no opening partner, e.g. "(see https://a.b/c)".
            if (c == ')' && s.substring(0, end).count { it == '(' } < s.substring(0, end).count { it == ')' }) { end--; continue }
            if (c == ']' && s.substring(0, end).count { it == '[' } < s.substring(0, end).count { it == ']' }) { end--; continue }
            break
        }
        return s.substring(0, end)
    }
}
