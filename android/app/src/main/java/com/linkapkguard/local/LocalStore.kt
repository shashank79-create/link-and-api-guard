package com.linkapkguard.local

import com.linkapkguard.api.CheckResult
import com.linkapkguard.api.Verdict
import org.json.JSONArray

/** Answers what the phone can answer by itself, before asking the server. */
class LocalStore(private val dao: GuardDao, private val now: () -> Long = System::currentTimeMillis) {

    /** A verdict from layer 0/1 on the phone, or null if the server must decide. */
    suspend fun lookup(url: String): CheckResult? {
        val host = LocalLists.hostOf(url) ?: return null

        if (LocalLists.isAllowlisted(host)) {
            return local(Verdict.SAFE, 0, listOf("A well-known, trusted website."), layer = 0, domain = host)
        }
        dao.firstBlocked(LocalLists.blocklistCandidates(host))?.let { blocked ->
            return local(Verdict.DANGEROUS, 100, listOf("Reported as a scam site ($blocked is on the shared blocklist)."),
                layer = 1, domain = host)
        }
        val cached = dao.verdict(LocalLists.linkHash(url), now()) ?: return null
        val verdict = Verdict.parse(cached.verdict) ?: return null
        return local(verdict, cached.score, JSONArray(cached.reasonsJson).let { a -> (0 until a.length()).map { a.getString(it) } },
            layer = 1, domain = cached.domain)
    }

    /** Remember a final verdict (fast check that needed no sandbox, or a finished deep scan). */
    suspend fun remember(url: String, verdict: Verdict, score: Int, reasons: List<String>, domain: String) {
        val v = verdict.name.lowercase()
        dao.putVerdict(CachedVerdict(LocalLists.linkHash(url), v, score, JSONArray(reasons).toString(), domain,
            now() + LocalLists.ttlMillis(v)))
    }

    private fun local(verdict: Verdict, score: Int, reasons: List<String>, layer: Int, domain: String) = CheckResult(
        verdict = verdict, score = score, reasons = reasons, layer = layer, domain = domain, cached = true,
        needsDeepScan = false, deepScanAllowed = false,
    )
}
