package com.linkapkguard.api

import org.json.JSONArray
import org.json.JSONObject

enum class Verdict {
    SAFE, SUSPICIOUS, DANGEROUS;

    companion object {
        fun parse(s: String?): Verdict? = when (s?.lowercase()) {
            "safe" -> SAFE
            "suspicious" -> SUSPICIOUS
            "dangerous" -> DANGEROUS
            else -> null
        }
    }
}

/** Response of POST /v1/check (layers 0-2). */
data class CheckResult(
    val verdict: Verdict,
    val score: Int,
    val reasons: List<String>,
    val layer: Int,
    val domain: String,
    val cached: Boolean,
    val needsDeepScan: Boolean,
    val deepScanAllowed: Boolean,
    /** Outside checks that didn't answer in time, e.g. "safe_browsing". */
    val checksUnavailable: List<String> = emptyList(),
) {
    /** Only verdicts that had Google Safe Browsing's answer are worth remembering. */
    val isComplete: Boolean get() = "safe_browsing" !in checksUnavailable

    companion object {
        fun parse(o: JSONObject) = CheckResult(
            verdict = Verdict.parse(o.optString("verdict")) ?: throw ApiException("bad_response", "Unknown verdict from server."),
            score = o.optInt("score"),
            reasons = o.optJSONArray("reasons").strings(),
            layer = o.optInt("layer", 2),
            domain = o.optString("domain"),
            cached = o.optBoolean("cached"),
            needsDeepScan = o.optBoolean("needs_deep_scan"),
            deepScanAllowed = o.optBoolean("deep_scan_allowed"),
            checksUnavailable = o.optJSONArray("checks_unavailable").strings(),
        )
    }
}

/** Response of POST /v1/deep-scan and GET /v1/deep-scan/{id} (layer 3). */
data class DeepScanStatus(
    val scanId: String?,
    val status: String, // pending | done | failed
    val pollAfterS: Double?,
    val verdict: Verdict?,
    val score: Int?,
    val reasons: List<String>,
    val finalDomain: String?,
    val redirected: Boolean?,
    /** Text from the scanned (possibly malicious) page: display as plain text only. */
    val pageTitle: String?,
    val screenshotPath: String?,
    val errorCode: String?,
    val error: String?,
) {
    val isPending get() = status == "pending"
    val isDone get() = status == "done"
    val isFailed get() = status == "failed"

    companion object {
        fun parse(o: JSONObject) = DeepScanStatus(
            scanId = o.optStringOrNull("scan_id"),
            status = o.optString("status", "failed"),
            pollAfterS = if (o.isNull("poll_after_s")) null else o.optDouble("poll_after_s"),
            verdict = Verdict.parse(o.optStringOrNull("verdict")),
            score = if (o.isNull("score")) null else o.optInt("score"),
            reasons = o.optJSONArray("reasons").strings(),
            finalDomain = o.optStringOrNull("final_domain"),
            redirected = if (o.isNull("redirected")) null else o.optBoolean("redirected"),
            pageTitle = o.optStringOrNull("page_title"),
            screenshotPath = o.optStringOrNull("screenshot_url"),
            errorCode = o.optStringOrNull("error_code"),
            error = o.optStringOrNull("error"),
        )
    }
}

/** Response of GET /v1/blocklist: (host, added_at) pairs and the server time to ask from next. */
data class Blocklist(val generatedAt: Double, val hosts: List<Pair<String, Double>>)

/** Server or network failure, with a code the UI can branch on and a message it can show. */
class ApiException(val code: String, override val message: String, val httpStatus: Int = 0) : Exception(message) {
    companion object {
        /** FastAPI errors look like {"detail": {"code": "...", "message": "..."}}. */
        fun fromBody(status: Int, body: String?): ApiException {
            val detail = try {
                JSONObject(body ?: "").optJSONObject("detail")
            } catch (e: Exception) {
                null
            }
            return ApiException(
                code = detail?.optStringOrNull("code") ?: "http_$status",
                message = detail?.optStringOrNull("message") ?: "The server returned an error ($status).",
                httpStatus = status,
            )
        }
    }
}

private fun JSONArray?.strings(): List<String> =
    if (this == null) emptyList() else (0 until length()).mapNotNull { optString(it, null) }

private fun JSONObject.optStringOrNull(key: String): String? =
    if (!has(key) || isNull(key)) null else optString(key)
