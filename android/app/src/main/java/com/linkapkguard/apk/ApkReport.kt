package com.linkapkguard.apk

import com.linkapkguard.api.Verdict
import org.json.JSONArray
import org.json.JSONObject

/** What the phone read from an APK. Sent to the backend instead of the file itself. */
data class ApkReport(
    val sha256: String,
    val packageName: String,
    val label: String,
    val versionName: String?,
    val fileSize: Long,
    val permissions: List<String>,
    val hasAccessibilityService: Boolean,
    val hasNotificationListener: Boolean,
    val hasDeviceAdmin: Boolean,
    val certSha256: List<String>,
    val certSubjects: List<String>,
    /** Certificates of an installed app with the same package name, if one is visible. */
    val installedCertSha256: List<String>?,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("sha256", sha256)
        .put("package_name", packageName)
        .put("label", label.take(200))
        .put("version_name", versionName?.take(100) ?: JSONObject.NULL)
        .put("file_size", fileSize)
        .put("permissions", JSONArray(permissions.take(1000)))
        .put("has_accessibility_service", hasAccessibilityService)
        .put("has_notification_listener", hasNotificationListener)
        .put("has_device_admin", hasDeviceAdmin)
        .put("cert_sha256", JSONArray(certSha256))
        .put("cert_subjects", JSONArray(certSubjects.map { it.take(300) }))
        .put("installed_cert_sha256", installedCertSha256?.let { JSONArray(it) } ?: JSONObject.NULL)
}

/** Response of POST /v1/apk/check. */
data class ApkVerdict(
    val verdict: Verdict,
    val score: Int,
    val reasons: List<String>,
    val canDo: List<String>,
    val vtFound: Boolean?,
    val vtMalicious: Int?,
    val vtEngines: Int?,
    val checksUnavailable: List<String>,
) {
    companion object {
        fun parse(o: JSONObject): ApkVerdict {
            val vt = o.optJSONObject("virustotal")
            return ApkVerdict(
                verdict = Verdict.parse(o.optString("verdict")) ?: Verdict.SUSPICIOUS,
                score = o.optInt("score"),
                reasons = o.optJSONArray("reasons").strings(),
                canDo = o.optJSONArray("can_do").strings(),
                vtFound = vt?.optBoolean("found"),
                vtMalicious = vt?.optInt("malicious"),
                vtEngines = vt?.optInt("engines"),
                checksUnavailable = o.optJSONArray("checks_unavailable").strings(),
            )
        }
    }
}

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

private fun JSONArray?.strings(): List<String> =
    if (this == null) emptyList() else (0 until length()).mapNotNull { optString(it, null) }
