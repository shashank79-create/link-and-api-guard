package com.linkapkguard.api

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/**
 * Client for the Link & APK Guard backend. The phone never contacts Safe Browsing,
 * urlscan.io or VirusTotal directly: API keys stay on the server.
 *
 * The app ships no secret either. When the server asks for a login, this install
 * signs up for its own random one ([saveToken]) and sends it from then on ([loadToken]).
 */
class GuardApi(
    baseUrl: String,
    /** With no internet the connection itself fails, so this one stays short. */
    private val connectTimeoutMs: Int = 10_000,
    /** The free server sleeps when idle and took up to 63 s to wake up. */
    private val answerTimeoutMs: Int = 90_000,
    private val loadToken: () -> String? = { null },
    private val saveToken: (String) -> Unit = {},
) {

    private val base = baseUrl.trim().trimEnd('/')

    suspend fun check(url: String): CheckResult =
        CheckResult.parse(request("POST", "/v1/check", JSONObject().put("url", url)))

    suspend fun startDeepScan(url: String): DeepScanStatus =
        DeepScanStatus.parse(request("POST", "/v1/deep-scan", JSONObject().put("url", url)))

    suspend fun deepScanStatus(scanId: String): DeepScanStatus =
        DeepScanStatus.parse(request("GET", "/v1/deep-scan/" + URLEncoder.encode(scanId, "UTF-8"), null))

    suspend fun health(): JSONObject = request("GET", "/health", null)

    /** Scam hosts added to the shared blocklist since [since] (server unix time). */
    suspend fun blocklist(since: Double): Blocklist {
        val o = request("GET", "/v1/blocklist?since=$since", null)
        val arr = o.optJSONArray("hosts")
        val hosts = if (arr == null) emptyList() else (0 until arr.length()).mapNotNull { i ->
            arr.optJSONObject(i)?.let { h ->
                h.optString("host").lowercase().takeIf { it.isNotBlank() && it.length <= 253 }?.let { it to h.optDouble("added_at", 0.0) }
            }
        }
        return Blocklist(o.optDouble("generated_at", since), hosts)
    }

    /** Sends the APK's hash and metadata (never the file) and returns the verdict. */
    suspend fun checkApk(report: com.linkapkguard.apk.ApkReport): com.linkapkguard.apk.ApkVerdict =
        com.linkapkguard.apk.ApkVerdict.parse(request("POST", "/v1/apk/check", report.toJson()))

    /** Screenshot bytes. Only paths under our own deep-scan API are fetched. */
    suspend fun screenshot(path: String): ByteArray? = withContext(Dispatchers.IO) {
        if (!path.startsWith("/v1/deep-scan/") || ".." in path) return@withContext null
        val conn = open("GET", base + path)
        try {
            if (conn.responseCode != 200) return@withContext null
            val type = conn.contentType ?: ""
            if (!type.startsWith("image/")) return@withContext null
            conn.inputStream.use { it.readBytes(MAX_IMAGE_BYTES) }
        } catch (e: IOException) {
            null
        } finally {
            conn.disconnect()
        }
    }

    /** Signs up and tries once more if the server doesn't know this install (first use, or logins were reset). */
    private suspend fun request(method: String, path: String, body: JSONObject?): JSONObject {
        try {
            return send(method, path, body)
        } catch (e: ApiException) {
            if (e.code != "login_required") throw e
        }
        val token = send("POST", "/v1/register", JSONObject()).optString("token")
        if (token.isBlank()) throw ApiException("bad_response", "The server sent an unreadable answer.")
        saveToken(token)
        return send(method, path, body)
    }

    /**
     * Keeps asking while the free server wakes up: Render then either holds a request or refuses
     * it at once with a 502. Our own server never answers 502 or higher.
     */
    private suspend fun send(method: String, path: String, body: JSONObject?): JSONObject {
        val giveUpAt = System.nanoTime() + answerTimeoutMs * 1_000_000L
        var leftMs = answerTimeoutMs
        while (true) {
            try {
                return sendOnce(method, path, body, leftMs)
            } catch (e: ApiException) {
                leftMs = ((giveUpAt - System.nanoTime()) / 1_000_000).toInt() - RETRY_MS
                if (e.httpStatus < 502 || leftMs <= 0) throw e
                delay(RETRY_MS.toLong())
            }
        }
    }

    private suspend fun sendOnce(method: String, path: String, body: JSONObject?, timeoutMs: Int): JSONObject =
        withContext(Dispatchers.IO) {
            val conn = try {
                open(method, base + path, timeoutMs)
            } catch (e: Exception) {
                throw ApiException("bad_server_url", "The server address in Settings is not valid.")
            }
            try {
                if (body != null) {
                    conn.doOutput = true
                    conn.setRequestProperty("Content-Type", "application/json")
                    conn.outputStream.use { it.write(body.toString().toByteArray()) }
                }
                val status = conn.responseCode
                val stream = if (status in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.use { it.readBytes(MAX_JSON_BYTES).decodeToString() }
                if (status !in 200..299) throw ApiException.fromBody(status, text)
                try {
                    JSONObject(text ?: "")
                } catch (e: Exception) {
                    throw ApiException("bad_response", "The server sent an unreadable answer.")
                }
            } catch (e: IOException) {
                throw ApiException("offline", "Can't reach the Link & APK Guard server.")
            } finally {
                conn.disconnect()
                ensureActive() // replaced by a newer link: its late failure must not land on that link's card
            }
        }

    private fun open(method: String, url: String, timeoutMs: Int = answerTimeoutMs): HttpURLConnection {
        val u = URL(url)
        require(u.protocol == "http" || u.protocol == "https")
        return (u.openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = connectTimeoutMs
            readTimeout = timeoutMs
            instanceFollowRedirects = false
            setRequestProperty("Accept", "application/json, image/png")
            loadToken()?.let { setRequestProperty("Authorization", "Bearer $it") }
        }
    }

    private fun java.io.InputStream.readBytes(limit: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = read(buf)
            if (n < 0) break
            out.write(buf, 0, n)
            if (out.size() > limit) throw IOException("Response too large")
        }
        return out.toByteArray()
    }

    companion object {
        private const val RETRY_MS = 2_000
        private const val MAX_JSON_BYTES = 256 * 1024
        private const val MAX_IMAGE_BYTES = 5 * 1024 * 1024
    }
}
