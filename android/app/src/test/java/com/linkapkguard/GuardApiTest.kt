package com.linkapkguard

import com.linkapkguard.api.ApiException
import com.linkapkguard.api.GuardApi
import com.linkapkguard.api.Verdict
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import kotlin.concurrent.thread

/** How the app talks to the server: signing in and waiting, tested over a real local connection. */
class GuardApiTest {

    private val safe = """{"verdict":"safe","score":0,"reasons":[],"layer":0,"domain":"example.org"}"""
    private val loginRequired = 401 to """{"detail":{"code":"login_required","message":"Sign in."}}"""

    private var savedToken: String? = null

    private fun api(server: FakeServer) =
        GuardApi(server.url, answerTimeoutMs = 5_000, loadToken = { savedToken }, saveToken = { savedToken = it })

    /** Accepts only [valid]; sign-up hands it out. */
    private fun loginServer(valid: String) = FakeServer { path, auth ->
        when {
            path == "/v1/register" -> 200 to """{"token":"$valid"}"""
            auth == "Bearer $valid" -> 200 to safe
            else -> loginRequired
        }
    }

    @Test
    fun `first use signs up once and later checks reuse the login`() = loginServer("mine").use { server ->
        runBlocking {
            api(server).check("https://example.org/")
            api(server).check("https://example.org/")
        }
        assertEquals("mine", savedToken)
        assertEquals(
            listOf("/v1/check null", "/v1/register null", "/v1/check Bearer mine", "/v1/check Bearer mine"),
            server.seen,
        )
    }

    @Test
    fun `a login the server no longer accepts is replaced`() = loginServer("new").use { server ->
        savedToken = "old"
        runBlocking { api(server).check("https://example.org/") }
        assertEquals("new", savedToken)
        assertEquals("/v1/check Bearer new", server.seen.last())
    }

    @Test
    fun `a server that keeps refusing is not asked forever`() = FakeServer { path, _ ->
        if (path == "/v1/register") 200 to """{"token":"useless"}""" else loginRequired
    }.use { server ->
        assertEquals("login_required", failureOf(server).code)
        assertEquals(3, server.seen.size)
    }

    @Test
    fun `a server without login is never asked for one`() = FakeServer { _, _ -> 200 to safe }.use { server ->
        runBlocking { api(server).check("https://example.org/") }
        assertNull(savedToken)
        assertEquals(listOf("/v1/check null"), server.seen)
    }

    @Test
    fun `the limit message reaches the user and does not trigger a new sign-up`() = FakeServer { _, _ ->
        429 to """{"detail":{"code":"too_many_requests","message":"Too many checks. Try again in a minute."}}"""
    }.use { server ->
        val e = failureOf(server)
        assertEquals(429, e.httpStatus)
        assertEquals("Too many checks. Try again in a minute.", e.message)
        assertEquals(1, server.seen.size)
    }

    @Test
    fun `a sign-up answer without a token is an error, not a crash`() = FakeServer { path, _ ->
        if (path == "/v1/register") 200 to "{}" else loginRequired
    }.use { server ->
        assertEquals("bad_response", failureOf(server).code)
        assertNull(savedToken)
    }

    @Test
    fun `a server that connects but answers late still gives a verdict`() = FakeServer { _, _ ->
        Thread.sleep(1_000) // like the free server waking up
        200 to safe
    }.use { server ->
        val api = GuardApi(server.url, connectTimeoutMs = 200)
        assertEquals(Verdict.SAFE, runBlocking { api.check("https://example.org/") }.verdict)
    }

    @Test
    fun `a server that refuses while it starts is asked again`() {
        var asked = 0
        FakeServer { _, _ -> if (++asked == 1) 502 to "<html>Bad Gateway</html>" else 200 to safe }.use { server ->
            assertEquals(Verdict.SAFE, runBlocking { api(server).check("https://example.org/") }.verdict)
        }
        assertEquals(2, asked)
    }

    @Test
    fun `a server that never starts is given up on in time`() = FakeServer { _, _ -> 502 to "" }.use { server ->
        val started = System.nanoTime()
        assertEquals(502, failureOf(server).httpStatus)
        assertTrue((System.nanoTime() - started) / 1e9 < 5) // api() allows 5 s
    }

    @Test
    fun `no connection fails quickly instead of waiting for an answer`() {
        val nobodyListens = ServerSocket(0).use { it.localPort }
        val started = System.nanoTime()
        assertEquals("offline", failureOf(GuardApi("http://127.0.0.1:$nobodyListens")).code)
        assertTrue((System.nanoTime() - started) / 1e9 < 10)
    }

    @Test
    fun `a check replaced by a newer link never reports its late failure`() = FakeServer { _, _ ->
        Thread.sleep(600)
        429 to """{"detail":{"code":"too_many_requests","message":"Wait."}}"""
    }.use { server ->
        var reported: String? = null
        runBlocking {
            val replaced = launch {
                try {
                    api(server).check("https://example.org/")
                } catch (e: ApiException) {
                    reported = e.code
                }
            }
            delay(200) // it has been sent and is waiting for the answer
            replaced.cancelAndJoin()
        }
        assertNull(reported)
    }

    private fun failureOf(server: FakeServer) = failureOf(api(server))

    private fun failureOf(api: GuardApi): ApiException {
        try {
            runBlocking { api.check("https://example.org/") }
        } catch (e: ApiException) {
            return e
        }
        fail("expected the check to fail")
        throw AssertionError()
    }

    /** Smallest HTTP server that will do: one request per connection, noted as "path authorization". */
    private class FakeServer(private val answer: (path: String, auth: String?) -> Pair<Int, String>) : AutoCloseable {
        private val socket = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val url = "http://127.0.0.1:${socket.localPort}"
        val seen: MutableList<String> = Collections.synchronizedList(mutableListOf())

        init {
            thread(isDaemon = true) {
                try {
                    while (true) socket.accept().use(::serve)
                } catch (e: IOException) {
                    // closed by the test
                }
            }
        }

        private fun serve(client: Socket) {
            val input = client.getInputStream().bufferedReader(Charsets.ISO_8859_1)
            val path = input.readLine().split(" ")[1]
            val headers = generateSequence { input.readLine().takeIf { it.isNotEmpty() } }
                .associate { it.substringBefore(":").lowercase() to it.substringAfter(":").trim() }
            repeat(headers["content-length"]?.toInt() ?: 0) { input.read() }
            seen += "$path ${headers["authorization"]}"
            val (status, body) = answer(path, headers["authorization"])
            val challenge = if (status == 401) "WWW-Authenticate: Bearer\r\n" else ""
            client.getOutputStream().write(
                "HTTP/1.1 $status X\r\n${challenge}Content-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
                    .toByteArray(),
            )
        }

        override fun close() = socket.close()
    }
}
