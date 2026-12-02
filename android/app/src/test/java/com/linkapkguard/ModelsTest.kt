package com.linkapkguard

import com.linkapkguard.api.ApiException
import com.linkapkguard.api.CheckResult
import com.linkapkguard.api.DeepScanStatus
import com.linkapkguard.api.Verdict
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** JSON shapes copied from the backend's API (backend/README.md). */
class ModelsTest {
    @Test fun parsesCheckResult() {
        val c = CheckResult.parse(JSONObject("""
            {"verdict":"suspicious","score":48,"reasons":["a","b"],"layer":2,"url_hash":"h","cached":false,
             "needs_deep_scan":true,"deep_scan_allowed":true,"domain":"x.in","domain_age_days":null,
             "checks_unavailable":[],"elapsed_ms":300}"""))
        assertEquals(Verdict.SUSPICIOUS, c.verdict)
        assertEquals(listOf("a", "b"), c.reasons)
        assertTrue(c.needsDeepScan && c.deepScanAllowed)
        assertTrue(c.isComplete)
    }

    @Test fun verdictWithoutSafeBrowsingIsIncomplete() {
        val c = CheckResult.parse(JSONObject("""
            {"verdict":"safe","score":20,"reasons":["x"],"layer":2,"cached":false,"needs_deep_scan":false,
             "deep_scan_allowed":true,"domain":"d","checks_unavailable":["safe_browsing","domain_age"]}"""))
        assertFalse(c.isComplete)
        assertEquals(listOf("safe_browsing", "domain_age"), c.checksUnavailable)
    }

    @Test fun parsesPendingAndDoneDeepScan() {
        val p = DeepScanStatus.parse(JSONObject("""{"scan_id":"abc","status":"pending","poll_after_s":10.0,"verdict":null,"reasons":[]}"""))
        assertTrue(p.isPending)
        assertNull(p.verdict)
        assertEquals(10.0, p.pollAfterS!!, 0.0)

        val d = DeepScanStatus.parse(JSONObject("""
            {"scan_id":"abc","status":"done","verdict":"dangerous","score":100,"reasons":["Pretends to be SBI"],
             "final_domain":"evil.in","redirected":false,"page_title":"SBI Net Banking",
             "screenshot_url":"/v1/deep-scan/abc/screenshot","error_code":null,"error":null}"""))
        assertTrue(d.isDone)
        assertEquals(Verdict.DANGEROUS, d.verdict)
        assertEquals("/v1/deep-scan/abc/screenshot", d.screenshotPath)
        assertFalse(d.redirected!!)
    }

    @Test fun parsesFailedDeepScan() {
        val f = DeepScanStatus.parse(JSONObject("""{"scan_id":"abc","status":"failed","error_code":"rate_limited","error":"Busy"}"""))
        assertTrue(f.isFailed)
        assertEquals("rate_limited", f.errorCode)
    }

    @Test fun parsesFastApiError() {
        val e = ApiException.fromBody(422, """{"detail":{"code":"private_address","message":"Local address."}}""")
        assertEquals("private_address", e.code)
        assertEquals("Local address.", e.message)
        assertEquals("http_502", ApiException.fromBody(502, "<html>bad gateway</html>").code)
    }
}
