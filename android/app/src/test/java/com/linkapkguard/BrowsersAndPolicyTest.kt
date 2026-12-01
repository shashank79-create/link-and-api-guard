package com.linkapkguard

import com.linkapkguard.api.CheckResult
import com.linkapkguard.api.Verdict
import com.linkapkguard.browser.BrowserApp
import com.linkapkguard.browser.Browsers
import com.linkapkguard.intercept.NextStep
import com.linkapkguard.intercept.VerdictPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class BrowsersAndPolicyTest {
    private val self = "com.linkapkguard"
    private val apps = listOf(
        BrowserApp("org.mozilla.firefox", "Firefox"),
        BrowserApp(self, "Link & APK Guard"),
        BrowserApp("com.android.chrome", "Chrome"),
        BrowserApp("com.android.chrome", "Chrome"),
    )

    @Test fun neverForwardsToItself() {
        val list = Browsers.withoutSelf(apps, self)
        assertEquals(listOf("com.android.chrome", "org.mozilla.firefox"), list.map { it.packageName })
    }

    @Test fun pickPrefersChoiceThenFirst() {
        val list = Browsers.withoutSelf(apps, self)
        assertEquals("org.mozilla.firefox", Browsers.pick(list, "org.mozilla.firefox")!!.packageName)
        assertEquals("com.android.chrome", Browsers.pick(list, "uninstalled.browser")!!.packageName)
        assertNull(Browsers.pick(emptyList(), null))
    }

    private fun check(v: Verdict, deep: Boolean = false, allowed: Boolean = true) =
        CheckResult(v, 0, emptyList(), 2, "d", false, deep, allowed)

    @Test fun policy() {
        assertEquals(NextStep.OPEN_NOW, VerdictPolicy.nextStep(check(Verdict.SAFE)))
        assertEquals(NextStep.DEEP_SCAN, VerdictPolicy.nextStep(check(Verdict.SAFE, deep = true)))  // shortener
        assertEquals(NextStep.DEEP_SCAN, VerdictPolicy.nextStep(check(Verdict.SUSPICIOUS, deep = true)))
        assertEquals(NextStep.SHOW_VERDICT, VerdictPolicy.nextStep(check(Verdict.SUSPICIOUS, deep = true, allowed = false)))
        assertEquals(NextStep.SHOW_VERDICT, VerdictPolicy.nextStep(check(Verdict.DANGEROUS)))
    }

    @Test fun pollDelayClamped() {
        assertEquals(2000L, VerdictPolicy.pollDelayMs(0.5))
        assertEquals(10000L, VerdictPolicy.pollDelayMs(60.0))
        assertEquals(3000L, VerdictPolicy.pollDelayMs(null))
    }
}
