package com.linkapkguard.intercept

import com.linkapkguard.api.CheckResult
import com.linkapkguard.api.Verdict

enum class NextStep {
    /** Clearly safe: open in the real browser straight away, no screen. */
    OPEN_NOW,
    /** Uncertain: show the verdict and run the sandbox deep scan. */
    DEEP_SCAN,
    /** Show the verdict and let the user decide. */
    SHOW_VERDICT,
}

object VerdictPolicy {
    fun nextStep(c: CheckResult): NextStep = when {
        c.needsDeepScan && c.deepScanAllowed -> NextStep.DEEP_SCAN
        c.verdict == Verdict.SAFE && !c.needsDeepScan -> NextStep.OPEN_NOW
        else -> NextStep.SHOW_VERDICT
    }

    /** Seconds to wait before the next poll, kept between 2 and 10. */
    fun pollDelayMs(pollAfterS: Double?): Long =
        ((pollAfterS ?: 3.0).coerceIn(2.0, 10.0) * 1000).toLong()

    /** Give up waiting for the sandbox after this long (the server times out at 120 s). */
    const val DEEP_SCAN_MAX_WAIT_MS = 150_000L
}
