package com.linkapkguard.intercept

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.linkapkguard.api.ApiException
import com.linkapkguard.api.CheckResult
import com.linkapkguard.api.DeepScanStatus
import com.linkapkguard.api.GuardApi
import com.linkapkguard.api.Verdict
import com.linkapkguard.local.LocalStore
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class Phase { CHECKING, OPEN_NOW, VERDICT, ERROR }
enum class DeepPhase { NONE, SCANNING, DONE, FAILED }

data class VerdictUiState(
    val url: String = "",
    val phase: Phase = Phase.CHECKING,
    val check: CheckResult? = null,
    val deepPhase: DeepPhase = DeepPhase.NONE,
    val deep: DeepScanStatus? = null,
    val screenshot: ByteArray? = null,
    val error: String? = null,
) {
    /** The sandbox verdict once it exists, otherwise the fast-check verdict. */
    val verdict: Verdict? get() = deep?.verdict ?: check?.verdict
    val reasons: List<String> get() = deep?.reasons?.takeIf { it.isNotEmpty() } ?: check?.reasons.orEmpty()
    val domain: String? get() = deep?.finalDomain ?: check?.domain
}

class VerdictViewModel(
    private val apiFactory: () -> GuardApi,
    private val local: LocalStore? = null,
) : ViewModel() {

    private val _state = MutableStateFlow(VerdictUiState())
    val state: StateFlow<VerdictUiState> = _state

    private var job: Job? = null

    fun checkLink(url: String) {
        job?.cancel()
        _state.value = VerdictUiState(url = url)
        job = viewModelScope.launch {
            // Layers 0-1 on the phone: allowlist, shared blocklist, cached verdicts. Instant, works offline.
            val localAnswer = try {
                local?.lookup(url)
            } catch (e: Exception) {
                null
            }
            if (localAnswer != null) {
                val phase = if (VerdictPolicy.nextStep(localAnswer) == NextStep.OPEN_NOW) Phase.OPEN_NOW else Phase.VERDICT
                _state.update { it.copy(phase = phase, check = localAnswer) }
                return@launch
            }

            val api = apiFactory()
            val check = try {
                api.check(url)
            } catch (e: ApiException) {
                _state.update { it.copy(phase = Phase.ERROR, error = e.message) }
                return@launch
            }
            val step = VerdictPolicy.nextStep(check)
            // Remember only final, complete verdicts: not one still waiting for the sandbox,
            // and not one made while Safe Browsing didn't answer.
            if (step != NextStep.DEEP_SCAN && check.isComplete) {
                remember(url, check.verdict, check.score, check.reasons, check.domain)
            }
            when (step) {
                NextStep.OPEN_NOW -> _state.update { it.copy(phase = Phase.OPEN_NOW, check = check) }
                NextStep.SHOW_VERDICT -> _state.update { it.copy(phase = Phase.VERDICT, check = check) }
                NextStep.DEEP_SCAN -> {
                    _state.update { it.copy(phase = Phase.VERDICT, check = check, deepPhase = DeepPhase.SCANNING) }
                    runDeepScan(api, url)
                }
            }
        }
    }

    private suspend fun runDeepScan(api: GuardApi, url: String) {
        val started = System.currentTimeMillis()
        var status = try {
            api.startDeepScan(url)
        } catch (e: ApiException) {
            failDeep(e.message)
            return
        }
        while (status.isPending) {
            if (System.currentTimeMillis() - started > VerdictPolicy.DEEP_SCAN_MAX_WAIT_MS) {
                failDeep("The sandbox scan took too long.")
                return
            }
            delay(VerdictPolicy.pollDelayMs(status.pollAfterS))
            val id = status.scanId ?: break
            status = try {
                api.deepScanStatus(id)
            } catch (e: ApiException) {
                failDeep(e.message)
                return
            }
        }
        if (status.isFailed) {
            failDeep(status.error ?: "The sandbox scan failed.")
            return
        }
        _state.update { it.copy(deepPhase = DeepPhase.DONE, deep = status) }
        status.verdict?.let { v ->
            remember(url, v, status.score ?: 0, status.reasons, status.finalDomain ?: _state.value.check?.domain.orEmpty())
        }
        status.screenshotPath?.let { path ->
            val png = api.screenshot(path)
            if (png != null) _state.update { it.copy(screenshot = png) }
        }
    }

    private suspend fun remember(url: String, verdict: Verdict, score: Int, reasons: List<String>, domain: String) {
        try {
            local?.remember(url, verdict, score, reasons, domain)
        } catch (e: Exception) {
            // A failed cache write must never block the verdict.
        }
    }

    private fun failDeep(message: String) {
        _state.update { it.copy(deepPhase = DeepPhase.FAILED, error = message) }
    }
}
