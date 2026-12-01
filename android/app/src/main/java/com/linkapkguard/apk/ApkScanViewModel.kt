package com.linkapkguard.apk

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.linkapkguard.api.ApiException
import com.linkapkguard.api.GuardApi
import com.linkapkguard.settings.GuardSettings
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

enum class ApkPhase { READING, CHECKING, VERDICT, ERROR }

data class ApkUiState(
    val phase: ApkPhase = ApkPhase.READING,
    val report: ApkReport? = null,
    val verdict: ApkVerdict? = null,
    val error: String? = null,
)

class ApkScanViewModel(app: Application) : AndroidViewModel(app) {

    private val _state = MutableStateFlow(ApkUiState())
    val state: StateFlow<ApkUiState> = _state
    private var job: Job? = null

    fun scan(uri: Uri) {
        job?.cancel()
        _state.value = ApkUiState()
        job = viewModelScope.launch {
            val report = try {
                ApkInspector.inspect(getApplication(), uri)
            } catch (e: ApkScanException) {
                _state.value = ApkUiState(phase = ApkPhase.ERROR, error = e.message)
                return@launch
            } catch (e: Exception) {
                _state.value = ApkUiState(phase = ApkPhase.ERROR, error = "Couldn't read this file.")
                return@launch
            }
            _state.value = ApkUiState(phase = ApkPhase.CHECKING, report = report)
            try {
                val verdict = GuardApi(GuardSettings(getApplication()).backendUrl).checkApk(report)
                _state.value = ApkUiState(phase = ApkPhase.VERDICT, report = report, verdict = verdict)
            } catch (e: ApiException) {
                _state.value = ApkUiState(phase = ApkPhase.ERROR, report = report, error = e.message)
            }
        }
    }
}
