package com.linkapkguard.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.linkapkguard.api.Verdict
import com.linkapkguard.apk.ApkPhase
import com.linkapkguard.apk.ApkUiState

/** APK verdict card: app identity, verdict, reasons, and "What this app can do". */
@Composable
fun ApkVerdictScreen(state: ApkUiState, onClose: () -> Unit) {
    Box(
        Modifier
            .fillMaxSize()
            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClick = onClose),
        contentAlignment = Alignment.BottomCenter,
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 680.dp)
                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) {},
            shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp),
            tonalElevation = 6.dp,
        ) {
            Column(
                Modifier.verticalScroll(rememberScrollState()).padding(20.dp).navigationBarsPadding(),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                when (state.phase) {
                    ApkPhase.READING -> Progress("Reading the app file…")
                    ApkPhase.CHECKING -> {
                        Progress("Checking the app…")
                        AppIdentity(state)
                        SlowServerNote(state.report)
                    }
                    ApkPhase.ERROR -> {
                        Text("Couldn't check this app", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                        AppIdentity(state)
                        Text(state.error ?: "Unknown error.")
                        Text(
                            "If you don't know where this file came from, don't install it.",
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    ApkPhase.VERDICT -> VerdictBody(state)
                }

                val v = state.verdict?.verdict
                if (state.phase == ApkPhase.VERDICT || state.phase == ApkPhase.ERROR) {
                    Text(
                        if (v == Verdict.SAFE) {
                            "To install it, open the file again and choose Package installer."
                        } else {
                            "We recommend you don't install it and delete the file."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Button(onClick = onClose, modifier = Modifier.fillMaxWidth().padding(top = 4.dp)) {
                    Text(if (v == Verdict.SAFE) "Done" else "Don't install")
                }
            }
        }
    }
}

@Composable
private fun Progress(text: String) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 3.dp)
        Text(text, style = MaterialTheme.typography.titleMedium)
    }
}

@Composable
private fun AppIdentity(state: ApkUiState) {
    val r = state.report ?: return
    // Label and package come from the APK itself (attacker-controlled): plain text only.
    Text(r.label.ifBlank { r.packageName }, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
        maxLines = 2, overflow = TextOverflow.Ellipsis)
    Text(
        listOfNotNull(r.packageName, r.versionName?.let { "v$it" }, "%.1f MB".format(r.fileSize / 1_048_576.0)).joinToString(" · "),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        maxLines = 2,
        overflow = TextOverflow.Ellipsis,
    )
}

@Composable
private fun VerdictBody(state: ApkUiState) {
    val v = state.verdict ?: return
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.size(16.dp).background(v.verdict.color(), CircleShape))
        Text(v.verdict.title(), style = MaterialTheme.typography.headlineSmall, color = v.verdict.color(), fontWeight = FontWeight.Bold)
        Spacer(Modifier.weight(1f))
        Text("Risk ${v.score}/100", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    AppIdentity(state)
    v.reasons.forEach { Bullet(it) }

    if (v.canDo.isNotEmpty()) {
        Text("If installed, this app could:", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
        v.canDo.forEach { Bullet(it) }
    }

    val vtLine = when {
        "virustotal" in v.checksUnavailable -> "Antivirus check (VirusTotal) not available right now."
        v.vtFound == false -> "VirusTotal has no record of this file."
        v.vtFound == true -> "VirusTotal: ${v.vtMalicious ?: 0} of ${v.vtEngines ?: 0} antivirus engines flag it."
        else -> null
    }
    vtLine?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
}

@Composable
private fun Bullet(text: String) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("•", style = MaterialTheme.typography.bodyLarge)
        Text(text, style = MaterialTheme.typography.bodyLarge)
    }
}
