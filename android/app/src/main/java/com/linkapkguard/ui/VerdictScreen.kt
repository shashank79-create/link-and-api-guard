package com.linkapkguard.ui

import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.linkapkguard.api.Verdict
import com.linkapkguard.intercept.DeepPhase
import com.linkapkguard.intercept.Phase
import com.linkapkguard.intercept.VerdictUiState
import kotlinx.coroutines.delay

/**
 * The card shown over the app the link came from:
 * verdict + plain-word reasons + sandbox screenshot, then Go back / Open.
 */
@Composable
fun VerdictScreen(
    state: VerdictUiState,
    onGoBack: () -> Unit,
    onOpen: () -> Unit,
) {
    var confirmOpen by rememberSaveable { mutableStateOf(false) }

    Box(
        Modifier
            .fillMaxSize()
            // Tapping outside the card = Go back (the safe default).
            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClick = onGoBack),
        contentAlignment = Alignment.BottomCenter,
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 640.dp)
                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) {},
            shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp),
            tonalElevation = 6.dp,
        ) {
            Column(
                Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp)
                    .navigationBarsPadding(),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                when (state.phase) {
                    Phase.CHECKING, Phase.OPEN_NOW -> Checking(state.url)
                    Phase.ERROR -> ErrorBody(state)
                    Phase.VERDICT -> VerdictBody(state)
                }
                Actions(
                    state = state,
                    onGoBack = onGoBack,
                    onOpen = { if (state.verdict == Verdict.DANGEROUS) confirmOpen = true else onOpen() },
                )
            }
        }
    }

    if (confirmOpen) {
        AlertDialog(
            onDismissRequest = { confirmOpen = false },
            title = { Text("Open a dangerous link?") },
            text = { Text("This page is likely a scam. Never enter passwords, OTPs, card or Aadhaar details on it.") },
            confirmButton = {
                TextButton(onClick = { confirmOpen = false; onOpen() }) { Text("Open anyway", color = DangerRed) }
            },
            dismissButton = { Button(onClick = { confirmOpen = false; onGoBack() }) { Text("Go back") } },
        )
    }
}

@Composable
private fun Checking(url: String) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 3.dp)
        Text("Checking link…", style = MaterialTheme.typography.titleMedium)
    }
    UrlLine(url)
    SlowServerNote(url)
}

/** Explains a long wait once an answer is overdue. [check] is what is being checked: a new one starts over. */
@Composable
internal fun SlowServerNote(check: Any?) {
    var overdue by remember(check) { mutableStateOf(false) }
    LaunchedEffect(check) {
        delay(5_000)
        overdue = true
    }
    if (overdue) {
        Text(
            "Still checking. The server may be waking up, which can take a minute.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun ErrorBody(state: VerdictUiState) {
    Text("Couldn't check this link", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
    UrlLine(state.url)
    Text(state.error ?: "Unknown error.", style = MaterialTheme.typography.bodyMedium)
    Text(
        "If you don't recognise the sender, don't open it.",
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun VerdictBody(state: VerdictUiState) {
    val verdict = state.verdict
    // A link that needed the sandbox but could not get it (e.g. a short link) is not "Safe".
    val unverified = state.deepPhase == DeepPhase.FAILED && verdict == Verdict.SAFE
    val color = if (unverified) WarnAmber else verdict.color()
    val title = if (unverified) "Not fully checked" else verdict.title()
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.size(16.dp).background(color, CircleShape))
        Text(title, style = MaterialTheme.typography.headlineSmall, color = color, fontWeight = FontWeight.Bold)
        (state.deep?.score ?: state.check?.score)?.let { score ->
            Spacer(Modifier.weight(1f))
            Text("Risk $score/100", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
    state.domain?.takeIf { it.isNotBlank() }?.let {
        Text(it, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
    }
    UrlLine(state.url)

    state.reasons.forEach { reason ->
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("•", style = MaterialTheme.typography.bodyLarge)
            Text(reason, style = MaterialTheme.typography.bodyLarge)
        }
    }

    when (state.deepPhase) {
        DeepPhase.SCANNING -> {
            Spacer(Modifier.size(4.dp))
            LinearProgressIndicator(Modifier.fillMaxWidth())
            Text(
                "Visiting the page in a secure sandbox (10–30 seconds)…",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        DeepPhase.FAILED -> Text(
            "Deep scan not available: ${state.error ?: "unknown error"}",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        DeepPhase.DONE -> {
            state.deep?.pageTitle?.takeIf { it.isNotBlank() }?.let { title ->
                // Attacker-controlled text: plain Text only, single line, no links.
                Text(
                    "Page title: $title",
                    style = MaterialTheme.typography.bodyMedium,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (state.deep?.redirected == true) {
                Text(
                    "This link forwards you to ${state.deep.finalDomain}.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        DeepPhase.NONE -> Unit
    }

    state.screenshot?.let { bytes ->
        val bitmap = remember(bytes) { BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap() }
        if (bitmap != null) {
            Text("What the page looks like (sandbox screenshot):", style = MaterialTheme.typography.labelLarge)
            Image(
                bitmap = bitmap,
                contentDescription = "Screenshot of the page taken in a sandbox",
                modifier = Modifier.fillMaxWidth().heightIn(max = 280.dp),
                contentScale = ContentScale.Fit,
            )
        }
    }
}

@Composable
private fun UrlLine(url: String) {
    Text(
        url,
        style = MaterialTheme.typography.bodySmall,
        maxLines = 2,
        overflow = TextOverflow.Ellipsis,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun Actions(state: VerdictUiState, onGoBack: () -> Unit, onOpen: () -> Unit) {
    val risky = state.verdict != Verdict.SAFE || state.phase == Phase.ERROR || state.deepPhase != DeepPhase.NONE &&
        state.deepPhase != DeepPhase.DONE
    Row(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        if (risky) {
            Button(onClick = onGoBack, modifier = Modifier.weight(1f)) { Text("Go back") }
            OutlinedButton(
                onClick = onOpen,
                modifier = Modifier.weight(1f),
                colors = ButtonDefaults.outlinedButtonColors(
                    contentColor = if (state.verdict == Verdict.DANGEROUS) DangerRed else MaterialTheme.colorScheme.primary,
                ),
            ) { Text("Open anyway") }
        } else {
            OutlinedButton(onClick = onGoBack, modifier = Modifier.weight(1f)) { Text("Go back") }
            Button(onClick = onOpen, modifier = Modifier.weight(1f)) { Text("Open") }
        }
    }
}
