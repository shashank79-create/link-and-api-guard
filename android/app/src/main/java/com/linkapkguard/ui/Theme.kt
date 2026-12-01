package com.linkapkguard.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import com.linkapkguard.api.Verdict

val SafeGreen = Color(0xFF2E7D32)
val WarnAmber = Color(0xFFB26A00)
val DangerRed = Color(0xFFC62828)

fun Verdict?.color(): Color = when (this) {
    Verdict.SAFE -> SafeGreen
    Verdict.SUSPICIOUS -> WarnAmber
    Verdict.DANGEROUS -> DangerRed
    null -> Color.Gray
}

fun Verdict?.title(): String = when (this) {
    Verdict.SAFE -> "Safe"
    Verdict.SUSPICIOUS -> "Suspicious"
    Verdict.DANGEROUS -> "Dangerous"
    null -> "Checking…"
}

@Composable
fun GuardTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme(primary = SafeGreen),
        content = content,
    )
}
