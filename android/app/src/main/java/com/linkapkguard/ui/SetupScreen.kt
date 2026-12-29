package com.linkapkguard.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.linkapkguard.api.ApiException
import com.linkapkguard.api.GuardApi
import com.linkapkguard.browser.BrowserApp
import com.linkapkguard.browser.Browsers
import kotlinx.coroutines.launch

@Composable
fun SetupScreen(
    isDefaultBrowser: Boolean,
    onMakeDefault: () -> Unit,
    browsers: List<BrowserApp>,
    initialBrowser: String?,
    onBrowserChosen: (String) -> Unit,
    initialBackendUrl: String,
    onBackendUrlChanged: (String) -> Unit,
    onTryLink: (String) -> Unit,
    onScanApk: () -> Unit,
    scamListStatus: String,
    onSyncNow: () -> Unit,
    onOpenCredit: () -> Unit,
) {
    Surface(Modifier.fillMaxSize()) {
        Column(
            Modifier
                .verticalScroll(rememberScrollState())
                .safeDrawingPadding()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text("Link & APK Guard", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Text(
                "Checks every link you tap before it opens, and tells you in plain words if it is a scam.",
                style = MaterialTheme.typography.bodyLarge,
            )

            DefaultBrowserCard(isDefaultBrowser, onMakeDefault)
            BrowserChoiceCard(browsers, initialBrowser, onBrowserChosen)
            ServerCard(initialBackendUrl, onBackendUrlChanged)
            SectionCard("Scam list") {
                Text(
                    "Known scam sites are kept on your phone and blocked instantly, even without internet. " +
                        "The list updates every day.",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(scamListStatus, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                OutlinedButton(onClick = onSyncNow) { Text("Update now") }
            }
            TryLinkCard(onTryLink)
            ScanApkCard(onScanApk)

            Text("About", style = MaterialTheme.typography.titleMedium)
            Text(
                "Link interception design adapted from URLCheck by TrianguloY (CC BY 4.0).",
                style = MaterialTheme.typography.bodyMedium,
            )
            TextButton(onClick = onOpenCredit) { Text("github.com/TrianguloY/URLCheck") }
        }
    }
}

@Composable
private fun SectionCard(title: String, content: @Composable () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            content()
        }
    }
}

@Composable
private fun DefaultBrowserCard(isDefault: Boolean, onMakeDefault: () -> Unit) = SectionCard("1. Catch links") {
    if (isDefault) {
        Text("✓ Link & APK Guard is your default browser. Links from WhatsApp, SMS and other apps are checked first.", color = SafeGreen)
    } else {
        Text("Make Link & APK Guard the default browser so tapped links come here first. Safe links still open in your normal browser.")
        Button(onClick = onMakeDefault) { Text("Set as default browser") }
    }
    Text(
        "Links opened inside Instagram or Facebook's own browser are not caught. Use Share → Link & APK Guard, " +
            "or select the link text → Check link.",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun BrowserChoiceCard(
    browsers: List<BrowserApp>,
    initial: String?,
    onChosen: (String) -> Unit,
) = SectionCard("2. Open safe links in") {
    var selected by rememberSaveable { mutableStateOf(Browsers.pick(browsers, initial)?.packageName) }
    if (browsers.isEmpty()) {
        Text("No other browser is installed. Install Chrome or Firefox so safe links can open.", color = DangerRed)
    }
    browsers.forEach { b ->
        Row(
            Modifier
                .fillMaxWidth()
                .clickable { selected = b.packageName; onChosen(b.packageName) },
            verticalAlignment = Alignment.CenterVertically,
        ) {
            RadioButton(selected = selected == b.packageName, onClick = { selected = b.packageName; onChosen(b.packageName) })
            Text(b.label)
        }
    }
}

@Composable
private fun ServerCard(initialUrl: String, onChanged: (String) -> Unit) = SectionCard("3. Checking server") {
    var url by rememberSaveable { mutableStateOf(initialUrl) }
    var status by rememberSaveable { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    OutlinedTextField(
        value = url,
        onValueChange = { url = it; onChanged(it) },
        label = { Text("Server address") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    Text(
        "Default: https://link-apk-guard.onrender.com · Local backend: http://10.0.2.2:8000 (emulator) or http://<your PC's IP>:8000",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    OutlinedButton(onClick = {
        status = "Testing… A sleeping server can take a minute."
        scope.launch {
            status = try {
                val h = GuardApi(url).health()
                fun onOff(k: String) = if (h.optBoolean(k)) "on" else "off"
                "Connected. Safe Browsing ${onOff("safe_browsing")}, ML model ${onOff("ml_model")}, deep scan ${onOff("deep_scan")}."
            } catch (e: ApiException) {
                e.message
            }
        }
    }) { Text("Test connection") }
    status?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
}

@Composable
private fun ScanApkCard(onScan: () -> Unit) = SectionCard("Check an app before installing") {
    Text(
        "Got an .apk file on WhatsApp or SMS (wedding card, e-challan, KYC update)? Open it with " +
            "\"Scan app before installing\", or pick it here. Only its fingerprint and permissions are checked; " +
            "the file never leaves your phone.",
        style = MaterialTheme.typography.bodyMedium,
    )
    Button(onClick = onScan) { Text("Scan an app file") }
}

@Composable
private fun TryLinkCard(onTry: (String) -> Unit) = SectionCard("Try a link") {
    var link by rememberSaveable { mutableStateOf("") }
    OutlinedTextField(
        value = link,
        onValueChange = { link = it },
        label = { Text("Paste a link or a message") },
        modifier = Modifier.fillMaxWidth(),
    )
    Button(onClick = { onTry(link) }, enabled = link.isNotBlank()) { Text("Check") }
}
