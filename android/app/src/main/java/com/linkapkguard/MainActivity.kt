package com.linkapkguard

import android.app.role.RoleManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.mutableStateOf
import android.text.format.DateUtils
import androidx.lifecycle.lifecycleScope
import androidx.work.WorkManager
import com.linkapkguard.api.ApiException
import com.linkapkguard.apk.ApkScanActivity
import com.linkapkguard.local.GuardDb
import com.linkapkguard.sync.BlocklistSyncWorker
import kotlinx.coroutines.launch
import com.linkapkguard.browser.Browsers
import com.linkapkguard.intercept.InterceptActivity
import com.linkapkguard.settings.GuardSettings
import com.linkapkguard.ui.GuardTheme
import com.linkapkguard.ui.SetupScreen

/** Setup: make us the default browser, choose the real browser, set the server address. */
class MainActivity : ComponentActivity() {

    private val settings by lazy { GuardSettings(this) }
    private val isDefault = mutableStateOf(false)
    private val scamListStatus = mutableStateOf("")

    private val roleRequest = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        isDefault.value = isDefaultBrowser()
        if (!isDefault.value) openDefaultAppsSettings()
    }

    // "Scan an app file": pick an APK with the system file picker, then check it.
    private val pickApk = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            startActivity(
                Intent(this, ApkScanActivity::class.java)
                    .setAction(Intent.ACTION_VIEW)
                    .setDataAndType(uri, APK_MIME)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),
            )
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge() // status-bar icons follow the theme instead of white-on-white
        super.onCreate(savedInstanceState)
        setContent {
            GuardTheme {
                SetupScreen(
                    isDefaultBrowser = isDefault.value,
                    onMakeDefault = ::requestDefaultBrowser,
                    browsers = Browsers.list(this),
                    initialBrowser = settings.browserPackage,
                    onBrowserChosen = { settings.browserPackage = it },
                    initialBackendUrl = settings.backendUrl,
                    onBackendUrlChanged = { settings.backendUrl = it },
                    onTryLink = ::tryLink,
                    onScanApk = { pickApk.launch(arrayOf(APK_MIME)) },
                    scamListStatus = scamListStatus.value,
                    onSyncNow = ::syncScamListNow,
                    onOpenCredit = { Browsers.open(this, URLCHECK_REPO, settings.browserPackage) },
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        isDefault.value = isDefaultBrowser()
        refreshScamListStatus()
        wakeServer()
    }

    /** The free server sleeps when idle, so start it now: the first link then doesn't have to wait. */
    private fun wakeServer() {
        lifecycleScope.launch {
            try {
                settings.api().health()
            } catch (e: ApiException) {
                // Only a head start. A real check reports its own problems.
            }
        }
    }

    private fun refreshScamListStatus() {
        lifecycleScope.launch {
            val dao = GuardDb.get(applicationContext).dao()
            val count = dao.blockedCount()
            val syncedAt = dao.meta(BlocklistSyncWorker.KEY_SYNCED_AT)?.toLongOrNull()
            val whenText = syncedAt?.let {
                DateUtils.getRelativeTimeSpanString(it, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS)
            } ?: "never"
            scamListStatus.value = "$count known scam sites on this phone · updated $whenText"
        }
    }

    private fun syncScamListNow() {
        BlocklistSyncWorker.syncNow(this)
        scamListStatus.value = "Updating…"
        WorkManager.getInstance(this).getWorkInfosForUniqueWorkLiveData("blocklist-now").observe(this) { infos ->
            if (infos.any { it.state.isFinished }) refreshScamListStatus()
        }
    }

    private fun isDefaultBrowser(): Boolean {
        if (Build.VERSION.SDK_INT >= 29) {
            val rm = getSystemService(RoleManager::class.java)
            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_BROWSER)) return rm.isRoleHeld(RoleManager.ROLE_BROWSER)
        }
        val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com"))
        val resolved = packageManager.resolveActivity(probe, PackageManager.MATCH_DEFAULT_ONLY)
        return resolved?.activityInfo?.packageName == packageName
    }

    private fun requestDefaultBrowser() {
        if (Build.VERSION.SDK_INT >= 29) {
            val rm = getSystemService(RoleManager::class.java)
            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_BROWSER) && !rm.isRoleHeld(RoleManager.ROLE_BROWSER)) {
                roleRequest.launch(rm.createRequestRoleIntent(RoleManager.ROLE_BROWSER))
                return
            }
        }
        openDefaultAppsSettings()
    }

    private fun openDefaultAppsSettings() {
        try {
            startActivity(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS))
        } catch (e: Exception) {
            startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }

    /** Sends a typed link through the same path as a tapped one (handy on the emulator). */
    private fun tryLink(url: String) {
        startActivity(
            Intent(this, InterceptActivity::class.java)
                .setAction(Intent.ACTION_SEND)
                .setType("text/plain")
                .putExtra(Intent.EXTRA_TEXT, url),
        )
    }

    companion object {
        const val URLCHECK_REPO = "https://github.com/TrianguloY/URLCheck"
        const val APK_MIME = "application/vnd.android.package-archive"
    }
}
