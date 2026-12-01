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
import com.linkapkguard.browser.Browsers
import com.linkapkguard.intercept.InterceptActivity
import com.linkapkguard.settings.GuardSettings
import com.linkapkguard.ui.GuardTheme
import com.linkapkguard.ui.SetupScreen

/** Setup: make us the default browser, choose the real browser, set the server address. */
class MainActivity : ComponentActivity() {

    private val settings by lazy { GuardSettings(this) }
    private val isDefault = mutableStateOf(false)

    private val roleRequest = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        isDefault.value = isDefaultBrowser()
        if (!isDefault.value) openDefaultAppsSettings()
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
                    onOpenCredit = { Browsers.open(this, URLCHECK_REPO, settings.browserPackage) },
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        isDefault.value = isDefaultBrowser()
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
    }
}
