package com.linkapkguard.apk

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import com.linkapkguard.ui.ApkVerdictScreen
import com.linkapkguard.ui.GuardTheme

/**
 * Checks an APK before it is installed. Reached by opening an .apk file with
 * "Link & APK Guard" (from Downloads, WhatsApp, Files), sharing it to us, or
 * "Scan an APK" in the app. This app never installs anything itself.
 */
class ApkScanActivity : ComponentActivity() {

    private val viewModel: ApkScanViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null && !handle(intent)) return
        setContent {
            GuardTheme {
                val state by viewModel.state.collectAsState()
                ApkVerdictScreen(state = state, onClose = { finish() })
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handle(intent)
    }

    private fun handle(intent: Intent): Boolean {
        val uri: Uri? = when (intent.action) {
            Intent.ACTION_SEND -> if (Build.VERSION.SDK_INT >= 33) {
                intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION") intent.getParcelableExtra(Intent.EXTRA_STREAM)
            }
            else -> intent.data
        }
        if (uri == null || (uri.scheme != "content" && uri.scheme != "file")) {
            Toast.makeText(this, "No app file to scan.", Toast.LENGTH_SHORT).show()
            finish()
            return false
        }
        viewModel.scan(uri)
        return true
    }
}
