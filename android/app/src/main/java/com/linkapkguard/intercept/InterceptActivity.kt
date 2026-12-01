package com.linkapkguard.intercept

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import com.linkapkguard.MainActivity
import com.linkapkguard.api.GuardApi
import com.linkapkguard.browser.Browsers
import com.linkapkguard.local.GuardDb
import com.linkapkguard.local.LocalStore
import com.linkapkguard.settings.GuardSettings
import com.linkapkguard.ui.GuardTheme
import com.linkapkguard.ui.VerdictScreen

/**
 * Receives every link the user taps, shares or selects, checks it with the
 * backend, and only then forwards it to the real browser.
 */
class InterceptActivity : ComponentActivity() {

    private val settings by lazy { GuardSettings(this) }

    private val viewModel: VerdictViewModel by viewModels {
        object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T =
                VerdictViewModel(
                    apiFactory = { GuardApi(settings.backendUrl) },
                    local = LocalStore(GuardDb.get(applicationContext).dao()),
                ) as T
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null && !handle(intent)) return

        setContent {
            GuardTheme {
                val state by viewModel.state.collectAsState()
                LaunchedEffect(state.phase) {
                    if (state.phase == Phase.OPEN_NOW) openAndFinish(state.url)
                }
                VerdictScreen(
                    state = state,
                    onGoBack = { finish() },
                    onOpen = { openAndFinish(state.url) },
                )
            }
        }
    }

    // singleInstance: a second link tapped while the card is open arrives here.
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handle(intent)
    }

    /** Starts a check for the intent's link. Returns false (and finishes) if there is none. */
    private fun handle(intent: Intent): Boolean {
        val link = LinkExtractor.fromIntentParts(
            data = if (intent.action == Intent.ACTION_VIEW) intent.dataString else null,
            sharedText = if (intent.action == Intent.ACTION_SEND) intent.getCharSequenceExtra(Intent.EXTRA_TEXT) else null,
            selectedText = if (intent.action == Intent.ACTION_PROCESS_TEXT) {
                intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)
            } else null,
        )
        if (link == null) {
            if (intent.action == Intent.ACTION_MAIN) {
                // Opened as "the browser" with no link: show the app instead.
                startActivity(Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            } else {
                Toast.makeText(this, "No link found to check.", Toast.LENGTH_SHORT).show()
            }
            finish()
            return false
        }
        viewModel.checkLink(link)
        return true
    }

    private fun openAndFinish(url: String) {
        if (!Browsers.open(this, url, settings.browserPackage)) {
            Toast.makeText(this, "No browser installed to open this link.", Toast.LENGTH_LONG).show()
        }
        finish()
    }
}
