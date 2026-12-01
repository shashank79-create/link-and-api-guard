package com.linkapkguard.settings

import android.content.Context
import com.linkapkguard.BuildConfig

/** Small local settings. No links or verdict history are stored here. */
class GuardSettings(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("settings", Context.MODE_PRIVATE)

    var backendUrl: String
        get() = prefs.getString(KEY_BACKEND, null)?.takeIf { it.isNotBlank() } ?: BuildConfig.DEFAULT_BACKEND_URL
        set(value) = prefs.edit().putString(KEY_BACKEND, value.trim()).apply()

    /** The real browser that safe links are forwarded to. Null = first installed browser. */
    var browserPackage: String?
        get() = prefs.getString(KEY_BROWSER, null)
        set(value) = prefs.edit().putString(KEY_BROWSER, value).apply()

    private companion object {
        const val KEY_BACKEND = "backend_url"
        const val KEY_BROWSER = "browser_package"
    }
}
