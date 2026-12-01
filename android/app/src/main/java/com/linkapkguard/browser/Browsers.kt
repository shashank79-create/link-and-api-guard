package com.linkapkguard.browser

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build

data class BrowserApp(val packageName: String, val label: String)

/**
 * Finds the real browsers on the phone and forwards links to one of them.
 *
 * Because we are (or want to be) the default browser, a plain ACTION_VIEW would
 * come straight back to us. Every forward therefore names the target package,
 * and our own package is always excluded.
 */
object Browsers {

    fun list(context: Context): List<BrowserApp> {
        val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")).addCategory(Intent.CATEGORY_BROWSABLE)
        val pm = context.packageManager
        val infos = if (Build.VERSION.SDK_INT >= 33) {
            pm.queryIntentActivities(probe, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(probe, PackageManager.MATCH_ALL)
        }
        val apps = infos.map { BrowserApp(it.activityInfo.packageName, it.loadLabel(pm).toString()) }
        return withoutSelf(apps, context.packageName)
    }

    /** Distinct browsers other than this app, sorted by name. */
    fun withoutSelf(apps: List<BrowserApp>, selfPackage: String): List<BrowserApp> =
        apps.filter { it.packageName != selfPackage }
            .distinctBy { it.packageName }
            .sortedBy { it.label.lowercase() }

    /** The browser to use: the user's choice if still installed, else the first one. */
    fun pick(apps: List<BrowserApp>, preferred: String?): BrowserApp? =
        apps.firstOrNull { it.packageName == preferred } ?: apps.firstOrNull()

    /** Opens [url] in a real browser. Returns false if there is none. */
    fun open(context: Context, url: String, preferredPackage: String?): Boolean {
        val target = pick(list(context), preferredPackage) ?: return false
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
            .addCategory(Intent.CATEGORY_BROWSABLE)
            .setPackage(target.packageName)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return try {
            context.startActivity(intent)
            true
        } catch (e: ActivityNotFoundException) {
            false
        }
    }
}
