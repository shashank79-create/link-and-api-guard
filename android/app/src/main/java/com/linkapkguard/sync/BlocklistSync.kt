package com.linkapkguard.sync

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.linkapkguard.api.ApiException
import com.linkapkguard.api.GuardApi
import com.linkapkguard.local.BlockedHost
import com.linkapkguard.local.GuardDb
import com.linkapkguard.local.Meta
import com.linkapkguard.settings.GuardSettings
import java.util.concurrent.TimeUnit

/** Pulls new scam hosts from the shared blocklist so known scams are blocked instantly, even offline. */
class BlocklistSyncWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        val dao = GuardDb.get(applicationContext).dao()
        val since = dao.meta(KEY_SINCE)?.toDoubleOrNull() ?: 0.0
        return try {
            val list = GuardApi(GuardSettings(applicationContext).backendUrl).blocklist(since)
            dao.insertBlocked(list.hosts.map { (host, addedAt) -> BlockedHost(host, addedAt) })
            dao.putMeta(Meta(KEY_SINCE, list.generatedAt.toString()))
            dao.putMeta(Meta(KEY_SYNCED_AT, System.currentTimeMillis().toString()))
            dao.deleteExpired(System.currentTimeMillis())
            Result.success()
        } catch (e: ApiException) {
            if (runAttemptCount < 3) Result.retry() else Result.failure()
        }
    }

    companion object {
        const val KEY_SINCE = "blocklist_since"
        const val KEY_SYNCED_AT = "blocklist_synced_at"
        private const val DAILY = "blocklist-daily"
        private const val NOW = "blocklist-now"

        private val online = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()

        /** Daily sync; safe to call on every app start (keeps the existing schedule). */
        fun schedule(context: Context) {
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                DAILY,
                ExistingPeriodicWorkPolicy.KEEP,
                PeriodicWorkRequestBuilder<BlocklistSyncWorker>(1, TimeUnit.DAYS).setConstraints(online).build(),
            )
        }

        /** One sync as soon as there is a network ("Update now" and first launch). */
        fun syncNow(context: Context) {
            WorkManager.getInstance(context).enqueueUniqueWork(
                NOW,
                ExistingWorkPolicy.REPLACE,
                OneTimeWorkRequestBuilder<BlocklistSyncWorker>().setConstraints(online).build(),
            )
        }
    }
}
