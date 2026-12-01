package com.linkapkguard

import android.app.Application
import com.linkapkguard.sync.BlocklistSyncWorker

class GuardApp : Application() {
    override fun onCreate() {
        super.onCreate()
        BlocklistSyncWorker.schedule(this)
    }
}
