package com.linkapkguard.local

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase

/** Scam sites from the shared blocklist (GET /v1/blocklist). */
@Entity(tableName = "blocked_hosts")
data class BlockedHost(@PrimaryKey val host: String, val addedAt: Double)

/** A finished verdict, keyed by a hash of the link: the link itself is not stored. */
@Entity(tableName = "verdict_cache")
data class CachedVerdict(
    @PrimaryKey val linkHash: String,
    val verdict: String,
    val score: Int,
    val reasonsJson: String,
    val domain: String,
    val expiresAt: Long,
)

@Entity(tableName = "meta")
data class Meta(@PrimaryKey val key: String, val value: String)

@Dao
interface GuardDao {
    @Query("SELECT host FROM blocked_hosts WHERE host IN (:hosts) LIMIT 1")
    suspend fun firstBlocked(hosts: List<String>): String?

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertBlocked(hosts: List<BlockedHost>)

    @Query("SELECT COUNT(*) FROM blocked_hosts")
    suspend fun blockedCount(): Int

    @Query("SELECT * FROM verdict_cache WHERE linkHash = :hash AND expiresAt > :now")
    suspend fun verdict(hash: String, now: Long): CachedVerdict?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun putVerdict(v: CachedVerdict)

    @Query("DELETE FROM verdict_cache WHERE expiresAt <= :now")
    suspend fun deleteExpired(now: Long)

    @Query("SELECT value FROM meta WHERE `key` = :key")
    suspend fun meta(key: String): String?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun putMeta(m: Meta)
}

@Database(entities = [BlockedHost::class, CachedVerdict::class, Meta::class], version = 1, exportSchema = false)
abstract class GuardDb : RoomDatabase() {
    abstract fun dao(): GuardDao

    companion object {
        @Volatile private var instance: GuardDb? = null

        fun get(context: Context): GuardDb = instance ?: synchronized(this) {
            instance ?: Room.databaseBuilder(context.applicationContext, GuardDb::class.java, "guard.db")
                .fallbackToDestructiveMigration(true)
                .build()
                .also { instance = it }
        }
    }
}
