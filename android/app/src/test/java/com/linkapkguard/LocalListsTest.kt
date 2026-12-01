package com.linkapkguard

import com.linkapkguard.api.Verdict
import com.linkapkguard.local.BlockedHost
import com.linkapkguard.local.CachedVerdict
import com.linkapkguard.local.GuardDao
import com.linkapkguard.local.LocalLists
import com.linkapkguard.local.LocalStore
import com.linkapkguard.local.Meta
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** In-memory stand-in for the Room DAO. */
private class FakeDao : GuardDao {
    val blocked = mutableMapOf<String, Double>()
    val verdicts = mutableMapOf<String, CachedVerdict>()
    val meta = mutableMapOf<String, String>()
    override suspend fun firstBlocked(hosts: List<String>) = hosts.firstOrNull { it in blocked }
    override suspend fun insertBlocked(hosts: List<BlockedHost>) = hosts.forEach { blocked.putIfAbsent(it.host, it.addedAt) }
    override suspend fun blockedCount() = blocked.size
    override suspend fun verdict(hash: String, now: Long) = verdicts[hash]?.takeIf { it.expiresAt > now }
    override suspend fun putVerdict(v: CachedVerdict) { verdicts[v.linkHash] = v }
    override suspend fun deleteExpired(now: Long) { verdicts.values.removeAll { it.expiresAt <= now } }
    override suspend fun meta(key: String) = meta[key]
    override suspend fun putMeta(m: Meta) { meta[m.key] = m.value }
}

class LocalListsTest {
    @Test fun allowlist() {
        assertTrue(LocalLists.isAllowlisted("en.wikipedia.org"))
        assertTrue(LocalLists.isAllowlisted("www.onlinesbi.sbi"))
        assertTrue(LocalLists.isAllowlisted("echallan.parivahan.gov.in"))
        assertFalse(LocalLists.isAllowlisted("sites.google.com"))  // anyone can publish there
        assertFalse(LocalLists.isAllowlisted("docs.google.com"))
        assertFalse(LocalLists.isAllowlisted("sbi.co.in.evil.xyz"))
        assertFalse(LocalLists.isAllowlisted("fakegoogle.com"))
        assertFalse(LocalLists.isAllowlisted("142.250.0.1"))
    }

    @Test fun blocklistCandidatesIncludeParents() =
        assertEquals(listOf("a.b.evil.xyz", "b.evil.xyz", "evil.xyz"), LocalLists.blocklistCandidates("a.b.evil.xyz"))

    @Test fun hostOf() {
        assertEquals("sbi-kyc.xyz", LocalLists.hostOf("http://SBI-KYC.xyz/login"))
        assertNull(LocalLists.hostOf("not a url"))
    }

    @Test fun linkHashHidesTheLink() {
        val h = LocalLists.linkHash("https://a.example/x")
        assertEquals(64, h.length)
        assertFalse(h.contains("example"))
    }

    @Test fun localStoreAnswersAllowlistBlocklistAndCache() = runBlocking {
        val dao = FakeDao()
        var now = 1_000_000L
        val store = LocalStore(dao) { now }

        assertEquals(0, store.lookup("https://en.wikipedia.org/wiki/India")!!.layer)
        assertNull(store.lookup("https://unknown-site.example/"))

        dao.insertBlocked(listOf(BlockedHost("evil.xyz", 1.0)))
        val blocked = store.lookup("https://login.evil.xyz/pay")!!
        assertEquals(Verdict.DANGEROUS, blocked.verdict)
        assertTrue(blocked.reasons[0].contains("evil.xyz"))

        store.remember("https://unknown-site.example/", Verdict.SUSPICIOUS, 45, listOf("New website"), "unknown-site.example")
        val cached = store.lookup("https://unknown-site.example/")!!
        assertEquals(Verdict.SUSPICIOUS, cached.verdict)
        assertEquals(listOf("New website"), cached.reasons)
        assertFalse(cached.needsDeepScan)
        assertFalse(dao.verdicts.keys.any { it.contains("unknown") })  // stored by hash only

        now += 7 * 3_600_000L  // suspicious verdicts expire after 6 h
        assertNull(store.lookup("https://unknown-site.example/"))
    }
}
