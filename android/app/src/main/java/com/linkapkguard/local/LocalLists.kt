package com.linkapkguard.local

import java.net.URI
import java.security.MessageDigest

/**
 * Pure helpers for the on-phone layers (no Android types, so they are unit-tested).
 * Layer 0: bundled allowlist. Layer 1: shared blocklist and cached verdicts.
 */
object LocalLists {

    /** Well-known sites that open straight away (mirrors the backend's layer 0). */
    val ALLOWLIST = setOf(
        "google.com", "google.co.in", "youtube.com", "wikipedia.org", "github.com",
        "microsoft.com", "apple.com", "linkedin.com", "twitter.com", "x.com",
        "instagram.com", "facebook.com", "whatsapp.com", "irctc.co.in", "zomato.com",
        "swiggy.com", "stackoverflow.com", "reddit.com",
        // Official sites of the brands scammers imitate most.
        "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com",
        "kotak.com", "paytm.com", "phonepe.com", "npci.org.in", "amazon.in", "amazon.com",
        "flipkart.com",
    )

    /** Government sites: every *.gov.in / *.nic.in. */
    private val GOVERNMENT_SUFFIXES = listOf("gov.in", "nic.in")

    /** Hosts on allowlisted domains where anyone can publish a page. */
    private val NOT_TRUSTED_HOSTS = listOf(
        "sites.google.com", "docs.google.com", "drive.google.com", "script.google.com",
        "translate.goog", "storage.googleapis.com",
    )

    fun hostOf(url: String): String? = try {
        URI(url.trim()).host?.lowercase()?.trimEnd('.')?.takeIf { it.isNotEmpty() }
    } catch (e: Exception) {
        null
    }

    private fun matches(host: String, domain: String) = host == domain || host.endsWith(".$domain")

    fun isAllowlisted(host: String): Boolean {
        if (host.all { it.isDigit() || it == '.' || it == ':' }) return false // IP address
        if (NOT_TRUSTED_HOSTS.any { matches(host, it) }) return false
        return ALLOWLIST.any { matches(host, it) } || GOVERNMENT_SUFFIXES.any { matches(host, it) }
    }

    /** "a.b.evil.xyz" -> ["a.b.evil.xyz", "b.evil.xyz", "evil.xyz"]: a blocked parent blocks its subdomains. */
    fun blocklistCandidates(host: String): List<String> {
        val labels = host.split('.')
        return (0 until (labels.size - 1).coerceAtLeast(1)).map { labels.drop(it).joinToString(".") }
    }

    /** Cache key: SHA-256 of the link, so the phone never stores links in plain text. */
    fun linkHash(url: String): String =
        MessageDigest.getInstance("SHA-256").digest(url.trim().toByteArray()).joinToString("") { "%02x".format(it) }

    /** How long a verdict stays cached on the phone (mirrors the server). */
    fun ttlMillis(verdict: String): Long = when (verdict) {
        "safe" -> 24 * HOUR
        "suspicious" -> 6 * HOUR
        else -> 21 * 24 * HOUR
    }

    private const val HOUR = 3_600_000L
}
