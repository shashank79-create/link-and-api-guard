package com.linkapkguard

import com.linkapkguard.apk.ApkReport
import com.linkapkguard.apk.ApkVerdict
import com.linkapkguard.apk.toHex
import com.linkapkguard.api.Verdict
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkReportTest {
    private val report = ApkReport(
        sha256 = "ab".repeat(32),
        packageName = "com.echallan.pay",
        label = "RTO e-Challan",
        versionName = null,
        fileSize = 1234,
        permissions = listOf("android.permission.READ_SMS"),
        hasAccessibilityService = true,
        hasNotificationListener = false,
        hasDeviceAdmin = false,
        certSha256 = listOf("cd".repeat(32)),
        certSubjects = listOf("CN=Android Debug"),
        installedCertSha256 = null,
    )

    @Test fun jsonMatchesBackendFieldNames() {
        val j = report.toJson()
        assertEquals("com.echallan.pay", j.getString("package_name"))
        assertTrue(j.getBoolean("has_accessibility_service"))
        assertEquals("android.permission.READ_SMS", j.getJSONArray("permissions").getString(0))
        assertTrue(j.isNull("installed_cert_sha256") && j.isNull("version_name"))
        assertFalse(j.has("file"))  // the APK itself is never sent
    }

    @Test fun parsesVerdict() {
        val v = ApkVerdict.parse(JSONObject("""
            {"verdict":"dangerous","score":100,"reasons":["Can read your SMS and control your screen"],
             "can_do":["Read your SMS messages, including bank OTPs"],
             "virustotal":{"found":true,"malicious":12,"suspicious":0,"harmless":0,"undetected":58,"threat_label":null,"engines":70},
             "checks_unavailable":[],"sha256":"ab"}"""))
        assertEquals(Verdict.DANGEROUS, v.verdict)
        assertEquals(12, v.vtMalicious)
        assertEquals(70, v.vtEngines)
        assertEquals(1, v.canDo.size)
    }

    @Test fun parsesVerdictWithoutVirusTotal() {
        val v = ApkVerdict.parse(JSONObject("""{"verdict":"safe","score":0,"reasons":[],"can_do":[],"virustotal":null,"checks_unavailable":["virustotal"]}"""))
        assertEquals(null, v.vtFound)
        assertEquals(listOf("virustotal"), v.checksUnavailable)
    }

    @Test fun hex() = assertEquals("00ff10", byteArrayOf(0, -1, 16).toHex())
}
