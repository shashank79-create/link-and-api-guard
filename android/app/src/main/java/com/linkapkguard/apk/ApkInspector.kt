package com.linkapkguard.apk

import android.Manifest
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.net.Uri
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

class ApkScanException(message: String) : Exception(message)

/**
 * Reads an APK with Android's own package parser. This is static reading of the
 * manifest and signature: no code from the APK is loaded or run. The temporary
 * copy is deleted straight after.
 */
object ApkInspector {

    private const val MAX_BYTES = 300L * 1024 * 1024

    suspend fun inspect(context: Context, uri: Uri): ApkReport = withContext(Dispatchers.IO) {
        val tmp = File.createTempFile("scan", ".apk", context.cacheDir)
        try {
            val (sha256, size) = copyAndHash(context, uri, tmp)
            val pm = context.packageManager
            val info = archiveInfo(pm, tmp.path) ?: throw ApkScanException("This is not a valid Android app (APK) file.")
            info.applicationInfo?.let { it.sourceDir = tmp.path; it.publicSourceDir = tmp.path }

            val certs = signatures(info)
            ApkReport(
                sha256 = sha256,
                packageName = info.packageName,
                label = info.applicationInfo?.loadLabel(pm)?.toString().orEmpty(),
                versionName = info.versionName,
                fileSize = size,
                permissions = info.requestedPermissions?.toList().orEmpty(),
                hasAccessibilityService = info.services.orEmpty().any { it.permission == Manifest.permission.BIND_ACCESSIBILITY_SERVICE },
                hasNotificationListener = info.services.orEmpty().any { it.permission == Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE },
                hasDeviceAdmin = info.receivers.orEmpty().any { it.permission == Manifest.permission.BIND_DEVICE_ADMIN },
                certSha256 = certs.map { sha256Hex(it.toByteArray()) },
                certSubjects = certs.mapNotNull { subjectOf(it) },
                installedCertSha256 = installedCerts(pm, info.packageName),
            )
        } finally {
            tmp.delete()
        }
    }

    private fun copyAndHash(context: Context, uri: Uri, dest: File): Pair<String, Long> {
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        val input = try {
            context.contentResolver.openInputStream(uri)
        } catch (e: Exception) {
            null
        } ?: throw ApkScanException("Can't open this file.")
        input.use { inp ->
            dest.outputStream().use { out ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = inp.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > MAX_BYTES) throw ApkScanException("This file is too large to scan.")
                    digest.update(buf, 0, n)
                    out.write(buf, 0, n)
                }
            }
        }
        if (total == 0L) throw ApkScanException("The file is empty.")
        return digest.digest().toHex() to total
    }

    @Suppress("DEPRECATION")
    private fun archiveInfo(pm: PackageManager, path: String): PackageInfo? {
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or
            (if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES)
        return if (Build.VERSION.SDK_INT >= 33) {
            pm.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getPackageArchiveInfo(path, flags)
        }
    }

    @Suppress("DEPRECATION")
    private fun signatures(info: PackageInfo): List<Signature> {
        if (Build.VERSION.SDK_INT >= 28) {
            val s = info.signingInfo ?: return info.signatures?.toList().orEmpty()
            return (if (s.hasMultipleSigners()) s.apkContentsSigners else s.signingCertificateHistory)?.toList().orEmpty()
        }
        return info.signatures?.toList().orEmpty()
    }

    /** Signing certs of an installed app with this package name (only visible for packages in <queries>). */
    @Suppress("DEPRECATION")
    private fun installedCerts(pm: PackageManager, packageName: String): List<String>? = try {
        val flags = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        val info = if (Build.VERSION.SDK_INT >= 33) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getPackageInfo(packageName, flags)
        }
        signatures(info).map { sha256Hex(it.toByteArray()) }
    } catch (e: PackageManager.NameNotFoundException) {
        null
    }

    private fun subjectOf(sig: Signature): String? = try {
        val cert = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(sig.toByteArray())) as X509Certificate
        cert.subjectX500Principal.name
    } catch (e: Exception) {
        null
    }

    fun sha256Hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()
}
