package dev.cluvex.zedsecure.core

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.security.MessageDigest

/**
 * Root / tamper enforcement (3.4.0). A rooted or tampered device
 * is an unsafe state: sensitive features (LAN sharing, key
 * saving, diagnostic logs) are disabled and connecting requires
 * explicit acknowledgement. Checks run in Kotlin and again in
 * native Rust (libzedbrain) so hooking one layer is not enough.
 * Play Integrity is not available to a sideloaded build and is
 * not claimed; see SECURITY.md.
 */
object SecurityGuard {
    /** SHA-256 of the release signing certificate (3.3.9/3.4.0). */
    const val EXPECTED_CERT_SHA256 =
        "8811363b29975bd3ddb4591e2428d4c422d2c225db2a1798974337409ca2b94d"
    // Play distribution certificate (UpdateChecker.PlayStore); a Play-signed
    // build must not read as tampered forever.
    const val PLAY_CERT_SHA256 =
        "4a54234609158a2cbb07b30f024751c236dbcf55242aed7b0fd1cd3a7d0d98ec"

    data class Report(
        val rooted: Boolean,
        val tampered: Boolean,
        val reasons: List<String>,
    ) {
        val unsafe: Boolean get() = rooted || tampered
    }

    private val suPaths = listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
        "/data/local/xbin/su", "/data/local/bin/su", "/system/sd/xbin/su",
        "/system/bin/failsafe/su", "/data/local/su", "/magisk/.core/bin/su",
    )
    private val rootArtifacts = listOf(
        "/data/adb/magisk", "/data/adb/modules", "/sbin/.magisk",
        "/system/app/Superuser.apk", "/system/app/SuperSU.apk",
        "/data/data/com.topjohnwu.magisk", "/data/data/eu.chainfire.supersu",
    )

    fun check(context: Context): Report {
        val reasons = mutableListOf<String>()
        var rooted = false
        if (suPaths.any { File(it).exists() }) { rooted = true; reasons += "su binary present" }
        if (rootArtifacts.any { File(it).exists() }) { rooted = true; reasons += "root framework artifact present" }
        if (Build.TAGS?.contains("test-keys") == true) { rooted = true; reasons += "test-keys build" }
        if (RustBrain.nativeRootCheck()) { rooted = true; reasons += "native root check" }

        var tampered = false
        val cert = signingCertSha256(context)
        if (cert == null) {
            tampered = true; reasons += "signing certificate unavailable"
        } else if (!cert.equals(EXPECTED_CERT_SHA256, ignoreCase = true) &&
            !cert.equals(PLAY_CERT_SHA256, ignoreCase = true)) {
            tampered = true; reasons += "signing certificate mismatch"
        }
        if (context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0) {
            tampered = true; reasons += "debuggable build"
        }
        return Report(rooted, tampered, reasons)
    }

    fun signingCertSha256(context: Context): String? = runCatching {
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            context.packageManager.getPackageInfo(
                context.packageName, PackageManager.GET_SIGNING_CERTIFICATES,
            ).signingInfo?.apkContentsSigners?.firstOrNull()
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(
                context.packageName, PackageManager.GET_SIGNATURES,
            ).signatures?.firstOrNull()
        } ?: return null
        MessageDigest.getInstance("SHA-256").digest(info.toByteArray())
            .joinToString("") { "%02x".format(it) }
    }.getOrNull()

    /** Sensitive features are off on an unsafe device. */
    fun sensitiveFeaturesAllowed(context: Context): Boolean = !check(context).unsafe
}
