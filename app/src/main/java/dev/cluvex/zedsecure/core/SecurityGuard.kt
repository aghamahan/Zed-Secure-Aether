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
    /** SHA-256 of the current release signing certificate (3.4.47+). */
    const val EXPECTED_CERT_SHA256 =
        "12e2ae4d3afc7cb4db753305a1b459fe13424170be5c45f508551f164d79d925"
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
        val suPresent = suPaths.any { File(it).exists() }
        val rootArtifactPresent = rootArtifacts.any { File(it).exists() }
        val testKeys = Build.TAGS?.contains("test-keys") == true
        val nativeRoot = RustBrain.nativeRootCheck()
        var rooted = false
        if (suPresent) { rooted = true; reasons += "su binary present" }
        if (rootArtifactPresent) { rooted = true; reasons += "root framework artifact present" }
        if (testKeys) { rooted = true; reasons += "test-keys build" }
        if (nativeRoot) { rooted = true; reasons += "native root check" }

        var tampered = false
        val cert = signingCertSha256(context)
        if (cert == null) {
            tampered = true; reasons += "signing certificate unavailable"
        } else if (!cert.equals(EXPECTED_CERT_SHA256, ignoreCase = true) &&
            !cert.equals(PLAY_CERT_SHA256, ignoreCase = true)) {
            tampered = true; reasons += "signing certificate mismatch"
        }
        val debuggable =
            context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0
        if (debuggable) {
            tampered = true; reasons += "debuggable build"
        }
        // Rust-first (3.4.57, op m15o_security_guard_report): the
        // Android probes stay in Kotlin; only their flags and the
        // public signing-certificate hash cross the wire. The
        // merge is AND on sensitiveFeaturesAllowed only: a
        // well-formed, internally consistent Rust report saying
        // sensitive features are not allowed makes the report
        // unsafe even if Kotlin saw nothing, while Rust can
        // never clear a Kotlin rooted/tampered finding.
        // Null/malformed/inconsistent wire falls back to the
        // Kotlin report unchanged.
        val rustSensitiveAllowed = RustGate36.fields(
            "m15o_security_guard_report",
            "suPresent=${RustGate36.flag(suPresent)}\n" +
                "rootArtifactPresent=${RustGate36.flag(rootArtifactPresent)}\n" +
                "testKeys=${RustGate36.flag(testKeys)}\n" +
                "nativeRoot=${RustGate36.flag(nativeRoot)}\n" +
                "certSha256=${cert.orEmpty()}\n" +
                "debuggable=${RustGate36.flag(debuggable)}",
        )?.let { f ->
            val rustRooted = f["rooted"]
            val rustTampered = f["tampered"]
            val rustUnsafe = f["unsafe"]
            val rustSensitive = f["sensitiveFeaturesAllowed"]
            if (f.keys != setOf(
                    "rooted", "tampered", "unsafe",
                    "sensitiveFeaturesAllowed", "reasons",
                ) ||
                rustRooted !in setOf("0", "1") ||
                rustTampered !in setOf("0", "1") ||
                rustUnsafe !in setOf("0", "1") ||
                rustSensitive !in setOf("0", "1") ||
                (rustUnsafe == "1") != (rustRooted == "1" || rustTampered == "1") ||
                (rustSensitive == "1") == (rustUnsafe == "1")
            ) {
                null
            } else {
                rustSensitive == "1"
            }
        }
        if (rustSensitiveAllowed == false && !rooted && !tampered) {
            tampered = true
            reasons += "native security guard report"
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

    fun requireSensitive(context: Context, action: String) {
        val report = check(context)
        if (report.unsafe) throw IllegalStateException("sensitive action blocked on unsafe device: $action")
    }
}
