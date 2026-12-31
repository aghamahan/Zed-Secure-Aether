package dev.cluvex.zedsecure.core

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import dev.cluvex.zedsecure.domain.model.AppSettings
import hev.htproxy.FlowCheck
import java.net.InetAddress
import java.net.InetSocketAddress

class FlowGuard private constructor(
    private val connectivity: ConnectivityManager,
    private val allowed: Set<Int>?,
    private val denied: Set<Int>,
) : FlowCheck {
    private val self = appId(Process.myUid())

    override fun allow(
        protocol: Int,
        source: ByteArray,
        sourcePort: Int,
        destination: ByteArray,
        destinationPort: Int,
    ): Boolean = allowsUid(ownerOf(protocol, source, sourcePort, destination, destinationPort))

    fun allowsUid(uid: Int): Boolean {
        if (uid == Process.INVALID_UID) return false
        if (uid in SYSTEM_RESOLVERS) return true
        val app = appId(uid)
        if (app == self) return true
        return allowed?.contains(app) ?: (app !in denied)
    }

    private fun ownerOf(protocol: Int, source: ByteArray, sourcePort: Int, destination: ByteArray, destinationPort: Int): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return Process.INVALID_UID
        return runCatching {
            connectivity.getConnectionOwnerUid(
                protocol,
                InetSocketAddress(InetAddress.getByAddress(source), sourcePort),
                InetSocketAddress(InetAddress.getByAddress(destination), destinationPort),
            )
        }.getOrDefault(Process.INVALID_UID)
    }

    companion object {
        private const val PER_USER_RANGE = 100_000

        private val SDK_SANDBOX = 20_000..29_999

        private const val SDK_SANDBOX_OFFSET = 10_000

        private val SYSTEM_RESOLVERS = setOf(0, 1051)

        fun appId(uid: Int): Int {
            val app = uid % PER_USER_RANGE
            return if (app in SDK_SANDBOX) app - SDK_SANDBOX_OFFSET else app
        }

        fun forApps(context: Context, settings: AppSettings): FlowGuard? {
            val guard = if (!settings.perAppProxyEnabled || settings.perAppPackages.isEmpty()) {
                null
            } else if (settings.perAppBypassMode) {
                denying(context, settings.perAppPackages)
            } else {
                allowing(context, settings.perAppPackages)
            }
            // Rust-first (3.4.57, op m15o_flow_guard): construction
            // time only, never in the allowsUid hot path. Flags and
            // counts only; package names never cross the wire and
            // the uid probe is synthetic (invalid uid, synthetic
            // self), so uidAllowed must be 0 exactly when a guard
            // is present. The reply is used only on exact equality
            // with the Kotlin guardPresent/mode/forceHevTun (a
            // present guard forces hev in the service, since zeptun
            // cannot check app ownership); null/malformed/
            // disagreeing wire falls back to the Kotlin guard
            // above unchanged.
            val resolvedAppCount = if (
                settings.perAppProxyEnabled && settings.perAppPackages.isNotEmpty()
            ) {
                (appIds(context, settings.perAppPackages) - appId(Process.myUid())).size
            } else {
                0
            }
            val guardPresent = guard != null
            RustGate36.exact(
                "m15o_flow_guard",
                "perAppProxyEnabled=${RustGate36.flag(settings.perAppProxyEnabled)}\n" +
                    "perAppPackageCount=${settings.perAppPackages.size}\n" +
                    "perAppBypassMode=${RustGate36.flag(settings.perAppBypassMode)}\n" +
                    "resolvedAppCount=$resolvedAppCount\n" +
                    "sdk=${Build.VERSION.SDK_INT}\n" +
                    "uid=-1\nselfUid=10000\nuidInAllowed=0\nuidInDenied=0",
                mapOf(
                    "guardPresent" to if (guardPresent) "1" else "0",
                    "mode" to if (settings.perAppBypassMode) "denying" else "allowing",
                    "uidAllowed" to if (guardPresent) "0" else "1",
                    "forceHevTun" to if (guardPresent) "1" else "0",
                ),
            )
            return guard
        }

        fun allowing(context: Context, packages: Collection<String>): FlowGuard? {
            val connectivity = connectivity(context) ?: return null
            val apps = appIds(context, packages) - appId(Process.myUid())
            if (apps.isEmpty()) return null
            return FlowGuard(connectivity, apps, emptySet())
        }

        fun denying(context: Context, packages: Collection<String>): FlowGuard? {
            val connectivity = connectivity(context) ?: return null
            val apps = appIds(context, packages) - appId(Process.myUid())
            if (apps.isEmpty()) return null
            return FlowGuard(connectivity, null, apps)
        }

        private fun connectivity(context: Context): ConnectivityManager? {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
            return context.getSystemService(ConnectivityManager::class.java)
        }

        private fun appIds(context: Context, packages: Collection<String>): Set<Int> =
            packages.mapNotNullTo(HashSet()) { pkg ->
                runCatching { appId(context.packageManager.getPackageUid(pkg, 0)) }.getOrNull()
            }
    }
}
