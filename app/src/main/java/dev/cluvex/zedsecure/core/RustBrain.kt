package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.domain.config.AetherProfile
import java.io.File

/**
 * Bridge to the Rust core logic in rust/zedbrain (libzedbrain.so):
 * Aether profile validation and AETHER_* environment construction.
 * Returns null if the native library is unavailable so callers can
 * fall back to the equivalent Kotlin builder.
 */
object RustBrain {
    private val loaded: Boolean = runCatching {
        System.loadLibrary("zedbrain")
        true
    }.getOrDefault(false)

    @JvmStatic
    private external fun buildAetherEnv(input: String): String?

    @JvmStatic
    private external fun nativeRootCheckImpl(): Boolean

    /** Native root check (Rust); false if the library is absent. */
    fun nativeRootCheck(): Boolean =
        loaded && runCatching { nativeRootCheckImpl() }.getOrDefault(false)

    fun brainCall(op: String, input: String): String? =
        dev.cluvex.zedsecure.platform.rustBrainCall(op, input)

    fun aetherEnvironment(
        profile: AetherProfile,
        workDir: File,
        socksPort: Int,
        httpPort: Int,
        upstreamSocksPort: Int?,
        handshakeSocksPort: Int? = null,
    ): Map<String, String>? {
        if (!loaded) return null
        val input = buildString {
            appendLine("workDir=${workDir.absolutePath}")
            appendLine("socksPort=$socksPort")
            appendLine("httpPort=$httpPort")
            appendLine("protocol=${profile.protocol}")
            appendLine("protocolExplicit=${if (profile.protocolExplicit) 1 else 0}")
            appendLine("transport=${profile.transport}")
            appendLine("scanMode=${profile.scanMode}")
            appendLine("noize=${profile.noize}")
            appendLine("ipVersion=${profile.ipVersion}")
            appendLine("perfProfile=${profile.perfProfile}")
            appendLine("logLevel=${profile.logLevel}")
            appendLine("fragment=${if (profile.fragment) 1 else 0}")
            appendLine("utlsProfile=${profile.utlsProfile}")
            appendLine("ech=${if (profile.ech) 1 else 0}")
            appendLine("quickReconnect=${if (profile.quickReconnect) 1 else 0}")
            appendLine("endpoint=${profile.endpoint.trim()}")
            appendLine("wiwOuterPeer=${profile.wiwOuterPeer.trim()}")
            appendLine("wiwInnerPeer=${profile.wiwInnerPeer.trim()}")
            appendLine("routeBlock=${profile.routeBlock.trim()}")
            appendLine("routeDirect=${profile.routeDirect.trim()}")
            appendLine("team=${profile.team.trim()}")
            appendLine("accessToken=${profile.accessToken.trim()}")
            appendLine("accessClientId=${profile.accessClientId.trim()}")
            appendLine("accessClientSecret=${profile.accessClientSecret.trim()}")
            appendLine("gatewayProxy=${if (profile.gatewayProxy) 1 else 0}")
            appendLine("exitCountry=${profile.exitCountry.trim()}")
            handshakeSocksPort?.let { appendLine("handshakeSocksPort=$it") }
            upstreamSocksPort?.let { appendLine("upstreamSocksPort=$it") }
        }
        val output = runCatching { buildAetherEnv(input) }.getOrNull() ?: return null
        if (output.isBlank()) return null
        return output.lineSequence()
            .mapNotNull { line ->
                val idx = line.indexOf('=')
                if (idx <= 0) null else line.substring(0, idx) to line.substring(idx + 1)
            }
            .toMap()
            .takeIf { it.containsKey("AETHER_SOCKS") }
    }
}
