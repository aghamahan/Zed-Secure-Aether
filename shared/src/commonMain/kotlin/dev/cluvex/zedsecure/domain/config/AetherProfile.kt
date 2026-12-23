package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.Serializable

/**
 * Settings for the Aether core (CluvexStudio/Aether, AGPL-3.0): a Rust
 * userspace WARP core speaking MASQUE over HTTP/3 and HTTP/2 plus
 * WireGuard, including WARP-in-WARP ("gool"), endpoint scanning,
 * obfuscation ("noize"), fragmentation, ECH and Cloudflare Zero Trust.
 * Integrated from Oblivion v8's feature set; the core binary itself is
 * the upstream Aether release, run as a separate process that exposes a
 * local SOCKS5 proxy (see AetherController on Android).
 */
@Serializable
data class AetherProfile(
    /** masque | wg | gool */
    val protocol: String = PROTOCOL_MASQUE,
    /** h3 | h2 (MASQUE carrier) */
    val transport: String = TRANSPORT_H3,
    /** turbo | balanced | thorough | stealth | ironclad */
    val scanMode: String = SCAN_BALANCED,
    /** off | light | balanced | aggressive */
    val noize: String = NOIZE_BALANCED,
    /** v4 | v6 | dual */
    val ipVersion: String = IP_DUAL,
    /** Pinned endpoint "ip:port"; blank = scan. */
    val endpoint: String = "",
    val wiwOuterPeer: String = "",
    val wiwInnerPeer: String = "",
    val fragment: Boolean = false,
    val ech: Boolean = true,
    /** low | medium | high */
    val perfProfile: String = PERF_MEDIUM,
    val quickReconnect: Boolean = true,
    val routeBlock: String = "",
    val routeDirect: String = "",
    /** Zero Trust team name; blank = consumer WARP. */
    val team: String = "",
    val accessToken: String = "",
    val accessClientId: String = "",
    val accessClientSecret: String = "",
    val gatewayProxy: Boolean = false,
    val logLevel: String = "info",
) {
    companion object {
        const val PROTOCOL_MASQUE = "masque"
        const val PROTOCOL_WG = "wg"
        const val PROTOCOL_GOOL = "gool"
        val PROTOCOLS = listOf(PROTOCOL_MASQUE, PROTOCOL_WG, PROTOCOL_GOOL)

        const val TRANSPORT_H3 = "h3"
        const val TRANSPORT_H2 = "h2"

        const val SCAN_TURBO = "turbo"
        const val SCAN_BALANCED = "balanced"
        const val SCAN_THOROUGH = "thorough"
        const val SCAN_STEALTH = "stealth"
        const val SCAN_IRONCLAD = "ironclad"
        val SCAN_MODES = listOf(SCAN_TURBO, SCAN_BALANCED, SCAN_THOROUGH, SCAN_STEALTH, SCAN_IRONCLAD)

        const val NOIZE_OFF = "off"
        const val NOIZE_LIGHT = "light"
        const val NOIZE_BALANCED = "balanced"
        const val NOIZE_AGGRESSIVE = "aggressive"
        val NOIZE_PROFILES = listOf(NOIZE_OFF, NOIZE_LIGHT, NOIZE_BALANCED, NOIZE_AGGRESSIVE)

        const val IP_V4 = "v4"
        const val IP_V6 = "v6"
        const val IP_DUAL = "dual"

        const val PERF_LOW = "low"
        const val PERF_MEDIUM = "medium"
        const val PERF_HIGH = "high"

        /** Readiness probe budget for a scan mode, mirroring Oblivion. */
        fun probeBudgetMs(scanMode: String): Long = when (scanMode) {
            SCAN_TURBO -> 45_000L
            SCAN_THOROUGH -> 180_000L
            SCAN_STEALTH -> 240_000L
            SCAN_IRONCLAD -> 300_000L
            else -> 120_000L
        } + 60_000L
    }
}
