package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.serialization.Serializable

/**
 * Settings for the Aether core (Aether, AGPL-3.0): a Rust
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
    /**
     * True only when the user picked the protocol themselves in
     * the sheet (3.4.17). A default masque profile that only
     * chose an exit country may use the core gool+nat64 exit
     * method; an explicitly chosen masque is never silently
     * overridden. Old saved profiles decode as not explicit.
     */
    val protocolExplicit: Boolean = false,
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
    /**
     * Exit-country policy for the core (AETHER_EXIT_LOC): "" = any
     * country, no lock (default, as before 3.4.2: an empty/normal
     * Aether config connects directly, with no Psiphon handshake
     * helper), "!IR" = any country except Iran (explicit opt-in
     * only; it steers the handshake through Psiphon and the core
     * rejects an Iranian exit), a two-letter code such
     * as "DE" = only that country. Enforced by the core through the
     * finished tunnel; with MASQUE/HTTP3 the app first handshakes
     * through Psiphon abroad so Cloudflare hands out that exit.
     * Stored profiles keep their saved value.
     */
    val exitCountry: String = EXIT_ANY,
    /**
     * Preferred US state code (e.g. "CA") when exitCountry is "US";
     * blank = any state. Best effort only: Psiphon and exit-loc know
     * countries, not states, so the app checks the Cloudflare colo of
     * the finished tunnel and retries a bounded number of times.
     */
    val usState: String = "",
    /**
     * 3.4.18 strict state opt-in: only the wanted US state is
     * accepted; another US colo retries bounded times then fails
     * closed. Default false = state is a preference and a healthy
     * US exit in another state is kept and shown as-is.
     */
    val usStateStrict: Boolean = false,
    val wiwOuterPeer: String = "",
    val wiwInnerPeer: String = "",
    val fragment: Boolean = true,
    /**
     * Fragment profile (historical name utlsProfile): firefox
     * (default), chrome, or random per connection. This does NOT
     * change the ClientHello fingerprint: MASQUE/API use the
     * core's BoringSSL Chrome fingerprint with GREASE and
     * extension permutation; WireGuard has no TLS at all. The
     * profile only selects fragment size/delay. See
     * CHANGELOG_SECURITY.md 3.4.1 audit table.
     */
    val utlsProfile: String = UTLS_FIREFOX,
    /**
     * ECH for the MASQUE handshake. Opt-in: the core is fail-closed
     * when it cannot fetch an ECH key, so on a network that blocks the
     * lookup this would stop the connection entirely.
     */
    val ech: Boolean = false,
    /**
     * Pin the MASQUE gateway certificate (AETHER_TLS_VERIFY). Always
     * on and enforced in RustBrain/AetherController; kept in the
     * profile only so old saved profiles still decode. A rotated
     * Cloudflare key is fixed by a core update with the new pin.
     */
    val tlsVerify: Boolean = true,
    /** low | medium | high; low by default so the phone stays cool. */
    val perfProfile: String = PERF_LOW,
    val quickReconnect: Boolean = true,
    val routeBlock: String = "",
    val routeDirect: String = "",
    /** Zero Trust team name; blank = consumer WARP. */
    val team: String = "",
    val accessToken: String = "",
    val accessClientId: String = "",
    val accessClientSecret: String = "",
    val gatewayProxy: Boolean = false,
    val logLevel: String = "warn",
) {
    companion object {
        const val EXIT_ANY_NOT_IR = "!IR"
        const val EXIT_ANY = ""

        const val PROTOCOL_MASQUE = "masque"
        const val PROTOCOL_WG = "wg"
        const val PROTOCOL_GOOL = "gool"
        val PROTOCOLS = listOf(PROTOCOL_MASQUE, PROTOCOL_WG, PROTOCOL_GOOL)

        const val UTLS_FIREFOX = "firefox"
        const val UTLS_CHROME = "chrome"
        const val UTLS_RANDOM = "random"
        val UTLS_PROFILES = listOf(UTLS_FIREFOX, UTLS_CHROME, UTLS_RANDOM)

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

        /**
         * 3.4.11: profiles created while "!IR" was the default
         * (3.4.2-3.4.10) carry that lock even though the user only
         * made an empty/normal config and never chose an exit
         * country. Such a profile (no endpoint, no Zero Trust team,
         * no US state) is migrated back to no lock once; choosing
         * "!IR" explicitly afterwards is kept.
         */
        fun isEmptyConfigWithDefaultExit(profile: AetherProfile): Boolean {
            val kotlin = profile.exitCountry.trim().uppercase() == EXIT_ANY_NOT_IR &&
                profile.endpoint.isBlank() &&
                profile.team.isBlank() &&
                profile.usState.isBlank()
            // Rust-first (3.4.56, op aether_profile_decision):
            // policy strings and blank-ness flags only; the team,
            // endpoint and US-state values never cross the wire.
            // Rust is used only on exact equality with Kotlin;
            // null/malformed wire falls back to Kotlin unchanged.
            val rust = aetherDecision(profile)?.get("isEmptyConfigWithDefaultExit")
                ?.let { if (it == "1") true else if (it == "0") false else null }
            return if (rust != null && rust == kotlin) rust else kotlin
        }

        /**
         * Countries with a public NAT64 the Aether core knows
         * (core help, v2.5.0: "--nat64 ... goes through a public
         * NAT64 in NL, GB, FI or US, whichever --exit-loc
         * accepts"). With gool over MASQUE the core registers its
         * WireGuard identity from inside WARP through that NAT64,
         * so the exit lands in the NAT64 country -- the upstream
         * method `aether --gool --nat64 US`, no helper tunnel.
         */
        val NAT64_EXIT_COUNTRIES = setOf("US", "NL", "GB", "FI")

        /**
         * The NAT64 country for the core-native gool exit, or null
         * when this profile must not use it: empty/any exit stays
         * a plain direct MASQUE connect, "!IR" and other countries
         * keep handshake steering, WireGuard and Zero Trust keep
         * their own paths. Caller must also require no upstream
         * carrier (the core rejects the combination).
         */
        fun goolNat64Country(profile: AetherProfile): String? {
            val kotlin = goolNat64CountryKotlin(profile)
            // Rust-first (3.4.56, op aether_profile_decision):
            // exact equality with Kotlin only; null/malformed
            // wire falls back to the Kotlin decision unchanged.
            val fields = aetherDecision(profile)
            val rust = fields?.get("goolNat64Country")
                ?.takeIf { it.isEmpty() || it in NAT64_EXIT_COUNTRIES }
                ?.ifEmpty { null }
            return if (fields != null && rust == kotlin) rust else kotlin
        }

        private fun goolNat64CountryKotlin(profile: AetherProfile): String? {
            if (profile.team.isNotBlank()) return null
            // 3.4.25: explicit MASQUE is the carrier gool runs
            // over, not a reason to gate a NAT64 exit behind a
            // helper. 3.4.17 connected US/NL/GB/FI directly;
            // protocolExplicit (set when the user merely saved
            // the sheet) silently broke that and forced Geph/
            // Psiphon steering. Foreign NAT64 exit wins.
            if (profile.protocol != PROTOCOL_MASQUE &&
                profile.protocol != PROTOCOL_GOOL
            ) return null
            return profile.exitCountry.trim().uppercase()
                .takeIf { it in NAT64_EXIT_COUNTRIES }
        }

        /** 3.4.25: "!IR" native country, tried FIRST. NL is a
         * NAT64 country, so gool+nat64 NL is stricter than
         * "!IR" and needs no helper tunnel at all. Null only
         * for WireGuard / Zero Trust own paths. */
        const val NOT_IR_NAT64_COUNTRY = "NL"
        fun notIrNat64Country(profile: AetherProfile): String? {
            val kotlin =
                if (profile.exitCountry.trim().uppercase() == EXIT_ANY_NOT_IR)
                    goolNat64CountryKotlin(
                        profile.copy(exitCountry = NOT_IR_NAT64_COUNTRY),
                    )
                else null
            // Rust-first (3.4.56, op aether_profile_decision):
            // exact equality with Kotlin only; null/malformed
            // wire falls back to the Kotlin decision unchanged.
            val fields = aetherDecision(profile)
            val rust = fields?.get("notIrNat64Country")
                ?.takeIf { it.isEmpty() || it == NOT_IR_NAT64_COUNTRY }
                ?.ifEmpty { null }
            return if (fields != null && rust == kotlin) rust else kotlin
        }

        /** True when the Psiphon handshake helper can steer the exit. */
        fun handshakeSteerable(protocol: String, transport: String): Boolean {
            val kotlin = protocol != PROTOCOL_WG && transport != TRANSPORT_H2
            // Rust-first (3.4.56, op aether_profile_decision):
            // exact equality with Kotlin only, so a Rust skew can
            // neither force steering nor skip it; null/malformed
            // wire falls back to the Kotlin decision unchanged.
            val rust = aetherDecision(
                AetherProfile(protocol = protocol, transport = transport),
            )?.get("handshakeSteerable")
                ?.let { if (it == "1") true else if (it == "0") false else null }
            return if (rust != null && rust == kotlin) rust else kotlin
        }

        /** Readiness probe budget for a scan mode, mirroring Oblivion. */
        fun probeBudgetMs(scanMode: String): Long {
            val kotlin = when (scanMode) {
                SCAN_TURBO -> 45_000L
                SCAN_THOROUGH -> 180_000L
                SCAN_STEALTH -> 240_000L
                SCAN_IRONCLAD -> 300_000L
                else -> 120_000L
            } + 60_000L
            // Rust-first (3.4.56, op aether_profile_decision):
            // exact equality with Kotlin only; null/malformed
            // wire falls back to the Kotlin budget unchanged.
            val rust = aetherDecision(AetherProfile(scanMode = scanMode))
                ?.get("probeBudgetMs")?.toLongOrNull()
            return if (rust != null && rust == kotlin) rust else kotlin
        }

        /**
         * Rust-first (3.4.56, op aether_profile_decision) wire:
         * exit/protocol/transport/scan-mode policy strings plus
         * blank-ness flags. Team, endpoint, US-state and every
         * access-token value stay in Kotlin and never cross.
         * Strict parse: duplicate keys, a missing field or any
         * extra field is malformed and returns null (fallback).
         */
        private fun aetherDecision(profile: AetherProfile): Map<String, String>? {
            val wire = listOf(
                profile.exitCountry, profile.protocol,
                profile.transport, profile.scanMode,
            )
            if (wire.any { value -> value.any { it == '\n' || it == '\r' } }) {
                return null
            }
            val out = rustBrainCall(
                "aether_profile_decision",
                buildString {
                    appendLine("exitCountry=${profile.exitCountry}")
                    appendLine("protocol=${profile.protocol}")
                    appendLine("transport=${profile.transport}")
                    appendLine("scanMode=${profile.scanMode}")
                    appendLine("teamBlank=${if (profile.team.isBlank()) 1 else 0}")
                    appendLine("endpointBlank=${if (profile.endpoint.isBlank()) 1 else 0}")
                    appendLine("usStateBlank=${if (profile.usState.isBlank()) 1 else 0}")
                    appendLine("usStateStrict=${if (profile.usStateStrict) 1 else 0}")
                },
            ) ?: return null
            val fields = mutableMapOf<String, String>()
            for (line in out.split('\n')) {
                if (line.isEmpty()) continue
                val i = line.indexOf('=')
                if (i <= 0 ||
                    fields.put(line.substring(0, i), line.substring(i + 1)) != null
                ) {
                    return null
                }
            }
            val expected = setOf(
                "goolNat64Country", "notIrNat64Country",
                "handshakeSteerable", "probeBudgetMs",
                "isEmptyConfigWithDefaultExit", "exitLocEnv",
                "exitPolicyLabel",
            )
            return fields.takeIf { it.keys == expected }
        }
    }
}
