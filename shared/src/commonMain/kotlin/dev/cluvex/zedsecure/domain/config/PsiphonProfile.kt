package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray

@Serializable
data class PsiphonProfile(

    val country: String = "",

    val mode: String = PsiphonConfigBuilder.MODE_AUTO,

    val cdnIps: String = "",

    val cdnSni: String = "",
)

object PsiphonConfigBuilder {
    const val MODE_AUTO = "auto"
    const val MODE_CDN = "cdn"
    const val MODE_DIRECT = "direct"

    val MODES = listOf(MODE_AUTO, MODE_CDN, MODE_DIRECT)

    // 3.4.2 decision: FRONTED-MEEK-CDN-HTTP-OSSH and
    // FRONTED-MEEK-CDN-QUIC-OSSH have no outer-layer authentication
    // (they rely on inner SSH only), so they are OFF by default and
    // removed from every default protocol list. Only the
    // authenticated FRONTED-MEEK-CDN-OSSH remains.
    private val CDN_PROTOCOLS = listOf(
        "FRONTED-MEEK-CDN-OSSH",
    )

    private val NON_INPROXY_PROTOCOLS = listOf(
        "SSH", "OSSH", "TLS-OSSH",
        "UNFRONTED-MEEK-OSSH", "UNFRONTED-MEEK-HTTPS-OSSH", "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
        "QUIC-OSSH", "SHADOWSOCKS-OSSH",
        "FRONTED-MEEK-OSSH", "FRONTED-MEEK-HTTP-OSSH",
        "FRONTED-MEEK-QUIC-OSSH",
    )

    // 3.4.15: Aether handshake helper protocols. Device log
    // (exit US): helper connected via plain SSH in ~2s, then
    // "failed to activate: context deadline exceeded" ~14s later
    // and the tunnel died; the 40s deadline then launched Aether
    // directly, whose exit deterministically lands in IR and is
    // rejected by the explicit US policy. Plain SSH is the
    // easiest protocol to fingerprint/throttle (standalone log
    // also showed SSH tunnel with 0/0 bytes). The helper only
    // carries the Aether handshake, so it uses obfuscated /
    // fronted protocols only, never plain SSH.
    val HELPER_PROTOCOLS = listOf(
        "OSSH", "TLS-OSSH", "QUIC-OSSH",
        "UNFRONTED-MEEK-HTTPS-OSSH", "UNFRONTED-MEEK-OSSH",
        "SHADOWSOCKS-OSSH", "FRONTED-MEEK-OSSH",
        "FRONTED-MEEK-HTTP-OSSH", "FRONTED-MEEK-QUIC-OSSH",
    )

    private const val PROPAGATION_CHANNEL_ID = "FFFFFFFFFFFFFFFF"
    private const val SPONSOR_ID = "FFFFFFFFFFFFFFFF"

    private const val SERVER_LIST_URL =
        "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed"

    private const val SERVER_LIST_SIGNATURE_KEY =
        "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH" +
            "5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5" +
            "OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42Kcot" +
            "LFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6" +
            "/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7G" +
            "stZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1O" +
            "geF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8" +
            "u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz" +
            "31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xal" +
            "KxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="

    private const val SERVER_ENTRY_SIGNATURE_KEY =
        "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA="

    fun mode(raw: String): String = when (raw.trim()) {
        MODE_CDN -> MODE_CDN
        MODE_DIRECT -> MODE_DIRECT
        else -> MODE_AUTO
    }

    private fun protocolList(raw: String?): List<String> =
        raw.orEmpty().split(',').filter { it.isNotEmpty() }

    /**
     * Rust-first (op psiphon_protocol_selection): mode, egress
     * country and protocol names only -- CDN IPs/SNI endpoints,
     * the upstream proxy URL and its local-auth token never
     * cross. Strict parse; mode/tactics/fronting/egress/helper
     * constants and the upstream/lost derivations must match
     * Kotlin exactly, else null and the caller falls back to
     * the Kotlin list unchanged. The protocol list itself is
     * not required equal: callers intersect it with the Kotlin
     * (filtered) list, so Rust can only narrow, never widen,
     * the protocols that reach the core.
     */
    private fun rustProtocolSelection(
        rawMode: String,
        country: String,
        limitProtocols: List<String>?,
    ): Map<String, String>? {
        if (listOf(rawMode, country).any { value ->
                value.any { it == '\n' || it == '\r' }
            } ||
            limitProtocols.orEmpty().any { protocol ->
                protocol.any { it == '\n' || it == '\r' || it == ',' }
            }
        ) {
            return null
        }
        val out = rustBrainCall(
            "psiphon_protocol_selection",
            buildString {
                appendLine("mode=$rawMode")
                appendLine("country=$country")
                appendLine(
                    "hasLimitProtocols=" +
                        if (limitProtocols != null) 1 else 0,
                )
                appendLine(
                    "limitProtocols=" +
                        limitProtocols.orEmpty().joinToString(","),
                )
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
        val kotlinMode = mode(rawMode)
        val rustProtocols = protocolList(fields["protocols"])
        val rustUpstream = protocolList(fields["upstreamProtocols"])
        val modeList = if (kotlinMode == MODE_CDN) {
            CDN_PROTOCOLS
        } else {
            NON_INPROXY_PROTOCOLS
        }
        if (fields.keys != setOf(
                "mode", "protocols", "disableTactics", "cdnFronting",
                "upstreamProtocols", "upstreamOmitsLimit",
                "protocolsLostToUpstream", "protocolsLostByMode",
                "helperProtocols", "egressRegion", "helperMode",
                "helperWorkers", "helperTunnels",
            ) ||
            fields["mode"] != kotlinMode ||
            fields["disableTactics"] != "1" ||
            fields["cdnFronting"] != if (kotlinMode == MODE_CDN) {
                "1"
            } else {
                "0"
            } ||
            rustUpstream != rustProtocols.filterNot {
                it.contains("QUIC")
            } ||
            fields["upstreamOmitsLimit"] != if (rustUpstream.isEmpty()) {
                "1"
            } else {
                "0"
            } ||
            protocolList(fields["protocolsLostToUpstream"]) !=
            rustProtocols.filter { it.contains("QUIC") } ||
            protocolList(fields["protocolsLostByMode"]) !=
            modeList.filter { it.contains("QUIC") } ||
            protocolList(fields["helperProtocols"]) != HELPER_PROTOCOLS ||
            fields["egressRegion"] != country.trim().uppercase() ||
            fields["helperMode"] != MODE_DIRECT ||
            fields["helperWorkers"] != "8" ||
            fields["helperTunnels"] != "1"
        ) {
            return null
        }
        return fields
    }

    /**
     * Intersection of the Kotlin (filtered) list with a Rust
     * list, Kotlin order kept. An empty intersection against a
     * non-empty Kotlin list is a mismatch, not a licence to
     * omit/widen the limit: fall back to Kotlin unchanged.
     */
    private fun intersectProtocols(
        kotlin: List<String>,
        rust: List<String>?,
    ): List<String> {
        if (rust == null) return kotlin
        val intersection = kotlin.filter { it in rust }
        return if (intersection.isEmpty() && kotlin.isNotEmpty()) {
            kotlin
        } else {
            intersection
        }
    }

    @OptIn(ExperimentalEncodingApi::class)
    fun build(
        profile: PsiphonProfile,
        dataDirPath: String,
        socksPort: Int,
        httpPort: Int,
        connectionWorkerPoolSize: Int = 12,
        tunnelPoolSize: Int = 1,
        limitProtocols: List<String>? = null,
    ): String {
        // Kotlin selection first: explicit limit wins, CDN mode
        // gets the authenticated CDN list only, direct/auto the
        // non-inproxy list. Rust selection (above) can only
        // narrow it by intersection.
        val kotlinProtocols = limitProtocols
            ?: if (mode(profile.mode) == MODE_CDN) {
                CDN_PROTOCOLS
            } else {
                NON_INPROXY_PROTOCOLS
            }
        val selection = rustProtocolSelection(
            profile.mode, profile.country, limitProtocols,
        )
        val effectiveProtocols = intersectProtocols(
            kotlinProtocols,
            selection?.let { protocolList(it["protocols"]) },
        )
        rustBrainCall(
            "psiphon_config",
            buildString {
                appendLine("dataDir=$dataDirPath")
                appendLine("socksPort=$socksPort")
                appendLine("httpPort=$httpPort")
                appendLine("workers=$connectionWorkerPoolSize")
                appendLine("tunnels=$tunnelPoolSize")
                appendLine("country=${profile.country.trim()}")
                appendLine("mode=${mode(profile.mode)}")
                appendLine("cdnIps=${ipCandidates(profile.cdnIps).joinToString(" ")}")
                appendLine("cdnSni=${sniCandidates(profile.cdnSni).joinToString(" ")}")
                // The intersected list rides as the explicit
                // limit so the Rust config builder emits exactly
                // it; an empty effective list keeps the old
                // empty-limit line shape.
                if (effectiveProtocols.isNotEmpty()) {
                    appendLine(
                        "limitProtocols=" +
                            effectiveProtocols.joinToString(","),
                    )
                } else if (limitProtocols != null) {
                    appendLine("limitProtocols=")
                }
            },
        )?.takeIf { it.startsWith("{") }?.let { return it }
        val region = profile.country.trim().uppercase()
        val config = buildJsonObject {
            put("PropagationChannelId", PROPAGATION_CHANNEL_ID)
            put("SponsorId", SPONSOR_ID)
            put("ClientVersion", "1")
            put("DataRootDirectory", dataDirPath)
            put("LocalSocksProxyPort", socksPort)
            put("LocalHttpProxyPort", httpPort)
            put("EmitDiagnosticNotices", true)
            // Network parameters in notices carry IPs/device data into the log.
            put("EmitDiagnosticNetworkParameters", false)

            if (region.isNotEmpty()) put("EgressRegion", region)

            putJsonArray("RemoteServerListURLs") {
                addJsonObject {
                    put("URL", Base64.encode(SERVER_LIST_URL.encodeToByteArray()))
                }
            }
            put("RemoteServerListSignaturePublicKey", SERVER_LIST_SIGNATURE_KEY)
            // Per-entry ed25519 signature key (psiphon-tunnel-core
            // ServerEntrySignaturePublicKey). Without it, discovered
            // server entries are discarded with "missing public key".
            // Value is integrator-supplied, not officially published;
            // if the error returns it must come from an official config.
            put("ServerEntrySignaturePublicKey", SERVER_ENTRY_SIGNATURE_KEY)

            put("InproxyTunnelProtocolPreferProbability", 0.0)
            put("InproxyTunnelProtocolSelectionProbability", 0.0)
            // 3.4.14: back to 1 tunnel. 3.4.13 set 2, but the phone
            // log shows Tunnels count=1 and bytes 0/0 at ~2KB/s: the
            // second tunnel never established and only added dial
            // competition. Helper also passes 1.
            put("TunnelPoolSize", tunnelPoolSize)
            put("ConnectionWorkerPoolSize", connectionWorkerPoolSize)

            // 3.4.14: CDN fronting scan only in explicit CDN mode.
            // Before, putCdnFronting ran for every mode and with empty
            // cdnIps always enabled the built-in scan (12 workers),
            // competing with the established SSH tunnel in auto/direct
            // (log: cdn fronting scan active, working 0, bytes 0/0).
            // FRONTED-MEEK-CDN-OSSH is likewise CDN-mode only now.
            if (mode(profile.mode) == MODE_CDN) putCdnFronting(profile)

            // Effective list computed above: explicit limit
            // (3.4.15 Aether handshake helper) wins over the mode
            // list, CDN mode gets CDN_PROTOCOLS only, direct/auto
            // NON_INPROXY_PROTOCOLS, intersected with the Rust
            // selection. Tactics stay off in every branch
            // (3.4.12: with tactics on, server tactics override
            // the pool cap and force INPROXY-WEBRTC candidates
            // despite the protocol limit and zero inproxy
            // probability; STUN then times out and no tunnel
            // establishes).
            putJsonArray("LimitTunnelProtocols") {
                effectiveProtocols.forEach { add(it) }
            }
            put("DisableTactics", true)
        }
        return config.toString()
    }

    fun withUpstreamProxy(configJson: String, socksPort: Int): String {
        val root = Json.parseToJsonElement(configJson).jsonObject
        val existing = (root["LimitTunnelProtocols"] as? JsonArray)
            ?.mapNotNull { it.jsonPrimitive.contentOrNull }
            .orEmpty()
        val filtered = existing.filterNot { it.contains("QUIC") }
        // Rust-first (op psiphon_protocol_selection): existing
        // protocol names only; mode/country are not in the
        // config and ride neutral, and the upstream proxy URL
        // with its local-auth token never crosses. The result
        // is the intersection of the Kotlin QUIC-filtered list
        // with the Rust upstream list, so Rust can only narrow
        // it; null/malformed wire, or an empty intersection
        // against a non-empty filtered list (which would omit
        // the limit and widen protocols), falls back to the
        // Kotlin filtered list unchanged.
        val selection = rustProtocolSelection(MODE_AUTO, "", existing)
        val effective = intersectProtocols(
            filtered,
            selection?.let { protocolList(it["upstreamProtocols"]) },
        )
        return buildJsonObject {
            root.forEach { (k, v) -> if (k != "LimitTunnelProtocols") put(k, v) }
            put("UpstreamProxyURL", LocalProxyAuth.socksUrl(socksPort))
            if (effective.isNotEmpty()) {
                putJsonArray("LimitTunnelProtocols") {
                    effective.forEach { add(it) }
                }
            }
        }.toString()
    }

    fun protocolsLostToUpstreamProxy(profile: PsiphonProfile): List<String> =
        when (mode(profile.mode)) {
            MODE_CDN -> CDN_PROTOCOLS
            else -> NON_INPROXY_PROTOCOLS
        }.filter { it.contains("QUIC") }

    private fun JsonObjectBuilder.putCdnFronting(profile: PsiphonProfile) {
        val addresses = ipCandidates(profile.cdnIps)
        val serverNames = sniCandidates(profile.cdnSni)
        if (addresses.isEmpty()) {
            put("FrontedMeekCDNScanUseBuiltInSpec", true)
        } else {
            put("FrontedMeekCDNScanSpec", buildJsonObject {
                putJsonArray("IPCandidates") { addresses.forEach { add(it) } }
                if (serverNames.isNotEmpty()) putJsonArray("SNIServerNames") { serverNames.forEach { add(it) } }
            })
        }
        val dialAddresses = addresses.ifEmpty { serverNames }
        if (dialAddresses.isEmpty() || serverNames.isEmpty()) return
        putJsonArray("FrontedMeekDialOverrides") {
            addJsonObject {
                put("OverrideID", "user")
                putJsonArray("MatchDialAddressRegexes") { add(".*") }
                putJsonArray("DialAddresses") { dialAddresses.forEach { add(it) } }
                put("SNIServerName", serverNames.first())
                putJsonArray("VerifyServerNames") { serverNames.forEach { add(it) } }
            }
        }
    }

    // Rust-first (3.4.36, op psiphon_candidates): one crossing per
    // candidate list; null brain yields no candidates.
    private fun candidates(kind: String, raw: String): List<String> {
        val out = rustBrainCall("psiphon_candidates", "kind=$kind\n\n$raw") ?: return emptyList()
        val line = out.split('\n').firstOrNull { it.startsWith("candidates=") } ?: return emptyList()
        return line.substring("candidates=".length).split(' ').filter { it.isNotEmpty() }
    }

    fun ipCandidates(raw: String): List<String> = candidates("ip", raw)

    fun sniCandidates(raw: String): List<String> = candidates("sni", raw)
}
