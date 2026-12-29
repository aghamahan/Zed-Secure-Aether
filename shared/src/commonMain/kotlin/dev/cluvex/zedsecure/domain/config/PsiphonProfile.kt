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
                if (limitProtocols != null) appendLine("limitProtocols=${limitProtocols.joinToString(",")}")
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

            when {
                // 3.4.15: explicit protocol limit (Aether handshake
                // helper) wins over the mode list; tactics stay off.
                limitProtocols != null -> {
                    putJsonArray("LimitTunnelProtocols") { limitProtocols.forEach { add(it) } }
                    put("DisableTactics", true)
                }
                mode(profile.mode) == MODE_CDN -> {
                    putJsonArray("LimitTunnelProtocols") { CDN_PROTOCOLS.forEach { add(it) } }
                    put("DisableTactics", true)
                }
                mode(profile.mode) == MODE_DIRECT -> {
                    putJsonArray("LimitTunnelProtocols") { NON_INPROXY_PROTOCOLS.forEach { add(it) } }
                    put("DisableTactics", true)
                }
                else -> {
                    putJsonArray("LimitTunnelProtocols") { NON_INPROXY_PROTOCOLS.forEach { add(it) } }
                    // 3.4.12: tactics must stay off in auto too. With
                    // tactics on, server tactics override the pool cap
                    // (log peak 50 vs configured 12) and force
                    // INPROXY-WEBRTC candidates despite the protocol
                    // limit and zero inproxy probability; STUN then
                    // times out and no tunnel establishes. The Aether
                    // helper already connects with MODE_DIRECT
                    // (tactics off, pool 8).
                    put("DisableTactics", true)
                }
            }
        }
        return config.toString()
    }

    fun withUpstreamProxy(configJson: String, socksPort: Int): String {
        val root = Json.parseToJsonElement(configJson).jsonObject
        val filtered = (root["LimitTunnelProtocols"] as? JsonArray)
            ?.mapNotNull { it.jsonPrimitive.contentOrNull }
            ?.filterNot { it.contains("QUIC") }
            .orEmpty()
        return buildJsonObject {
            root.forEach { (k, v) -> if (k != "LimitTunnelProtocols") put(k, v) }
            put("UpstreamProxyURL", LocalProxyAuth.socksUrl(socksPort))
            if (filtered.isNotEmpty()) putJsonArray("LimitTunnelProtocols") { filtered.forEach { add(it) } }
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

    private val SEPARATORS = charArrayOf(' ', '\t', '\n', '\r', ',', ';')

    fun ipCandidates(raw: String): List<String> = raw.split(*SEPARATORS)
        .map { it.trim() }.filter { it.isNotEmpty() && (isIpv4(it) || isIpv4Cidr(it)) }.distinct()

    fun sniCandidates(raw: String): List<String> = raw.split(*SEPARATORS)
        .map { normalizeHostname(it) }.filter { it.isNotEmpty() }.distinct()

    private fun isIpv4(value: String): Boolean {
        val parts = value.split('.')
        if (parts.size != 4) return false
        return parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } && (p.toIntOrNull() ?: 256) <= 255 }
    }

    private fun isIpv4Cidr(value: String): Boolean {
        val parts = value.split('/')
        if (parts.size != 2) return false
        return isIpv4(parts[0]) && parts[1].isNotEmpty() && parts[1].all { it.isDigit() } && (parts[1].toIntOrNull() ?: 33) <= 32
    }

    private fun normalizeHostname(raw: String): String {
        var v = raw.trim().lowercase()
        for (prefix in listOf("https://", "http://")) v = v.removePrefix(prefix)
        v = v.substringBefore('/').trim('.')
        if (v.isEmpty() || !v.contains('.')) return ""
        if (v.any { it.code > 127 || !(it.isLetterOrDigit() || it == '.' || it == '-') }) return ""
        return v
    }
}
