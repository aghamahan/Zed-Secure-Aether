package dev.cluvex.zedsecure.core.tor

import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.platform.rustBrainCall
import java.io.File
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

object TorConfigBuilder {
    const val SOCKS_PORT = dev.cluvex.zedsecure.domain.config.LocalPorts.TOR_SOCKS

    data class Transports(
        val obfs: String?,
        val snowflake: String?,
        val conjure: String?,
        val dnstt: String?,
    ) {
        companion object {
            fun android(nativeLibDir: String) = Transports(
                obfs = "$nativeLibDir/libobfs4proxy.so",
                snowflake = "$nativeLibDir/libsnowflake.so",
                conjure = "$nativeLibDir/libconjure.so",
                dnstt = "$nativeLibDir/libdnstt.so",
            )
        }
    }

    private val PROXY_CAPABLE_TRANSPORTS = setOf("obfs4", "obfs3", "scramblesuit", "meek_lite", "webtunnel", "snowflake", "vanilla")

    fun supportsUpstreamProxy(settings: AppSettings): Boolean =
        settings.torBridgesMode == "none" || settings.torBridgeTransport in PROXY_CAPABLE_TRANSPORTS

    @OptIn(ExperimentalEncodingApi::class)
    fun build(
        settings: AppSettings,
        nativeLibDir: String,
        torDir: File,
        dataDir: File,
        upstreamSocksPort: Int? = null,
        transports: Transports = Transports.android(nativeLibDir),
        dnsPort: Int? = null,
        socksPort: Int = SOCKS_PORT,
        socksUnixPath: String? = null,
        upstreamUser: String = "",
        upstreamPass: String = "",
    ): String {
        // Rust brain first (exact same torrc); every string field
        // rides base64 so multiline bridges, node lists, paths and
        // the upstream credentials survive the key=value wire
        // byte-for-byte. File I/O stays here: bridges_default.lst
        // is read in Kotlin and its raw text passed along, only
        // when the default-bridges branch needs it. Kotlin below
        // is the fallback when the native library is absent or
        // rejects the input.
        fun b64(v: String): String = Base64.encode(v.encodeToByteArray())
        fun flag(v: Boolean): Int = if (v) 1 else 0
        val defaultBridgesRaw =
            if (settings.torBridgesMode != "none" && settings.torBridgesMode != "own" &&
                settings.torBridgeTransport != "snowflake"
            ) {
                runCatching { File(torDir, "bridges_default.lst").readText() }.getOrDefault("")
            } else {
                ""
            }
        rustBrainCall(
            "tor_config_build",
            buildString {
                appendLine("bridgesModeB64=${b64(settings.torBridgesMode)}")
                appendLine("bridgeTransportB64=${b64(settings.torBridgeTransport)}")
                appendLine("ownBridgesB64=${b64(settings.torOwnBridges)}")
                appendLine("entryNodesB64=${b64(settings.torEntryNodes)}")
                appendLine("exitNodesB64=${b64(settings.torExitNodes)}")
                appendLine("excludeNodesB64=${b64(settings.torExcludeNodes)}")
                appendLine("excludeExitNodesB64=${b64(settings.torExcludeExitNodes)}")
                appendLine("strictNodes=${flag(settings.torStrictNodes)}")
                appendLine("virtualAddrNetworkB64=${b64(settings.torVirtualAddrNetwork)}")
                appendLine("hardwareAccel=${flag(settings.torHardwareAccel)}")
                appendLine("avoidDiskWrites=${flag(settings.torAvoidDiskWrites)}")
                appendLine("connectionPadding=${flag(settings.torConnectionPadding)}")
                appendLine("reducedConnectionPadding=${flag(settings.torReducedConnectionPadding)}")
                appendLine("fascistFirewall=${flag(settings.torFascistFirewall)}")
                appendLine("newCircuitPeriod=${settings.torNewCircuitPeriod}")
                appendLine("maxCircuitDirtiness=${settings.torMaxCircuitDirtiness}")
                appendLine("dormantClientTimeout=${settings.torDormantClientTimeout}")
                appendLine("enforceDistinctSubnets=${flag(settings.torEnforceDistinctSubnets)}")
                appendLine("trackHostExits=${flag(settings.torTrackHostExits)}")
                appendLine("clientUseIPv4=${flag(settings.torClientUseIPv4)}")
                appendLine("clientUseIPv6=${flag(settings.torClientUseIPv6)}")
                appendLine("isolateDestAddr=${flag(settings.torIsolateDestAddr)}")
                appendLine("isolateDestPort=${flag(settings.torIsolateDestPort)}")
                appendLine("snowflakeRendezvousB64=${b64(settings.torSnowflakeRendezvous)}")
                appendLine("snowflakeStunB64=${b64(settings.torSnowflakeStun)}")
                appendLine("enabledBridgesB64=${b64(settings.torEnabledBridges)}")
                appendLine("dataDirB64=${b64(dataDir.absolutePath)}")
                appendLine("geoipB64=${b64(File(torDir, "geoip").absolutePath)}")
                appendLine("geoip6B64=${b64(File(torDir, "geoip6").absolutePath)}")
                appendLine("upstreamSocksPort=${upstreamSocksPort?.toString() ?: ""}")
                appendLine("dnsPort=${dnsPort?.toString() ?: ""}")
                appendLine("socksPort=$socksPort")
                appendLine("socksUnixPresent=${flag(socksUnixPath != null)}")
                appendLine("socksUnixPathB64=${b64(socksUnixPath ?: "")}")
                appendLine("upstreamUserB64=${b64(upstreamUser)}")
                appendLine("upstreamPassB64=${b64(upstreamPass)}")
                appendLine("obfsPresent=${flag(transports.obfs != null)}")
                appendLine("obfsB64=${b64(transports.obfs ?: "")}")
                appendLine("transportSnowflakePresent=${flag(transports.snowflake != null)}")
                appendLine("transportSnowflakeB64=${b64(transports.snowflake ?: "")}")
                appendLine("conjurePresent=${flag(transports.conjure != null)}")
                appendLine("conjureB64=${b64(transports.conjure ?: "")}")
                appendLine("dnsttPresent=${flag(transports.dnstt != null)}")
                appendLine("dnsttB64=${b64(transports.dnstt ?: "")}")
                appendLine("defaultBridgesB64=${b64(defaultBridgesRaw)}")
            },
        )?.takeIf { it.startsWith("SocksPort ") && it.endsWith("\n") }?.let { return it }
        return buildKotlin(
            settings, nativeLibDir, torDir, dataDir, upstreamSocksPort,
            transports, dnsPort, socksPort, socksUnixPath, upstreamUser, upstreamPass,
        )
    }

    private fun buildKotlin(
        settings: AppSettings,
        nativeLibDir: String,
        torDir: File,
        dataDir: File,
        upstreamSocksPort: Int? = null,
        transports: Transports = Transports.android(nativeLibDir),
        dnsPort: Int? = null,
        socksPort: Int = SOCKS_PORT,
        socksUnixPath: String? = null,
        upstreamUser: String = "",
        upstreamPass: String = "",
    ): String =
        buildString {
            val isolation = buildString {
                if (settings.torIsolateDestAddr) append(" IsolateDestAddr")
                if (settings.torIsolateDestPort) append(" IsolateDestPort")
            }
            // 3.4.23: unix socket in the app-private directory;
            // no TCP SOCKS listener for another app to dial.
            if (socksUnixPath != null) {
                appendLine("SocksPort unix:$socksUnixPath$isolation")
            } else {
                appendLine("SocksPort 127.0.0.1:$socksPort$isolation")
            }
            appendLine("DNSPort ${dnsPort?.let { "127.0.0.1:$it" } ?: "0"}")
            appendLine("RunAsDaemon 0")
            appendLine("ClientOnly 1")
            appendLine("Schedulers Vanilla")
            appendLine("DataDirectory ${dataDir.absolutePath}")
            appendLine("GeoIPFile ${File(torDir, "geoip").absolutePath}")
            appendLine("GeoIPv6File ${File(torDir, "geoip6").absolutePath}")
            appendLine("Log notice stdout")
            appendLine("DormantCanceledByStartup 1")
            appendLine("AutomapHostsOnResolve 1")
            appendLine("CircuitsAvailableTimeout 86400")

            if (upstreamSocksPort != null && upstreamSocksPort > 0 && supportsUpstreamProxy(settings)) {
                appendLine("Socks5Proxy 127.0.0.1:$upstreamSocksPort")
                if (upstreamUser.isNotEmpty()) {
                    appendLine("Socks5ProxyUsername $upstreamUser")
                    appendLine("Socks5ProxyPassword $upstreamPass")
                }
            }

            appendLine("VirtualAddrNetwork ${settings.torVirtualAddrNetwork}")
            appendLine("HardwareAccel ${settings.torHardwareAccel.b}")
            appendLine("AvoidDiskWrites ${settings.torAvoidDiskWrites.b}")
            appendLine("ConnectionPadding ${settings.torConnectionPadding.b}")
            appendLine("ReducedConnectionPadding ${settings.torReducedConnectionPadding.b}")
            if (settings.torFascistFirewall) appendLine("FascistFirewall 1")
            appendLine("NewCircuitPeriod ${settings.torNewCircuitPeriod}")
            appendLine("MaxCircuitDirtiness ${settings.torMaxCircuitDirtiness}")
            appendLine("DormantClientTimeout ${settings.torDormantClientTimeout.coerceAtLeast(10)} minutes")
            appendLine("EnforceDistinctSubnets ${settings.torEnforceDistinctSubnets.b}")
            if (settings.torTrackHostExits) appendLine("TrackHostExits .")
            appendLine("ClientUseIPv4 ${settings.torClientUseIPv4.b}")
            appendLine("ClientUseIPv6 ${settings.torClientUseIPv6.b}")

            node("EntryNodes", settings.torEntryNodes)
            node("ExitNodes", settings.torExitNodes)
            node("ExcludeNodes", settings.torExcludeNodes)
            node("ExcludeExitNodes", settings.torExcludeExitNodes)
            appendLine("StrictNodes ${if (settings.torStrictNodes) 1 else 0}")

            appendBridges(settings, transports, torDir)
        }

    private val Boolean.b: Int get() = if (this) 1 else 0

    private fun StringBuilder.node(directive: String, codes: String) {
        val v = codes.trim()
        if (v.isNotEmpty()) appendLine("$directive $v")
    }

    private fun StringBuilder.appendBridges(settings: AppSettings, transports: Transports, torDir: File) {
        if (settings.torBridgesMode == "none") {
            appendLine("UseBridges 0")
            return
        }
        appendLine("UseBridges 1")

        transports.obfs?.let { appendLine("ClientTransportPlugin obfs4,obfs3,scramblesuit,meek_lite,webtunnel exec $it") }
        transports.snowflake?.let { appendLine("ClientTransportPlugin snowflake exec $it") }
        transports.conjure?.let { appendLine("ClientTransportPlugin conjure exec $it") }
        transports.dnstt?.let { appendLine("ClientTransportPlugin dnstt exec $it") }

        val transport = settings.torBridgeTransport
        val lines = if (settings.torBridgesMode == "own") {
            settings.torOwnBridges.split('\n').map { it.trim() }.filter { it.isNotEmpty() }
        } else if (transport == "snowflake") {
            SnowflakeConfigurator.bridgeLines(settings.torSnowflakeRendezvous, settings.torSnowflakeStun)
        } else {
            val defaults = defaultBridges(torDir, transport)
            val enabled = settings.torEnabledBridges.split('\n').map { it.trim() }.filter { it.isNotEmpty() }.toSet()
            defaults.filter { it in enabled }.ifEmpty { defaults }
        }
        lines.forEach { appendLine("Bridge $it") }
    }

    private fun defaultBridges(torDir: File, transport: String): List<String> {
        val all = runCatching { File(torDir, "bridges_default.lst").readLines() }.getOrDefault(emptyList())
            .map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
        return if (transport == "vanilla") {
            all.filter { line ->
                val first = line.substringBefore(' ')
                first.contains(':') && !line.substringBefore(' ').any { it.isLetter() }
            }
        } else {
            all.filter { it.startsWith("$transport ") }
        }
    }
}
