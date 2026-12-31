package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.platform.rustBrainCall
import dev.cluvex.zedsecure.domain.model.RoutingMode
import dev.cluvex.zedsecure.domain.model.VpnBypassLan

fun AppSettings.toBuildOptions(
    geoAssetsAvailable: Boolean = false,

    geoCodes: GeoCodes? = null,

    ruleOutbounds: Map<String, ServerConfig> = emptyMap(),

    ruleGroups: Map<String, RuleGroup> = emptyMap(),

    carrier: Boolean = false,

    resolvedServerHosts: Map<String, List<String>> = emptyMap(),

    networkType: String? = null,
): XrayJsonBuilder.BuildOptions {
    // Rust-first (3.4.57, op m15o_routing_gate): flags, the
    // ruleset count and the routing mode only; no rule content
    // crosses the wire. All five outputs (useStoredRulesets,
    // useLegacyRulesets, bypassLan, bypassIran, fakeDns) must
    // equal the Kotlin values exactly before any Rust flag is
    // used below; null/malformed/disagreeing wire falls back to
    // the existing routing_flags/Kotlin path unchanged. The
    // ruleset list itself still comes from
    // RoutingMigration.effectiveRulesets.
    val routingGate = rustRoutingGate()
    val routingFlags = if (routingGate == null) rustRoutingFlags() else emptyMap()
    return XrayJsonBuilder.BuildOptions(
    singBox = singBoxTuning(),
    logLevel = logLevel.value,
    domainStrategy = domainStrategy.value,
    sniffing = sniffingEnabled,
    carrier = carrier,
    routeOnly = routeOnly,
    bypassLan = routingGate?.get("bypassLan") ?: routingFlags["bypassLan"] ?: (routingMode == RoutingMode.BypassLan || routingMode == RoutingMode.BypassLanAndIran),
    bypassIran = routingGate?.get("bypassIran") ?: routingFlags["bypassIran"] ?: (routingMode == RoutingMode.BypassIran || routingMode == RoutingMode.BypassLanAndIran),
    blockAds = blockAds,
    geoAssetsAvailable = geoAssetsAvailable,
    geoCodes = geoCodes,
    customProxyRules = customProxyRules.toRuleList(),
    customDirectRules = customDirectRules.toRuleList(),
    customBlockRules = customBlockRules.toRuleList(),

    rulesets = RoutingMigration.effectiveRulesets(this),
    networkType = networkType,
    ruleOutbounds = ruleOutbounds,
    ruleGroups = ruleGroups,
    ruleGroupTuning = autoSelectTuning(),
    remoteDns = remoteDns,
    directDns = directDns,
    muxEnabled = muxEnabled,
    muxConcurrency = muxConcurrency,
    fragmentEnabled = fragmentEnabled,
    fragmentPackets = fragmentPackets.value,
    fragmentLength = fragmentLength,
    fragmentInterval = fragmentInterval,
    fragmentMaxSplit = fragmentMaxSplit,
    lan = lanShare(),
    appendHttpProxy = appendHttpProxy,
    dnsHosts = dnsHosts,
    preferIpv6 = preferIpv6,
    muxXudpConcurrency = muxXudpConcurrency,
    muxXudpQuic = muxXudpQuic.value,
    localDns = localDnsEnabled,
    fakeDns = routingGate?.get("fakeDns") ?: routingFlags["fakeDns"] ?: (localDnsEnabled && fakeDnsEnabled),
    outboundDomainResolve = outboundDomainResolve.value,
    resolvedServerHosts = resolvedServerHosts,
    useSystemCa = useSystemCa,
    )
}

private fun AppSettings.rustRoutingGate(): Map<String, Boolean>? {
    fun bit(value: Boolean) = if (value) "1" else "0"
    val expected = mapOf(
        "useStoredRulesets" to bit(routingMigrated || rulesets.isNotEmpty()),
        "useLegacyRulesets" to bit(!routingMigrated && rulesets.isEmpty()),
        "bypassLan" to bit(
            routingMode == RoutingMode.BypassLan ||
                routingMode == RoutingMode.BypassLanAndIran,
        ),
        "bypassIran" to bit(
            routingMode == RoutingMode.BypassIran ||
                routingMode == RoutingMode.BypassLanAndIran,
        ),
        "fakeDns" to bit(localDnsEnabled && fakeDnsEnabled),
    )
    val out = rustBrainCall(
        "m15o_routing_gate",
        "routingMigrated=${bit(routingMigrated)}\n" +
            "rulesetCount=${rulesets.size}\n" +
            "routingMode=${routingMode.name}\n" +
            "localDnsEnabled=${bit(localDnsEnabled)}\n" +
            "fakeDnsEnabled=${bit(fakeDnsEnabled)}",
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
    if (fields != expected) return null
    return fields.mapValues { it.value == "1" }
}

private fun AppSettings.rustRoutingFlags(): Map<String, Boolean> =
    rustBrainCall(
        "routing_flags",
        "routingMode=${routingMode.name}\nlocalDnsEnabled=${if (localDnsEnabled) 1 else 0}\nfakeDnsEnabled=${if (fakeDnsEnabled) 1 else 0}",
    )?.lineSequence()?.mapNotNull { line ->
        val i = line.indexOf('=')
        if (i <= 0) null else line.substring(0, i) to (line.substring(i + 1) == "1")
    }?.toMap() ?: emptyMap()

private fun AppSettings.rustPolicy(): Map<String, String>? =
    rustBrainCall(
        "settings_policy",
        "socksPort=$socksPort\nlocalProxyPort=$localProxyPort\nremoteDnsMode=$remoteDnsMode\nremoteDnsPrimary=${remoteDnsPrimary.trim()}",
    )?.lineSequence()?.mapNotNull { line ->
        val i = line.indexOf('=')
        if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
    }?.toMap()

val AppSettings.effectiveLanSocksPort: Int
    get() = rustPolicy()?.get("effectiveLanSocksPort")?.toIntOrNull() ?: LocalPorts.lanSocksPort(socksPort)

val AppSettings.effectiveLocalProxyPort: Int
    get() = rustPolicy()?.get("effectiveLocalProxyPort")?.toIntOrNull()
        ?: LocalPorts.localProxyPort(localProxyPort).takeIf { it != effectiveLanSocksPort && it + 1 != effectiveLanSocksPort }
        ?: LocalPorts.XRAY_SOCKS

fun AppSettings.engineRemoteDns(): String =
    rustPolicy()?.get("engineRemoteDns")
        ?: remoteDnsPrimary.trim().takeIf { remoteDnsMode == "custom" && it.isNotEmpty() }
        ?: XrayJsonBuilder.ENGINE_REMOTE_DNS

fun AppSettings.lanShare(bindAddress: String? = null): XrayJsonBuilder.LanShare? =
    // LAN sharing is fail-closed: authentication is mandatory and a
    // weak or missing password disables sharing instead of exposing
    // an unauthenticated proxy on the local network.
    // Rust-first (3.4.55, op m15_settings_derived) via
    // rustSettingsDerived: password length and a username marker
    // only, never the secret; null/malformed/disagreeing wire
    // falls back to the Kotlin gate below.
    if (!(rustSettingsDerived()?.let { it.getValue("lanShare") == "1" }
            ?: (proxySharing && socksUsername.isNotBlank() && socksPassword.length >= 16))
    ) null
    else XrayJsonBuilder.LanShare(
        port = effectiveLanSocksPort,
        username = socksUsername.trim(),
        password = socksPassword,
        udp = socksEnableUdp,
        auth = true,
        http = appendHttpProxy,
        bindAddress = bindAddress,
    )

private fun String.toRuleList(): List<String> =
    rustBrainCall("rule_list", this)?.let { out -> if (out.isEmpty()) emptyList() else out.split('\n') }
        ?: split('\n', ',')
        .map { it.trim() }
        .filter { it.isNotEmpty() && !it.startsWith("#") }

fun AppSettings.autoSelectTuning(): AutoSelectTuning = AutoSelectTuning(
    probeUrl = delayTestUrl,
    activeIntervalSec = autoSelectCheckSeconds,
    sweepIntervalMin = autoSelectSweepMinutes,
    switchMarginPercent = autoSelectSwitchMargin,
    retry = autoSelectRetry,
    excludedCountries = autoSelectExcludedCountries.toSet(),
)

fun AppSettings.singBoxTuning(): SingBoxTuning = SingBoxTuning(
    muxEnabled = singBoxMuxEnabled,
    muxProtocol = singBoxMuxProtocol.value,
    muxMaxConnections = singBoxMuxMaxConnections,
    muxPadding = singBoxMuxPadding,
    brutalEnabled = singBoxBrutalEnabled,
    brutalUpMbps = singBoxBrutalUpMbps,
    brutalDownMbps = singBoxBrutalDownMbps,
    tlsFragment = singBoxTlsFragment,
    tlsRecordFragment = singBoxTlsRecordFragment,
    utlsFingerprint = singBoxUtlsFingerprint,
    udpOverTcp = singBoxUdpOverTcp,
)

fun AppSettings.singBoxDeviceOptions(): SingBoxConfigs.DeviceOptions = SingBoxConfigs.DeviceOptions(
    stack = singBoxTunStack.value,
    strictRoute = singBoxStrictRoute,
    mtu = vpnMtu,
    storeCache = singBoxStoreCache,
    ntpServer = singBoxNtpServer.trim().takeIf { singBoxNtpEnabled } ?: "",
)
