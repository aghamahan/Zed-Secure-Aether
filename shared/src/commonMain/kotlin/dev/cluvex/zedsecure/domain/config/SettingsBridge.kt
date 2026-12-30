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
): XrayJsonBuilder.BuildOptions = XrayJsonBuilder.BuildOptions(
    singBox = singBoxTuning(),
    logLevel = logLevel.value,
    domainStrategy = domainStrategy.value,
    sniffing = sniffingEnabled,
    carrier = carrier,
    routeOnly = routeOnly,
    bypassLan = rustRoutingFlags()["bypassLan"] ?: (routingMode == RoutingMode.BypassLan || routingMode == RoutingMode.BypassLanAndIran),
    bypassIran = rustRoutingFlags()["bypassIran"] ?: (routingMode == RoutingMode.BypassIran || routingMode == RoutingMode.BypassLanAndIran),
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
    fakeDns = rustRoutingFlags()["fakeDns"] ?: (localDnsEnabled && fakeDnsEnabled),
    outboundDomainResolve = outboundDomainResolve.value,
    resolvedServerHosts = resolvedServerHosts,
    useSystemCa = useSystemCa,
)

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
    if (!proxySharing || socksUsername.isBlank() || socksPassword.length < 16) null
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
