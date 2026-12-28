package dev.cluvex.zedsecure.core

import android.content.Context
import dev.cluvex.zedsecure.R
import dev.cluvex.zedsecure.ZedSecureApp
import dev.cluvex.zedsecure.data.assets.GeoAssetsRepository
import dev.cluvex.zedsecure.data.assets.GeoCodeReader
import dev.cluvex.zedsecure.domain.config.Ikev2Profile
import dev.cluvex.zedsecure.domain.config.LocalPorts
import dev.cluvex.zedsecure.domain.config.LocalProxy
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.RoutingMigration
import dev.cluvex.zedsecure.domain.config.ServerConfig
import dev.cluvex.zedsecure.domain.config.UnsupportedTransportException
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import dev.cluvex.zedsecure.domain.config.autoSelectTuning
import dev.cluvex.zedsecure.domain.config.effectiveLocalProxyPort
import dev.cluvex.zedsecure.domain.config.engineRemoteDns
import dev.cluvex.zedsecure.domain.config.lanShare
import dev.cluvex.zedsecure.domain.config.singBoxDeviceOptions
import dev.cluvex.zedsecure.domain.config.toBuildOptions
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.domain.model.OutboundDomainResolve
import dev.cluvex.zedsecure.domain.model.RunMode
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class StartPlanner(context: Context) {
    private val appContext = context.applicationContext
    private val container get() = (appContext as ZedSecureApp).container
    private val configRepository get() = container.configRepository
    private val settingsRepository get() = container.settingsRepository

    /** A managed core (Aether/Psiphon/Geph) run as one per-app exit. */
    data class LocalCore(
        val profileId: String,
        val kind: String,
        val configJson: String,
        val socksPort: Int,
    )

    sealed interface Plan {
        data class Start(
            val configJson: String,
            val remark: String,
            val kind: String,
            val socksPort: Int,
            val proxyOnly: Boolean,
            val engine: String,
            val localCores: List<LocalCore> = emptyList(),
        ) : Plan

        data class Ikev2(val remark: String, val profile: Ikev2Profile) : Plan

        data class Failure(val message: String) : Plan
    }

    fun planActive(allowProxyOnly: Boolean): Plan = plan(configRepository.activeProfile(), allowProxyOnly)

    fun plan(chosen: VpnProfile?, allowProxyOnly: Boolean = true): Plan {
        AutoSelect.clearPrepared()
        if (chosen == null) return Plan.Failure(appContext.getString(R.string.select_config_first))
        val profile = chosen.unsealed()
        val settingsNow = settingsRepository.settings.value
        if (settingsNow.perAppConfigEnabled && settingsNow.perAppConfigRoutes.isNotEmpty()) {
            return planPerAppConfig(profile, settingsNow)
        }
        profile.ikev2Settings()?.let { return Plan.Ikev2(profile.name, it) }
        if (profile.isGeph && !GephController.isSupported(appContext)) {
            return Plan.Failure(appContext.getString(R.string.geph_missing))
        }
        val kind = engineKindOf(profile)
        val configJson = try {
            if (kind == VpnManager.KIND_CROSS_CHAIN) buildCrossChainWrapper(profile)
            else engineConfigOf(profile, resolveServers = kind == VpnManager.KIND_XRAY)
        } catch (e: Exception) {
            return Plan.Failure(messageFor(e))
        }
        dev.cluvex.zedsecure.domain.config.ImportedListeners.report(profile)
        val settings = settingsRepository.settings.value

        // The Rust brain predates Geph and would answer 0 for it;
        // proxy-only for Geph is decided here, exactly like Psiphon.
        val proxyOnly = if (kind == VpnManager.KIND_GEPH) {
            allowProxyOnly && settings.runMode == RunMode.ProxyOnly
        } else {
            RustBrain.brainCall(
                "proxy_only",
                "allowProxyOnly=${if (allowProxyOnly) 1 else 0}\nrunMode=${settings.runMode.name}\nkind=$kind",
            )?.let { it == "1" } ?: (allowProxyOnly && settings.runMode == RunMode.ProxyOnly &&
                (kind == VpnManager.KIND_XRAY || kind in PROXY_ENGINES))
        }
        return Plan.Start(
            configJson = configJson,
            remark = if (profile.isAutoSelect) autoSelectRemark(profile) else profile.name,
            kind = kind,
            socksPort = settings.effectiveLocalProxyPort,
            proxyOnly = proxyOnly,
            engine = profile.engineLabel,
        )
    }

    /**
     * Per-app config routing: one sing-box TUN, one outbound per
     * assigned profile, package_name rules pick the exit. Any
     * profile that cannot convert fails the whole start
     * (fail-closed) instead of routing its apps through the
     * default exit or, worse, direct.
     */
    private fun planPerAppConfig(
        profile: VpnProfile,
        settings: dev.cluvex.zedsecure.domain.model.AppSettings,
    ): Plan {
        // 3.4.16: Aether/Psiphon/Geph configs are per-app exits
        // too. Each involved managed profile runs as its own
        // local SOCKS core; sing-box package_name rules pick it.
        // Two Aether configs therefore keep two separate exits
        // (and two IPs) at once. A dead core fails closed: the
        // generated config has no direct outbound.
        val involved = (listOf(profile) + settings.perAppConfigRoutes.values
            .mapNotNull { configRepository.profile(it) })
            .distinctBy { it.id }
        val localCores = mutableListOf<LocalCore>()
        val localSocks = mutableMapOf<String, Int>()
        val taken = mutableSetOf<Int>()
        try {
            for (p in involved) {
                val kind = when {
                    p.aetherSettings() != null -> VpnManager.KIND_AETHER
                    p.psiphonSettings() != null -> VpnManager.KIND_PSIPHON
                    p.gephSettings() != null -> VpnManager.KIND_GEPH
                    else -> null
                } ?: continue
                val port = LocalPortPicker.pickRandom(taken).also { taken += it }
                localSocks[p.id] = port
                val cfg = if (kind == VpnManager.KIND_PSIPHON) {
                    // Pin the SOCKS port the routing config points at.
                    // Per-profile data dir: two simultaneous
                    // Psiphon configs must not share datastore.
                    val dataDir = java.io.File(
                        appContext.filesDir,
                        "psiphon-perapp-" + p.id.hashCode().toUInt().toString(16),
                    ).apply { mkdirs() }
                    dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder.build(
                        profile = p.unsealed().psiphonSettings()!!,
                        dataDirPath = dataDir.absolutePath,
                        socksPort = port,
                        httpPort = LocalPortPicker.pickRandom(taken).also { taken += it },
                    )
                } else {
                    engineConfigOf(p.unsealed())
                }
                localCores += LocalCore(p.id, kind, cfg, port)
            }
        } catch (e: Exception) {
            return Plan.Failure(messageFor(e))
        }
        val configJson = try {
            val built = dev.cluvex.zedsecure.domain.config.PerAppConfigRouting.build(
                defaultProfile = profile,
                routes = settings.perAppConfigRoutes,
                profiles = { id -> configRepository.profile(id) },
                localSocks = localSocks,
            )
            dev.cluvex.zedsecure.domain.config.SingBoxConfigs.prepareForDevice(
                built,
                ipv6 = true,
                device = settings.singBoxDeviceOptions().copy(strictRoute = true),
                lan = if (SecurityGuard.sensitiveFeaturesAllowed(appContext)) settings.lanShare() else null,
            ).json
        } catch (e: dev.cluvex.zedsecure.domain.config.PerAppConfigRouting.Unsupported) {
            return Plan.Failure(appContext.getString(R.string.per_app_config_unsupported, e.profileName))
        } catch (e: Exception) {
            return Plan.Failure(messageFor(e))
        }
        return Plan.Start(
            configJson = configJson,
            remark = profile.name,
            kind = VpnManager.KIND_SINGBOX,
            socksPort = settings.effectiveLocalProxyPort,
            proxyOnly = false,
            engine = profile.engineLabel,
            localCores = localCores,
        )
    }

    private fun autoSelectRemark(profile: VpnProfile): String {
        val group = when (profile.autoSelectSettings()?.subscriptionId) {
            null -> appContext.getString(R.string.auto_group_all_short)
            "" -> appContext.getString(R.string.auto_group_manual_short)
            else -> profile.name
        }
        return appContext.getString(R.string.auto_notif_remark, group)
    }

    private fun messageFor(e: Exception): String = when (e) {
        is UnsupportedTransportException -> appContext.getString(R.string.transport_unsupported, e.transport)

        is dev.cluvex.zedsecure.crypto.ZsxLegacyException -> appContext.getString(R.string.zsx_legacy)
        is dev.cluvex.zedsecure.crypto.ZsxExpiredException -> appContext.getString(R.string.zsx_expired)

        is dev.cluvex.zedsecure.data.config.ProxyChainMemberMissingException ->
            appContext.getString(R.string.chain_member_missing, e.missing.joinToString(", "))

        is dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException ->
            if (e.reason == dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.CARRIER) {
                appContext.getString(R.string.crosschain_bad_carrier, e.engine)
            } else {
                appContext.getString(R.string.crosschain_bad_dialer, e.engine)
            }

        is dev.cluvex.zedsecure.data.config.CrossChainUdpUnsupportedException ->
            appContext.getString(R.string.crosschain_udp_unsupported, e.protocol, e.carrier)
        is dev.cluvex.zedsecure.domain.config.UdpHopUnsupportedException ->
            appContext.getString(R.string.chain_udp_hop_unsupported, e.member, e.previous)
        is dev.cluvex.zedsecure.domain.config.ServerlessHopException -> appContext.getString(
            when (e.reason) {
                dev.cluvex.zedsecure.domain.config.ServerlessHopException.Reason.NotFirst -> R.string.chain_serverless_not_first
                dev.cluvex.zedsecure.domain.config.ServerlessHopException.Reason.NoServer -> R.string.chain_serverless_no_server
                dev.cluvex.zedsecure.domain.config.ServerlessHopException.Reason.NoDirectOutbound -> R.string.chain_serverless_no_direct
            },
        )
        is GephNoSecretException -> appContext.getString(R.string.geph_no_secret)
        is dev.cluvex.zedsecure.domain.config.AutoSelectNoMembersException ->
            appContext.getString(if (e.excluded > 0) R.string.auto_all_excluded else R.string.auto_no_members)
        else -> appContext.getString(R.string.config_invalid)
    }

    fun engineKindOf(profile: VpnProfile): String {
        // Before the brain: it predates Geph and would call it xray.
        if (profile.isGeph) return VpnManager.KIND_GEPH
        RustBrain.brainCall(
            "engine_kind",
            buildString {
                appendLine("crossChain=${if (profile.isCrossChain) 1 else 0}")
                appendLine("psiphon=${if (profile.psiphonSettings() != null) 1 else 0}")
                appendLine("aether=${if (profile.aetherSettings() != null) 1 else 0}")
                appendLine("dnsTunnel=${if (profile.dnsTunnelSettings() != null) 1 else 0}")
                appendLine("masterDns=${if (profile.masterDnsSettings() != null) 1 else 0}")
                appendLine("openConnect=${if (profile.openConnectSettings() != null) 1 else 0}")
                appendLine("ikev2=${if (profile.ikev2Settings() != null) 1 else 0}")
                appendLine("tor=${if (profile.isTor) 1 else 0}")
                appendLine("ssh=${if (profile.sshSettings() != null) 1 else 0}")
                appendLine("sniSpoof=${if (profile.sniSpoofSettings() != null) 1 else 0}")
                appendLine("singBox=${if (profile.isSingBoxConfig) 1 else 0}")
            },
        )?.takeIf { it.isNotBlank() }?.let { return it }
        return when {
        profile.isCrossChain -> VpnManager.KIND_CROSS_CHAIN
        profile.psiphonSettings() != null -> VpnManager.KIND_PSIPHON
        profile.aetherSettings() != null -> VpnManager.KIND_AETHER
        profile.dnsTunnelSettings() != null -> VpnManager.KIND_DNS_TUNNEL
        profile.masterDnsSettings() != null -> VpnManager.KIND_MASTERDNS
        profile.openConnectSettings() != null -> VpnManager.KIND_OPENCONNECT
        profile.ikev2Settings() != null -> VpnManager.KIND_IKEV2
        profile.isTor -> VpnManager.KIND_TOR
        profile.sshSettings() != null -> VpnManager.KIND_SSH
        profile.sniSpoofSettings() != null -> VpnManager.KIND_SNISPOOF
        profile.isSingBoxConfig -> VpnManager.KIND_SINGBOX
        profile.isGeph -> VpnManager.KIND_GEPH
            else -> VpnManager.KIND_XRAY
        }
    }

    private fun engineConfigOf(
        profile: VpnProfile,
        carrier: Boolean = false,
        resolveServers: Boolean = false,
    ): String {
        profile.sniSpoofSettings()?.let { sniSpoof ->
            val geoReady = GeoAssetsRepository(appContext).allPresent()
            val xray = profile.toXrayConfigJson(
                settingsRepository.settings.value.buildOptions(geoReady, carrier),
            )
            return org.json.JSONObject().apply {
                put("xray", org.json.JSONObject(xray))
                put("sni", org.json.JSONObject().apply {
                    put("fakeSni", sniSpoof.fakeSni)
                    put("cleanIp", sniSpoof.cleanIp)
                })
            }.toString()
        }
        if (profile.isTor) return "tor"
        (profile.source as? dev.cluvex.zedsecure.domain.config.ProfileSource.SingBoxConfig)?.let { src ->

            val s = settingsRepository.settings.value
            return dev.cluvex.zedsecure.domain.config.SingBoxConfigs.prepareForDevice(
                src.json,
                // Always capture IPv6 in the TUN so it is tunneled or
                // blocked; enableIpv6 only controls outbound preference.
                ipv6 = true,
                device = s.singBoxDeviceOptions().copy(strictRoute = true),
                lan = if (SecurityGuard.sensitiveFeaturesAllowed(appContext)) s.lanShare() else null,
            ).json
        }
        profile.sshSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.SshProfile.serializer(), it,
            )
        }
        profile.gephSettings()?.let { settings ->
            // The secret is unsealed here, at plan time, and travels
            // only in the engine config to the service (same handoff
            // as every other credential-bearing config); the profile
            // itself never holds it. Direct only: allow_direct stays
            // false and there is no upstream-proxy setting to fill.
            val secret = configRepository.storedGephSecret(profile.subscriptionId)
                ?: throw GephNoSecretException()
            if (!GephController.isSupported(appContext)) {
                throw IllegalStateException("geph core is not available on this device")
            }
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.GephProfile.serializer(),
                settings.copy(secret = secret, allowDirect = false),
            )
        }
        profile.psiphonSettings()?.let { psiphon ->
            val dataDir = java.io.File(appContext.filesDir, "psiphon").apply { mkdirs() }
            return dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder.build(
                profile = psiphon,
                dataDirPath = dataDir.absolutePath,
                socksPort = LocalPortPicker.pickRandom(reserved).also { reserved += it },
                httpPort = LocalPortPicker.pickRandom(reserved).also { reserved += it },
            )
        }
        profile.aetherSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.AetherProfile.serializer(), it,
            )
        }
        profile.masterDnsSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.MasterDnsProfile.serializer(), it,
            )
        }
        profile.openConnectSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.OpenConnectProfile.serializer(), it,
            )
        }
        profile.ikev2Settings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.Ikev2Profile.serializer(), it,
            )
        }
        profile.dnsTunnelSettings()?.let { dnsTunnel ->
            val s = settingsRepository.settings.value
            var effective = dnsTunnel

            if (s.dnsGlobalResolverEnabled && s.dnsGlobalResolvers.isNotBlank()) {
                effective = effective.copy(resolvers = s.dnsGlobalResolvers)
            }

            val workers = when (s.dnsWorkerMode) {
                "two" -> 2; "three" -> 3; "five" -> 5; else -> 0
            }
            if (workers > 0) {
                effective = effective.copy(
                    resolverMode = dev.cluvex.zedsecure.domain.config.DnsTunnelProfile.MODE_ROUND_ROBIN,
                    rrSpreadCount = workers,
                )
            }
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.DnsTunnelProfile.serializer(), effective,
            )
        }
        val geoReady = GeoAssetsRepository(appContext).allPresent()
        val settings = settingsRepository.settings.value
        if (profile.isAutoSelect) {
            val build = configRepository.buildAutoSelectConfig(
                profile,
                settings.buildOptions(geoReady, carrier),
                settings.autoSelectTuning(),
            )
            AutoSelect.prepare(profile.id, build.memberProfiles)
            return build.json
        }
        val options = settings.buildOptions(geoReady, carrier, if (resolveServers) profile else null)

        return if (profile.proxyChainSettings() != null) {
            configRepository.buildChainConfig(profile, options)
        } else {
            profile.toXrayConfigJson(options)
        }
    }

    private val reserved = mutableSetOf<Int>()

    private fun freePort(preferred: Int): Int = LocalPortPicker.pick(preferred, reserved).also { reserved += it }

    /**
     * Item 3 chain fallback wrapper: Aether exit (inner) through a
     * Psiphon carrier (outer), built from the running Aether profile
     * and the single Psiphon profile. The carrier is Psiphon because
     * direct Aether is what just failed; retrying Aether as carrier
     * would repeat the failed direct handshake.
     */
    fun chainFallbackWrapper(
        psiphon: VpnProfile,
        aether: dev.cluvex.zedsecure.domain.config.AetherProfile,
    ): String = org.json.JSONObject().apply {
        put("innerKind", VpnManager.KIND_AETHER)
        put(
            "inner",
            kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.AetherProfile.serializer(), aether,
            ),
        )
        put("outerKind", VpnManager.KIND_PSIPHON)
        put("outer", engineConfigOf(psiphon, carrier = true))
    }.toString()

    private fun buildCrossChainWrapper(profile: VpnProfile): String {
        val (inner, outer) = configRepository.crossChainMembers(profile)

        // Geph: no upstream-proxy setting, direct only. Never the
        // inner (that includes Over Aether) and never the carrier in
        // this app; canDialThroughProxy/canCarryChain already keep
        // it out of the picker, this guards hand-built pairs.
        if (inner.isGeph) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.DIALER, inner.name,
            )
        }
        if (outer.isGeph) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.CARRIER, outer.name,
            )
        }

        if (inner.isTor &&
            !dev.cluvex.zedsecure.core.tor.TorConfigBuilder.supportsUpstreamProxy(
                settingsRepository.settings.value,
            )
        ) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.DIALER, inner.name,
            )
        }
        return org.json.JSONObject().apply {
            put("innerKind", engineKindOf(inner))
            put("inner", engineConfigOf(inner))
            put("outerKind", engineKindOf(outer))

            put("outer", engineConfigOf(outer, carrier = true))
        }.toString()
    }

    fun engineFront(enginePort: Int, onion: Boolean = false): String {
        val settings = settingsRepository.settings.value
        return XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(enginePort, onion),
            LocalProxy.SOCKS_PORT,
            settings.buildOptions(GeoAssetsRepository(appContext).allPresent()),
            settings.engineRemoteDns(),
        )
    }

    private fun AppSettings.buildOptions(
        geoReady: Boolean,
        carrier: Boolean = false,
        resolveFor: VpnProfile? = null,
    ): XrayJsonBuilder.BuildOptions {
        val rulesets = RoutingMigration.effectiveRulesets(this)
        val ruleOutbounds = configRepository.resolveRuleOutbounds(rulesets)
        val ruleGroups = if (carrier) emptyMap() else configRepository.resolveRuleGroups(rulesets, autoSelectExcludedCountries.toSet())
        val hosts = if (resolveFor != null && outboundDomainResolve != OutboundDomainResolve.DoNotResolve) {
            resolveServerHosts(physicalServersOf(resolveFor) + ruleOutbounds.values, preferIpv6)
        } else emptyMap()
        return toBuildOptions(
            geoAssetsAvailable = geoReady,
            geoCodes = if (geoReady) GeoCodeReader.readFor(GeoAssetsRepository(appContext).assetDir, rulesets) else null,
            carrier = carrier,
            ruleOutbounds = ruleOutbounds,
            ruleGroups = ruleGroups,
            resolvedServerHosts = hosts,
            networkType = NetworkKind.current(appContext),
        ).let { if (carrier) it.copy(lan = null, appendHttpProxy = false) else it.copy(blockDotPort853 = PrivateDns.isActive(appContext)) }
    }

    private fun physicalServersOf(profile: VpnProfile): List<ServerConfig> {
        val server = when (profile.source) {
            is ProfileSource.ProxyChain -> profile.proxyChainSettings()?.firstOrNull()
                ?.let { configRepository.profile(it) }
                ?.linkServer
            else -> profile.linkServer
        }
        return listOfNotNull(server)
    }

    private fun resolveServerHosts(servers: Collection<ServerConfig>, preferIpv6: Boolean): Map<String, List<String>> {
        val hosts = servers.map { it.address.trim() }
            .filter { it.isNotEmpty() && !XrayJsonBuilder.isIpLiteral(it) }
            .distinct()
        if (hosts.isEmpty()) return emptyMap()
        val pool = Executors.newFixedThreadPool(hosts.size.coerceAtMost(4))
        return try {
            val pending = hosts.associateWith { host ->
                pool.submit(Callable { guardedLookup(host) })
            }
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(RESOLVE_BUDGET_MS)
            pending.mapNotNull { (host, future) ->
                val left = (deadline - System.nanoTime()).coerceAtLeast(0)
                val addresses = runCatching { future.get(left, TimeUnit.NANOSECONDS) }.getOrNull()
                    ?: return@mapNotNull null
                orderAddresses(addresses, preferIpv6).takeIf { it.isNotEmpty() }?.let { host to it }
            }.toMap()
        } finally {
            pool.shutdownNow()
        }
    }

    private fun guardedLookup(host: String): List<InetAddress> {
        val found = InetAddress.getAllByName(host).toList()
        val clean = found.filterNot { dev.cluvex.zedsecure.domain.config.DnsGuard.isPoisoned(it.hostAddress.orEmpty()) }
        if (clean.isNotEmpty() || found.isEmpty()) return clean
        dev.cluvex.zedsecure.core.LogBus.append(
            "W/DNS: $host resolved to ${found.joinToString { it.hostAddress.orEmpty() }}, a filtering block page; asking DNS over HTTPS instead",
        )
        val real = kotlinx.coroutines.runBlocking { dev.cluvex.zedsecure.domain.config.DnsGuard.lookup(host) }
        if (real == null) {
            dev.cluvex.zedsecure.core.LogBus.append("W/DNS: no clean address for $host; the core resolves it on its own")
            return emptyList()
        }
        dev.cluvex.zedsecure.core.LogBus.append("I/DNS: $host is $real by DNS over HTTPS")
        return listOf(InetAddress.getByName(real))
    }

    private fun orderAddresses(addresses: List<InetAddress>, preferIpv6: Boolean): List<String> {
        val v4 = addresses.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }
        if (!preferIpv6) return v4.distinct()
        val v6 = addresses.filterIsInstance<Inet6Address>().mapNotNull { it.hostAddress?.substringBefore('%') }
        return (v6 + v4).distinct()
    }

    companion object {
        private const val RESOLVE_BUDGET_MS = 2_500L

        val PROXY_ENGINES = setOf(
            VpnManager.KIND_PSIPHON,
            VpnManager.KIND_AETHER,
            VpnManager.KIND_DNS_TUNNEL,
            VpnManager.KIND_MASTERDNS,
            VpnManager.KIND_TOR,
            VpnManager.KIND_SSH,
            VpnManager.KIND_GEPH,
        )
    }
}

/** Geph profile whose sealed account secret is missing/unreadable. */
class GephNoSecretException : Exception("geph profile has no stored account secret")
