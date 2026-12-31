package dev.cluvex.zedsecure.core

import android.content.Context
import android.os.Build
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
        // Rust-first (3.4.56, op m15o_migration15_stage_gate):
        // orchestration is the last migration stage and neither
        // equality nor the phone test is proven for it here, so
        // Rust must stay in simulation with Kotlin fallback and
        // must never apply effects or stop the next stage. Only
        // those stage facts cross the wire (no profile/config).
        // A well-formed Rust reply claiming applyRust or
        // stopNextStage blocks the plan fail-closed (OR block);
        // null/malformed wire falls back to the Kotlin plan
        // below unchanged, which is the gate's own fallback.
        val stageGate = RustBrain.brainCall(
            "m15o_migration15_stage_gate",
            "stage=orchestration\npreviousStageOk=1\n" +
                "equalityProven=0\nphoneProven=0\nrollback=0",
        )?.let { out ->
            val fields = mutableMapOf<String, String>()
            for (line in out.split('\n')) {
                if (line.isEmpty()) continue
                val i = line.indexOf('=')
                if (i <= 0 ||
                    fields.put(line.substring(0, i), line.substring(i + 1)) != null
                ) {
                    return@let null
                }
            }
            fields.takeIf {
                it.keys == setOf(
                    "stage", "action", "mode", "applyRust",
                    "kotlinFallback", "stopNextStage", "rollback",
                ) && it["stage"] == "orchestration" &&
                    it["rollback"] == "0" &&
                    it["action"] in setOf(
                        "simulate_effects", "apply_effects",
                        "stop_next_stage", "kotlin_fallback",
                        "shadow_compare",
                    )
            }
        }
        if (stageGate != null &&
            (stageGate["applyRust"] == "1" ||
                stageGate["stopNextStage"] == "1" ||
                stageGate["kotlinFallback"] != "1")
        ) {
            return Plan.Failure(appContext.getString(R.string.config_invalid))
        }
        AutoSelect.clearPrepared()
        val settingsNow = settingsRepository.settings.value
        val profileOrNull = chosen?.unsealed()
        // Rust-first (3.4.57, op m15o_start_plan_gate): preflight
        // ordering check. Flags, the route count, the engine kind
        // and the run mode only; no profile name/id or config
        // crosses the wire. configBuildFailed is 0 at preflight
        // (a failed build below still returns Failure, so the
        // gate never authorises a start past it). The reply is
        // kept only when action and resolveServers equal the
        // Kotlin ordering exactly; its proxyOnlyKotlin then ANDs
        // into the final proxyOnly below, so Rust can only force
        // the TUN path, never proxy-only. Null/malformed/
        // disagreeing wire falls back to the Kotlin plan.
        val perAppConfig = settingsNow.perAppConfigEnabled &&
            settingsNow.perAppConfigRoutes.isNotEmpty()
        val ikev2 = profileOrNull?.ikev2Settings() != null
        val geph = profileOrNull?.isGeph == true
        val gephSupported = GephController.isSupported(appContext)
        val preflightKind = profileOrNull?.let { engineKindOf(it) }.orEmpty()
        val expectedAction = when {
            profileOrNull == null -> "failure_select_config_first"
            perAppConfig -> "plan_per_app_config"
            ikev2 -> "ikev2"
            geph && !gephSupported -> "failure_geph_missing"
            else -> "start"
        }
        // kind comes from the engine_kind reply; only a known
        // kind may cross into this gate's wire format.
        val knownKind = preflightKind.isEmpty() || preflightKind in setOf(
            VpnManager.KIND_XRAY, VpnManager.KIND_PSIPHON, VpnManager.KIND_AETHER,
            VpnManager.KIND_DNS_TUNNEL, VpnManager.KIND_MASTERDNS, VpnManager.KIND_TOR,
            VpnManager.KIND_SSH, VpnManager.KIND_SNISPOOF, VpnManager.KIND_OPENCONNECT,
            VpnManager.KIND_IKEV2, VpnManager.KIND_CROSS_CHAIN, VpnManager.KIND_SINGBOX,
            VpnManager.KIND_GEPH,
        )
        val rustProxyOnlyKotlin = if (!knownKind) null else RustGate36.fields(
            "m15o_start_plan_gate",
            "profilePresent=${RustGate36.flag(profileOrNull != null)}\n" +
                "perAppConfigEnabled=${RustGate36.flag(settingsNow.perAppConfigEnabled)}\n" +
                "perAppConfigRouteCount=${settingsNow.perAppConfigRoutes.size}\n" +
                "ikev2=${RustGate36.flag(ikev2)}\n" +
                "geph=${RustGate36.flag(geph)}\n" +
                "gephSupported=${RustGate36.flag(gephSupported)}\n" +
                "kind=$preflightKind\nconfigBuildFailed=0\n" +
                "allowProxyOnly=${RustGate36.flag(allowProxyOnly)}\n" +
                "runMode=${settingsNow.runMode.name}",
        )?.let { f ->
            if (f.keys != setOf("action", "proxyOnlyKotlin", "resolveServers") ||
                f["action"] != expectedAction ||
                f["proxyOnlyKotlin"] !in setOf("0", "1") ||
                f["resolveServers"] != if (
                    preflightKind == VpnManager.KIND_XRAY && expectedAction == "start"
                ) {
                    "1"
                } else {
                    "0"
                }
            ) {
                null
            } else {
                f["proxyOnlyKotlin"] == "1"
            }
        }
        if (profileOrNull == null) {
            return Plan.Failure(appContext.getString(R.string.select_config_first))
        }
        val profile = profileOrNull
        if (perAppConfig) {
            return planPerAppConfig(profile, settingsNow)
        }
        profile.ikev2Settings()?.let { return Plan.Ikev2(profile.name, it) }
        if (profile.isGeph && !gephSupported) {
            return Plan.Failure(appContext.getString(R.string.geph_missing))
        }
        val kind = preflightKind
        val configJson = try {
            if (kind == VpnManager.KIND_CROSS_CHAIN) buildCrossChainWrapper(profile)
            else engineConfigOf(profile, resolveServers = kind == VpnManager.KIND_XRAY)
        } catch (e: Exception) {
            return Plan.Failure(messageFor(e))
        }
        dev.cluvex.zedsecure.domain.config.ImportedListeners.report(profile)
        val settings = settingsRepository.settings.value

        // Final proxyOnly is AND with the start-plan gate above:
        // either side saying no forces the TUN path (fail-closed).
        val proxyOnly = (RustBrain.brainCall(
            "proxy_only",
            "allowProxyOnly=${if (allowProxyOnly) 1 else 0}\nrunMode=${settings.runMode.name}\nkind=$kind",
        )?.let { it == "1" } ?: (allowProxyOnly && settings.runMode == RunMode.ProxyOnly &&
            (kind == VpnManager.KIND_XRAY || kind in PROXY_ENGINES))) &&
            (rustProxyOnlyKotlin ?: true)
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
        val sensitiveAllowed = SecurityGuard.sensitiveFeaturesAllowed(appContext)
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
                lan = if (lanShareGate(settings, carrier = false, sensitiveAllowed)) settings.lanShare(dev.cluvex.zedsecure.platform.LanAddresses.ipv4().firstOrNull()) else null,
            ).json
        } catch (e: dev.cluvex.zedsecure.domain.config.PerAppConfigRouting.Unsupported) {
            return Plan.Failure(appContext.getString(R.string.per_app_config_unsupported, e.profileName))
        } catch (e: Exception) {
            return Plan.Failure(messageFor(e))
        }
        // Rust-first (3.4.57, op m15o_per_app_config_gate):
        // post-check after the sing-box config built. Flags and
        // the route count only; package names and route profile
        // ids never cross the wire. Unsupported/failed profiles
        // already returned Failure above, so both flags are 0
        // here. Block is OR fail-closed: a well-formed Rust
        // reply that is not exactly the active sing-box TUN
        // shape (proxyOnly off, strictRoute and IPv6 capture on,
        // LAN only when sensitive features are allowed, no
        // direct outbound) fails the whole start instead of
        // rerouting apps. Null/malformed wire falls back to the
        // Kotlin plan below unchanged.
        val rustPerAppBlock = RustGate36.fields(
            "m15o_per_app_config_gate",
            "perAppConfigEnabled=${RustGate36.flag(settings.perAppConfigEnabled)}\n" +
                "perAppConfigRouteCount=${settings.perAppConfigRoutes.size}\n" +
                "anyProfileUnsupported=0\nanyConversionFailed=0\n" +
                "sensitiveFeaturesAllowed=${RustGate36.flag(sensitiveAllowed)}",
        )?.let { f ->
            if (f.keys != setOf(
                    "active", "action", "proxyOnly", "strictRoute",
                    "ipv6Capture", "lanAllowed", "directOutbound",
                ) ||
                f["active"] !in setOf("0", "1") ||
                f["action"] !in setOf("normal_plan", "fail_whole_start", "sing_box_tun") ||
                f["proxyOnly"] !in setOf("0", "1") ||
                f["strictRoute"] !in setOf("0", "1") ||
                f["ipv6Capture"] !in setOf("0", "1") ||
                f["lanAllowed"] !in setOf("0", "1") ||
                f["directOutbound"] !in setOf("0", "1")
            ) {
                null
            } else {
                f["active"] != "1" ||
                    f["action"] != "sing_box_tun" ||
                    f["proxyOnly"] != "0" ||
                    f["strictRoute"] != "1" ||
                    f["ipv6Capture"] != "1" ||
                    f["lanAllowed"] != (if (sensitiveAllowed) "1" else "0") ||
                    f["directOutbound"] != "0"
            }
        }
        if (rustPerAppBlock == true) {
            return Plan.Failure(appContext.getString(R.string.config_invalid))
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

    private fun messageFor(e: Exception): String {
        // Rust-first (3.4.56, op m15o_plan_failure_message):
        // only the exception category crosses the wire, never
        // its message, profile name or any secret. Rust returns
        // the string-resource key; it selects the branch below
        // only on exact equality with the Kotlin key for this
        // category. Null/malformed/disagreeing wire falls back
        // to the Kotlin key, so the shown message is unchanged.
        val category = when (e) {
            is UnsupportedTransportException -> "UnsupportedTransport"
            is dev.cluvex.zedsecure.crypto.ZsxLegacyException -> "ZsxLegacy"
            is dev.cluvex.zedsecure.crypto.ZsxExpiredException -> "ZsxExpired"
            is dev.cluvex.zedsecure.data.config.ProxyChainMemberMissingException ->
                "ProxyChainMemberMissing"
            is dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException ->
                if (e.reason ==
                    dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.CARRIER
                ) {
                    "CrossChainCarrier"
                } else {
                    "CrossChainDialer"
                }
            is dev.cluvex.zedsecure.data.config.CrossChainUdpUnsupportedException ->
                "CrossChainUdpUnsupported"
            is dev.cluvex.zedsecure.domain.config.UdpHopUnsupportedException ->
                "UdpHopUnsupported"
            is dev.cluvex.zedsecure.domain.config.ServerlessHopException ->
                when (e.reason) {
                    dev.cluvex.zedsecure.domain.config.ServerlessHopException.Reason.NotFirst ->
                        "ServerlessNotFirst"
                    dev.cluvex.zedsecure.domain.config.ServerlessHopException.Reason.NoServer ->
                        "ServerlessNoServer"
                    dev.cluvex.zedsecure.domain.config.ServerlessHopException.Reason.NoDirectOutbound ->
                        "ServerlessNoDirect"
                }
            is GephNoSecretException -> "GephNoSecret"
            is dev.cluvex.zedsecure.domain.config.AutoSelectNoMembersException ->
                if (e.excluded > 0) "AutoSelectAllExcluded" else "AutoSelectNoMembers"
            else -> "Other"
        }
        val kotlinKey = when (category) {
            "UnsupportedTransport" -> "transport_unsupported"
            "ZsxLegacy" -> "zsx_legacy"
            "ZsxExpired" -> "zsx_expired"
            "ProxyChainMemberMissing" -> "chain_member_missing"
            "CrossChainCarrier" -> "crosschain_bad_carrier"
            "CrossChainDialer" -> "crosschain_bad_dialer"
            "CrossChainUdpUnsupported" -> "crosschain_udp_unsupported"
            "UdpHopUnsupported" -> "chain_udp_hop_unsupported"
            "ServerlessNotFirst" -> "chain_serverless_not_first"
            "ServerlessNoServer" -> "chain_serverless_no_server"
            "ServerlessNoDirect" -> "chain_serverless_no_direct"
            "GephNoSecret" -> "geph_no_secret"
            "AutoSelectAllExcluded" -> "auto_all_excluded"
            "AutoSelectNoMembers" -> "auto_no_members"
            else -> "config_invalid"
        }
        val rustKey = RustBrain.brainCall("m15o_plan_failure_message", category)
            ?.trim()
            ?.takeIf { it == kotlinKey }
        return when (rustKey ?: kotlinKey) {
            "transport_unsupported" -> appContext.getString(
                R.string.transport_unsupported,
                (e as UnsupportedTransportException).transport,
            )
            "zsx_legacy" -> appContext.getString(R.string.zsx_legacy)
            "zsx_expired" -> appContext.getString(R.string.zsx_expired)
            "chain_member_missing" -> appContext.getString(
                R.string.chain_member_missing,
                (e as dev.cluvex.zedsecure.data.config.ProxyChainMemberMissingException)
                    .missing.joinToString(", "),
            )
            "crosschain_bad_carrier" -> appContext.getString(
                R.string.crosschain_bad_carrier,
                (e as dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException).engine,
            )
            "crosschain_bad_dialer" -> appContext.getString(
                R.string.crosschain_bad_dialer,
                (e as dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException).engine,
            )
            "crosschain_udp_unsupported" -> appContext.getString(
                R.string.crosschain_udp_unsupported,
                (e as dev.cluvex.zedsecure.data.config.CrossChainUdpUnsupportedException)
                    .protocol,
                (e as dev.cluvex.zedsecure.data.config.CrossChainUdpUnsupportedException)
                    .carrier,
            )
            "chain_udp_hop_unsupported" -> appContext.getString(
                R.string.chain_udp_hop_unsupported,
                (e as dev.cluvex.zedsecure.domain.config.UdpHopUnsupportedException).member,
                (e as dev.cluvex.zedsecure.domain.config.UdpHopUnsupportedException).previous,
            )
            "chain_serverless_not_first" ->
                appContext.getString(R.string.chain_serverless_not_first)
            "chain_serverless_no_server" ->
                appContext.getString(R.string.chain_serverless_no_server)
            "chain_serverless_no_direct" ->
                appContext.getString(R.string.chain_serverless_no_direct)
            "geph_no_secret" -> appContext.getString(R.string.geph_no_secret)
            "auto_all_excluded" -> appContext.getString(R.string.auto_all_excluded)
            "auto_no_members" -> appContext.getString(R.string.auto_no_members)
            else -> appContext.getString(R.string.config_invalid)
        }
    }

    fun engineKindOf(profile: VpnProfile): String {
        RustBrain.brainCall(
            "engine_kind",
            buildString {
                appendLine("geph=${if (profile.isGeph) 1 else 0}")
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
        profile.isGeph -> VpnManager.KIND_GEPH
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
                lan = if (lanShareGate(s, carrier = false, SecurityGuard.sensitiveFeaturesAllowed(appContext))) s.lanShare(dev.cluvex.zedsecure.platform.LanAddresses.ipv4().firstOrNull()) else null,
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
        // Rust-first (3.4.57, op m15o_cross_chain_gate): member
        // flags only; no profile name/id or config crosses the
        // wire. Failure is OR fail-closed: either the Kotlin
        // check or a well-formed Rust failure action throws, so
        // Rust can only add the block, never allow a Geph/Tor
        // pair Kotlin rejected. Null/malformed wire falls back
        // to the Kotlin checks alone.
        val torUpstreamProxySupported =
            dev.cluvex.zedsecure.core.tor.TorConfigBuilder.supportsUpstreamProxy(
                settingsRepository.settings.value,
            )
        val kotlinAction = when {
            inner.isGeph -> "failure_crosschain_bad_dialer"
            outer.isGeph -> "failure_crosschain_bad_carrier"
            inner.isTor && !torUpstreamProxySupported ->
                "failure_crosschain_bad_dialer"
            else -> "build_wrapper"
        }
        val rustAction = RustGate36.fields(
            "m15o_cross_chain_gate",
            "innerGeph=${RustGate36.flag(inner.isGeph)}\n" +
                "outerGeph=${RustGate36.flag(outer.isGeph)}\n" +
                "innerTor=${RustGate36.flag(inner.isTor)}\n" +
                "torUpstreamProxySupported=${RustGate36.flag(torUpstreamProxySupported)}",
        )?.let { f ->
            if (f.keys != setOf(
                    "action", "carrierLan", "carrierAppendHttpProxy",
                    "chainFallbackInnerKind", "chainFallbackOuterKind",
                ) ||
                f["action"] !in setOf(
                    "build_wrapper", "failure_crosschain_bad_dialer",
                    "failure_crosschain_bad_carrier",
                ) ||
                f["carrierLan"] != "0" ||
                f["carrierAppendHttpProxy"] != "0" ||
                f["chainFallbackInnerKind"] != VpnManager.KIND_AETHER ||
                f["chainFallbackOuterKind"] != VpnManager.KIND_PSIPHON
            ) {
                null
            } else {
                f["action"]
            }
        }
        val failureAction = when {
            kotlinAction != "build_wrapper" -> kotlinAction
            rustAction != null && rustAction != "build_wrapper" -> rustAction
            else -> null
        }
        if (failureAction == "failure_crosschain_bad_carrier") {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.CARRIER, outer.name,
            )
        }
        if (failureAction != null) {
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
        ).let { options ->
            val sensitiveAllowed = SecurityGuard.sensitiveFeaturesAllowed(appContext)
            val lanAllowed = lanShareGate(this, carrier, sensitiveAllowed)
            val blockDot = blockDotPort853Gate(carrier)
            if (carrier) {
                options.copy(
                    lan = if (lanAllowed) options.lan else null,
                    appendHttpProxy = false,
                    blockDotPort853 = blockDot,
                )
            } else {
                options.copy(
                    blockDotPort853 = blockDot,
                    lan = if (lanAllowed) lanShare(dev.cluvex.zedsecure.platform.LanAddresses.ipv4().firstOrNull()) else null,
                )
            }
        }
    }

    /**
     * Rust-first (3.4.57, op m15o_lan_share_gate) for every LAN
     * point in this planner (per-app config, sing-box device
     * options, buildOptions incl. the carrier strip). Only
     * usernamePresent and passwordLength cross the wire, never
     * the username or password. AND fail-closed: LAN sharing
     * needs both the Kotlin gate and a well-formed Rust allow,
     * so Rust can only turn sharing off. Null/malformed wire
     * falls back to the Kotlin gate; lanShare() itself still
     * re-checks before building the share.
     */
    private fun lanShareGate(
        settings: AppSettings,
        carrier: Boolean,
        sensitiveAllowed: Boolean,
    ): Boolean {
        val kotlinAllowed = settings.proxySharing &&
            settings.socksUsername.isNotBlank() &&
            settings.socksPassword.length >= 16 &&
            sensitiveAllowed && !carrier
        val rustAllowed = RustGate36.fields(
            "m15o_lan_share_gate",
            "proxySharing=${RustGate36.flag(settings.proxySharing)}\n" +
                "usernamePresent=${RustGate36.flag(settings.socksUsername.isNotBlank())}\n" +
                "passwordLength=${settings.socksPassword.length}\n" +
                "sensitiveFeaturesAllowed=${RustGate36.flag(sensitiveAllowed)}\n" +
                "carrier=${RustGate36.flag(carrier)}\n" +
                "appendHttpProxy=${RustGate36.flag(settings.appendHttpProxy)}",
        )?.let { f ->
            if (f.keys != setOf("lanShare", "authMandatory", "appendHttpProxy") ||
                f["lanShare"] !in setOf("0", "1") ||
                f["authMandatory"] != "1" ||
                f["appendHttpProxy"] != if (settings.appendHttpProxy && !carrier) "1" else "0"
            ) {
                null
            } else {
                f["lanShare"] == "1"
            }
        }
        return kotlinAllowed && (rustAllowed ?: true)
    }

    /**
     * Rust-first (3.4.57, op m15o_private_dns_gate), only the
     * blockDotPort853 part of buildOptions; the startTunnel
     * block gate lives in the service. Synthetic networks only
     * (host-presence flag as "h", never the hostname) and an
     * empty acknowledgement, matching current policy. The Rust
     * value is used only on exact equality of all five outputs
     * with the Kotlin expectation; null/malformed/disagreeing
     * wire falls back to PrivateDns.isActive && !carrier.
     */
    private fun blockDotPort853Gate(carrier: Boolean): Boolean {
        val kotlinActive = PrivateDns.isActive(appContext)
        val kotlinBlock = kotlinActive && !carrier
        val snapshot = PrivateDns.snapshotLines(appContext)
            .lineSequence()
            .filter { it.isNotBlank() }
            .toList()
        val networks = snapshot.joinToString(";") { line ->
            val f = line.split('|')
            "${f.getOrElse(0) { "0" }}:${f.getOrElse(1) { "0" }}:" +
                "${f.getOrElse(2) { "0" }}:${if (f.getOrElse(3) { "0" } == "1") "h" else ""}"
        }
        val manualHostPresent = Build.VERSION.SDK_INT >= 28 && snapshot.any { line ->
            val f = line.split('|')
            f.getOrElse(0) { "0" } != "1" &&
                f.getOrElse(2) { "0" } == "1" &&
                f.getOrElse(3) { "0" } == "1"
        }
        val expected = mapOf(
            "active" to if (kotlinActive) "1" else "0",
            "manualHost" to if (manualHostPresent) "h" else "",
            "acknowledged" to "0",
            "action" to if (kotlinActive) "block_fail_closed" else "allow",
            "blockDotPort853" to if (kotlinBlock) "1" else "0",
        )
        val rustBlock = RustGate36.fields(
            "m15o_private_dns_gate",
            "sdk=${Build.VERSION.SDK_INT}\nnetworks=$networks\n" +
                "proxyOnly=0\nacknowledgedHost=\n" +
                "carrier=${RustGate36.flag(carrier)}",
        )?.takeIf { it == expected }?.let { it["blockDotPort853"] == "1" }
        return rustBlock ?: kotlinBlock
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
