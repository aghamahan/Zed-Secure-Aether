package dev.cluvex.zedsecure.data.settings

import android.content.Context
import android.content.SharedPreferences
import dev.cluvex.zedsecure.domain.model.languageTagForStoredName
import dev.cluvex.zedsecure.domain.ai.AiSettings
import dev.cluvex.zedsecure.domain.model.AppDesign
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.domain.model.BentoPrefs
import dev.cluvex.zedsecure.domain.model.GlassPrefs
import dev.cluvex.zedsecure.domain.model.NoirPrefs
import dev.cluvex.zedsecure.domain.model.DomainStrategy
import dev.cluvex.zedsecure.domain.model.FragmentPackets
import dev.cluvex.zedsecure.domain.model.GeoFilesSource
import dev.cluvex.zedsecure.domain.model.HevLogLevel
import dev.cluvex.zedsecure.domain.model.LogLevel
import dev.cluvex.zedsecure.domain.model.OutboundDomainResolve
import dev.cluvex.zedsecure.domain.model.RoutingMode
import dev.cluvex.zedsecure.domain.model.RulesetItem
import dev.cluvex.zedsecure.domain.model.RunMode
import dev.cluvex.zedsecure.domain.model.ThemeMode
import dev.cluvex.zedsecure.domain.model.VpnBypassLan
import dev.cluvex.zedsecure.domain.model.VpnInterfaceAddress
import dev.cluvex.zedsecure.domain.model.XudpQuic
import dev.cluvex.zedsecure.core.SecretBox
import dev.cluvex.zedsecure.platform.rustBrainField
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.updateAndGet
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json

class SettingsRepository(context: Context) {
    private val prefs: SharedPreferences = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _settings = MutableStateFlow(read())
    val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    // Rust-first (3.4.55, op final8_feature_migration_flags): only
    // guard bits and legacy-match tokens cross the wire (a custom
    // direct-DNS value or unknown design name never does). Null or
    // malformed wire, or any field disagreeing with the Kotlin
    // migration below, falls back to that Kotlin body unchanged.
    private fun migrationFlags(d: AppSettings): Map<String, String>? {
        val routingGuard = prefs.getBoolean(KEY_ROUTING_DEFAULTS_MIGRATED, false)
        val hevGuard = prefs.getBoolean(KEY_HEV_DEFAULT, false)
        val safety1 = prefs.getBoolean(KEY_SAFETY_DEFAULTS_V1, false)
        val safety2 = prefs.getBoolean(KEY_SAFETY_DEFAULTS_V2, false)
        val direct = prefs.getString("direct_dns", null)
        val strategy = prefs.getString("domain_strategy", null)
        val rendezvous = prefs.getString("tor_rendezvous", null)
        val design = prefs.getString("app_design", null)
        val kill = prefs.getBoolean("kill_switch", d.killSwitch)
        val chain = prefs.getBoolean("chain_fallback", d.chainFallbackEnabled)
        val zeptun = prefs.getBoolean("use_zeptun", d.useZepTun)
        val routingMigrated = prefs.getBoolean("routing_migrated", d.routingMigrated)
        val routingSeeded = prefs.getBoolean("routing_seeded", d.routingSeeded)
        fun bit(v: Boolean) = if (v) "1" else "0"
        val out = rustBrainCall(
            "final8_feature_migration_flags",
            "routing_defaults_migrated=${bit(routingGuard)}" +
                "\nhev_default_tun=${bit(hevGuard)}" +
                "\nsafety_defaults_v1=${bit(safety1)}" +
                "\nsafety_defaults_v2=${bit(safety2)}" +
                "\napp_design=" + when (design) {
                    null -> ""
                    "Bento", "Pixel", "Old", "Glass", "Noir" -> design
                    else -> "Unknown"
                } +
                "\ndirect_dns=" + when (direct) {
                    null -> ""
                    LEGACY_DIRECT_DNS -> LEGACY_DIRECT_DNS
                    else -> "other"
                } +
                "\ndomain_strategy=" + when (strategy) {
                    null -> ""
                    DomainStrategy.IpIfNonMatch.name -> strategy
                    else -> "other"
                } +
                "\ntor_rendezvous=" + when (rendezvous) {
                    null -> ""
                    LEGACY_RENDEZVOUS -> LEGACY_RENDEZVOUS
                    else -> "other"
                } +
                "\nkill_switch=${bit(kill)}" +
                "\nchain_fallback=${bit(chain)}" +
                "\nuse_zeptun=${bit(zeptun)}" +
                "\nrouting_migrated=${bit(routingMigrated)}" +
                "\nrouting_seeded=${bit(routingSeeded)}",
        ) ?: return null
        val fields = mutableMapOf<String, String>()
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) return null
        }
        val writeDirect = !routingGuard && direct == LEGACY_DIRECT_DNS
        val writeStrategy = !routingGuard && strategy == DomainStrategy.IpIfNonMatch.name
        val writeRendezvous = !routingGuard && rendezvous == LEGACY_RENDEZVOUS
        val writeDesign = design != AppDesign.Noir.name
        val anyWrite = writeDirect || writeStrategy || writeRendezvous || !routingGuard ||
            !hevGuard || !safety2 || !safety1 || writeDesign
        val expected = mapOf(
            "stage" to "flags",
            "execute_kotlin" to "1",
            "design" to "noir",
            "feature_deleted" to "0",
            "flag_off_preserves_feature" to "1",
            "old_values_readable" to "1",
            "any_write" to bit(anyWrite),
            "write_direct_dns" to if (writeDirect) d.directDns else "none",
            "write_domain_strategy" to if (writeStrategy) d.domainStrategy.name else "none",
            "write_tor_rendezvous" to if (writeRendezvous) d.torSnowflakeRendezvous else "none",
            "mark_routing_defaults_migrated" to bit(!routingGuard),
            "write_use_zeptun" to if (!hevGuard) "0" else "none",
            "mark_hev_default_tun" to bit(!hevGuard),
            "write_chain_fallback" to if (!safety2) "1" else "none",
            "mark_safety_defaults_v2" to bit(!safety2),
            "write_kill_switch" to if (!safety1) "1" else "none",
            "mark_safety_defaults_v1" to bit(!safety1),
            "write_app_design" to if (writeDesign) AppDesign.Noir.name else "none",
            "unknown_design_migrated" to bit(
                writeDesign && design != null &&
                    design !in setOf("Bento", "Pixel", "Old", "Glass", "Noir", ""),
            ),
            "effective_kill_switch" to bit(if (!safety1) true else kill),
            "effective_chain_fallback" to bit(if (!safety2) true else chain),
            "effective_use_zeptun" to bit(if (!hevGuard) false else zeptun),
            "routing_migrated" to bit(routingMigrated),
            "routing_seeded" to bit(routingSeeded),
        )
        return if (fields == expected) fields else null
    }

    // Rust-first (3.4.55, op m15_settings_storage_migration);
    // stored DNS/rendezvous/design cross as legacy/other markers
    // only. Null/malformed wire, or a put-plan disagreeing with
    // the Kotlin plan, returns null and read() falls back to the
    // final8/Kotlin migration, so a bad reply cannot change DNS,
    // the kill switch or chain fallback.
    private fun storageMigrationPuts(d: AppSettings): List<String>? {
        val routingMigrated = prefs.getBoolean(KEY_ROUTING_DEFAULTS_MIGRATED, false)
        val hevDefault = prefs.getBoolean(KEY_HEV_DEFAULT, false)
        val safetyV2 = prefs.getBoolean(KEY_SAFETY_DEFAULTS_V2, false)
        val safetyV1 = prefs.getBoolean(KEY_SAFETY_DEFAULTS_V1, false)
        val storedDirectDns = prefs.getString("direct_dns", null)
        val storedDomainStrategy = prefs.getString("domain_strategy", null)
        val storedTorRendezvous = prefs.getString("tor_rendezvous", null)
        val storedAppDesign = prefs.getString("app_design", null)
        val kotlinPuts = buildList {
            if (!routingMigrated) {
                if (storedDirectDns == LEGACY_DIRECT_DNS) add("put=direct_dns\t${d.directDns}")
                if (storedDomainStrategy == DomainStrategy.IpIfNonMatch.name) {
                    add("put=domain_strategy\t${d.domainStrategy.name}")
                }
                if (storedTorRendezvous == LEGACY_RENDEZVOUS) {
                    add("put=tor_rendezvous\t${d.torSnowflakeRendezvous}")
                }
                add("put=$KEY_ROUTING_DEFAULTS_MIGRATED\t1")
            }
            if (!hevDefault) {
                add("put=use_zeptun\t0")
                add("put=$KEY_HEV_DEFAULT\t1")
            }
            if (!safetyV2) {
                add("put=chain_fallback\t1")
                add("put=$KEY_SAFETY_DEFAULTS_V2\t1")
            }
            if (!safetyV1) {
                add("put=kill_switch\t1")
                add("put=$KEY_SAFETY_DEFAULTS_V1\t1")
            }
            if (storedAppDesign != AppDesign.Noir.name) {
                add("put=app_design\t${AppDesign.Noir.name}")
            }
        }
        fun flag(value: Boolean) = if (value) 1 else 0
        fun marker(value: String?, legacy: String) = when (value) {
            null -> ""
            legacy -> legacy
            else -> "other"
        }
        val rustPuts = rustBrainCall(
            "m15_settings_storage_migration",
            "$KEY_ROUTING_DEFAULTS_MIGRATED=${flag(routingMigrated)}\n" +
                "direct_dns=${marker(storedDirectDns, LEGACY_DIRECT_DNS)}\n" +
                "domain_strategy=${marker(storedDomainStrategy, DomainStrategy.IpIfNonMatch.name)}\n" +
                "tor_rendezvous=${marker(storedTorRendezvous, LEGACY_RENDEZVOUS)}\n" +
                "$KEY_HEV_DEFAULT=${flag(hevDefault)}\n" +
                "$KEY_SAFETY_DEFAULTS_V2=${flag(safetyV2)}\n" +
                "$KEY_SAFETY_DEFAULTS_V1=${flag(safetyV1)}\n" +
                "app_design=${marker(storedAppDesign, AppDesign.Noir.name)}",
        )?.split('\n') ?: return null
        return if (rustPuts == kotlinPuts.ifEmpty { listOf("put=") }) kotlinPuts else null
    }

    private fun read(): AppSettings {
        val d = AppSettings(directDns = "localhost")
        val flags = migrationFlags(d)
        val storagePuts = storageMigrationPuts(d)
        if (storagePuts != null) {
            // Rust-first (3.4.55, op m15_settings_storage_migration);
            // Kotlin only executes the validated puts, keeping the
            // separate section edits of the Kotlin migration.
            val booleanKeys = setOf(
                KEY_ROUTING_DEFAULTS_MIGRATED, "use_zeptun", KEY_HEV_DEFAULT,
                "chain_fallback", KEY_SAFETY_DEFAULTS_V2,
                "kill_switch", KEY_SAFETY_DEFAULTS_V1,
            )
            val sections = listOf(
                setOf("direct_dns", "domain_strategy", "tor_rendezvous", KEY_ROUTING_DEFAULTS_MIGRATED),
                setOf("use_zeptun", KEY_HEV_DEFAULT),
                setOf("chain_fallback", KEY_SAFETY_DEFAULTS_V2),
                setOf("kill_switch", KEY_SAFETY_DEFAULTS_V1),
                setOf("app_design"),
            )
            for (section in sections) {
                val sectionPuts = storagePuts.mapNotNull { line ->
                    val fields = line.removePrefix("put=").takeIf { it != line }?.split('\t')
                    if (fields?.size == 2 && fields[0] in section) fields[0] to fields[1] else null
                }
                if (sectionPuts.isEmpty()) continue
                val edit = prefs.edit()
                for ((key, value) in sectionPuts) {
                    if (key in booleanKeys) edit.putBoolean(key, value == "1")
                    else edit.putString(key, value)
                }
                edit.apply()
            }
        } else if (flags != null) {
            // Rust-first (3.4.55, op final8_feature_migration_flags);
            // Kotlin only executes the validated writes, in order.
            if (flags.getValue("mark_routing_defaults_migrated") == "1") {
                val edit = prefs.edit()
                if (flags.getValue("write_direct_dns") != "none") {
                    edit.putString("direct_dns", flags.getValue("write_direct_dns"))
                }
                if (flags.getValue("write_domain_strategy") != "none") {
                    edit.putString("domain_strategy", flags.getValue("write_domain_strategy"))
                }
                if (flags.getValue("write_tor_rendezvous") != "none") {
                    edit.putString("tor_rendezvous", flags.getValue("write_tor_rendezvous"))
                }
                edit.putBoolean(KEY_ROUTING_DEFAULTS_MIGRATED, true).apply()
            }
            if (flags.getValue("mark_hev_default_tun") == "1") {
                prefs.edit().putBoolean("use_zeptun", false).putBoolean(KEY_HEV_DEFAULT, true).apply()
            }
            if (flags.getValue("mark_safety_defaults_v2") == "1") {
                prefs.edit().putBoolean("chain_fallback", true)
                    .putBoolean(KEY_SAFETY_DEFAULTS_V2, true).apply()
            }
            if (flags.getValue("mark_safety_defaults_v1") == "1") {
                prefs.edit().putBoolean("kill_switch", true)
                    .putBoolean(KEY_SAFETY_DEFAULTS_V1, true).apply()
            }
            if (flags.getValue("write_app_design") != "none") {
                prefs.edit().putString("app_design", AppDesign.Noir.name).apply()
            }
        } else {
        if (!prefs.getBoolean(KEY_ROUTING_DEFAULTS_MIGRATED, false)) {
            val edit = prefs.edit()
            if (prefs.getString("direct_dns", null) == LEGACY_DIRECT_DNS) edit.putString("direct_dns", d.directDns)
            if (prefs.getString("domain_strategy", null) == DomainStrategy.IpIfNonMatch.name) {
                edit.putString("domain_strategy", d.domainStrategy.name)
            }
            if (prefs.getString("tor_rendezvous", null) == LEGACY_RENDEZVOUS) edit.putString("tor_rendezvous", d.torSnowflakeRendezvous)
            edit.putBoolean(KEY_ROUTING_DEFAULTS_MIGRATED, true).apply()
        }
        if (!prefs.getBoolean(KEY_HEV_DEFAULT, false)) {
            prefs.edit().putBoolean("use_zeptun", false).putBoolean(KEY_HEV_DEFAULT, true).apply()
        }
        if (!prefs.getBoolean(KEY_SAFETY_DEFAULTS_V2, false)) {
            // Auto-fallback on by default (3.4.0): a blocked Aether
            // handshake escalates once to the Psiphon carrier instead
            // of surfacing a dead connection. One-time, so turning
            // it off in settings afterwards sticks.
            prefs.edit().putBoolean("chain_fallback", true)
                .putBoolean(KEY_SAFETY_DEFAULTS_V2, true).apply()
        }
        if (!prefs.getBoolean(KEY_SAFETY_DEFAULTS_V1, false)) {
            // Kill switch on by default: a dropped tunnel must not fall
            // back to direct traffic. One-time, so turning it off in
            // settings afterwards sticks.
            prefs.edit().putBoolean("kill_switch", true)
                .putBoolean(KEY_SAFETY_DEFAULTS_V1, true).apply()
        }
        // Noir-only migration: any stored design that is not Noir
        // (Bento/Pixel/Old/Glass/Portal or unset) becomes Noir.
        if (prefs.getString("app_design", null) != AppDesign.Noir.name) {
            prefs.edit().putString("app_design", AppDesign.Noir.name).apply()
        }
        }
        return AppSettings(

            themeMode = prefs.enum("theme_mode", d.themeMode),
            dynamicColor = prefs.getBoolean("dynamic_color", d.dynamicColor),
            accentColor = prefs.getInt("accent_color", d.accentColor),
            colorStyle = prefs.enum("color_style", d.colorStyle),
            colorContrast = prefs.enum("color_contrast", d.colorContrast),
            appDesign = prefs.enum("app_design", d.appDesign),
            amoledBlack = prefs.getBoolean("amoled_black", d.amoledBlack),
            language = prefs.enum("language", d.language),

            customDownloadColor = prefs.argb("custom_color_download"),
            customUploadColor = prefs.argb("custom_color_upload"),
            customDownloadTileColor = prefs.argb("custom_color_download_tile"),
            customUploadTileColor = prefs.argb("custom_color_upload_tile"),
            customConnectColor = prefs.argb("custom_color_connect"),
            customConnectedColor = prefs.argb("custom_color_connected"),
            customTapHintColor = prefs.argb("custom_color_tap_hint"),
            customServerCardColor = prefs.argb("custom_color_server_card"),
            customServerActiveColor = prefs.argb("custom_color_server_active"),
            customConfigCardColor = prefs.argb("custom_color_config_card"),
            customConfigCardTextColor = prefs.argb("custom_color_config_card_text"),
            connectButtonStyle = prefs.enum("connect_button_style", d.connectButtonStyle),
            navBarStyle = prefs.enum("nav_bar_style", d.navBarStyle),
            navTabs = prefs.getString("nav_tabs", d.navTabs) ?: d.navTabs,
            regionCode = prefs.getString("region_code", d.regionCode) ?: d.regionCode,
            themeProfileId = prefs.getString("theme_profile_id", null),
            cardCornerStyle = prefs.enum("card_corner_style", d.cardCornerStyle),
            listDensity = prefs.enum("list_density", d.listDensity),
            uiFontScale = prefs.enum("ui_font_scale", d.uiFontScale),
            uiFont = prefs.enum("ui_font", d.uiFont),
            uiScale = prefs.uiScale(d.uiScale),
            showServerPing = prefs.getBoolean("show_server_ping", d.showServerPing),
            showServerUsage = prefs.getBoolean("show_server_usage", d.showServerUsage),
            monospaceAddress = prefs.getBoolean("monospace_address", d.monospaceAddress),
            speedInNotification = prefs.getBoolean("speed_notif", d.speedInNotification),
            liveNotification = prefs.getBoolean("live_notif", d.liveNotification),
            notifChip = prefs.enum("notif_chip", d.notifChip),
            notifStyle = prefs.enum("notif_style", d.notifStyle),
            onboardingVersion = prefs.getInt("onboarding_version", d.onboardingVersion),
            screenTransition = prefs.enum("screen_transition", d.screenTransition),
            confirmRemove = prefs.getBoolean("confirm_remove", d.confirmRemove),
            homeAfterSelect = prefs.getBoolean("home_after_select", d.homeAfterSelect),
            showTrafficTiles = prefs.getBoolean("traffic_tiles", d.showTrafficTiles),
            trafficTilesAboveHero = prefs.getBoolean("traffic_tiles_top", d.trafficTilesAboveHero),
            trafficTileSize = prefs.enum("traffic_tile_size", d.trafficTileSize),
            trafficCardStyle = prefs.enum("traffic_card_style", d.trafficCardStyle),
            doubleColumnDisplay = prefs.getBoolean("double_column", d.doubleColumnDisplay),
            groupAllDisplay = prefs.getBoolean("group_all", d.groupAllDisplay),
            reduceMotion = prefs.getBoolean("reduce_motion", d.reduceMotion),
            speedFabAtEnd = prefs.getBoolean("speed_fab_at_end", d.speedFabAtEnd),
            speedFabY = prefs.getFloat("speed_fab_y", d.speedFabY),
            verifiedOriginCode = prefs.str("checked_origin_code", d.verifiedOriginCode),
            verifiedOriginLabel = prefs.str("checked_origin_label", d.verifiedOriginLabel),

            runMode = prefs.enum("run_mode", d.runMode),

            enableIpv6 = prefs.getBoolean("ipv6", d.enableIpv6),
            preferIpv6 = prefs.getBoolean("prefer_ipv6", d.preferIpv6),
            useSystemCa = prefs.getBoolean("use_system_ca", d.useSystemCa),
            localDnsEnabled = prefs.getBoolean("local_dns", d.localDnsEnabled),
            fakeDnsEnabled = prefs.getBoolean("fake_dns", d.fakeDnsEnabled),
            vpnDns = prefs.str("vpn_dns", d.vpnDns),
            appendHttpProxy = prefs.getBoolean("append_http_proxy", d.appendHttpProxy),
            vpnBypassLan = prefs.enum("vpn_bypass_lan", d.vpnBypassLan),
            vpnInterfaceAddress = prefs.enum("vpn_iface_addr", d.vpnInterfaceAddress),
            vpnMtu = prefs.getInt("vpn_mtu", d.vpnMtu),
            useZepTun = prefs.getBoolean("use_zeptun", d.useZepTun),
            hevTunLogLevel = prefs.enum("hev_log_level", d.hevTunLogLevel),
            hevTunRwTimeout = prefs.str("hev_rw_timeout", d.hevTunRwTimeout),

            sniffingEnabled = prefs.getBoolean("sniffing", d.sniffingEnabled),
            routeOnly = prefs.getBoolean("route_only", d.routeOnly),
            enableLocalProxy = prefs.getBoolean("enable_local_proxy", d.enableLocalProxy),
            proxySharing = prefs.getBoolean("proxy_sharing", d.proxySharing),
            dynamicSocksPort = prefs.getBoolean("dynamic_socks_port", d.dynamicSocksPort),
            socksPort = prefs.getInt("socks_port", d.socksPort),
            localProxyPort = prefs.getInt("local_proxy_port", d.localProxyPort),
            socksUsername = prefs.str("socks_username", d.socksUsername),
            socksPassword = prefs.sealedStr("socks_password", d.socksPassword),
            lanShareAuth = true,
            socksEnableUdp = prefs.getBoolean("socks_udp", d.socksEnableUdp),
            remoteDns = prefs.str("remote_dns", d.remoteDns),
            directDns = prefs.str("direct_dns", d.directDns),
            dnsHosts = prefs.str("dns_hosts", d.dnsHosts),
            logLevel = prefs.enum("log_level", d.logLevel),
            outboundDomainResolve = prefs.enum("outbound_resolve", d.outboundDomainResolve),

            domainStrategy = prefs.enum("domain_strategy", d.domainStrategy),
            routingMode = prefs.enum("routing_mode", d.routingMode),
            blockAds = prefs.getBoolean("block_ads", d.blockAds),
            customProxyRules = prefs.str("custom_proxy_rules", d.customProxyRules),
            customDirectRules = prefs.str("custom_direct_rules", d.customDirectRules),
            customBlockRules = prefs.str("custom_block_rules", d.customBlockRules),
            rulesets = prefs.rulesets("rulesets", d.rulesets),
            routingMigrated = prefs.getBoolean("routing_migrated", d.routingMigrated),
            routingSeeded = prefs.getBoolean("routing_seeded", d.routingSeeded),

            perAppProxyEnabled = prefs.getBoolean("per_app", d.perAppProxyEnabled),
            perAppBypassMode = prefs.getBoolean("per_app_bypass", d.perAppBypassMode),
            perAppPackages = prefs.getStringSet("per_app_set", null) ?: d.perAppPackages,
            perAppConfigEnabled = prefs.getBoolean("per_app_config", d.perAppConfigEnabled),
            perAppConfigRoutes = prefs.perAppRoutes("per_app_config_routes", d.perAppConfigRoutes),

            singBoxMuxEnabled = prefs.getBoolean("sb_mux", d.singBoxMuxEnabled),
            singBoxMuxProtocol = prefs.enum("sb_mux_protocol", d.singBoxMuxProtocol),
            singBoxMuxMaxConnections = prefs.getInt("sb_mux_connections", d.singBoxMuxMaxConnections),
            singBoxMuxPadding = prefs.getBoolean("sb_mux_padding", d.singBoxMuxPadding),
            singBoxBrutalEnabled = prefs.getBoolean("sb_brutal", d.singBoxBrutalEnabled),
            singBoxBrutalUpMbps = prefs.getInt("sb_brutal_up", d.singBoxBrutalUpMbps),
            singBoxBrutalDownMbps = prefs.getInt("sb_brutal_down", d.singBoxBrutalDownMbps),
            singBoxTlsFragment = prefs.getBoolean("sb_tls_fragment", d.singBoxTlsFragment),
            singBoxTlsRecordFragment = prefs.getBoolean("sb_record_fragment", d.singBoxTlsRecordFragment),
            singBoxUtlsFingerprint = prefs.getString("sb_utls", d.singBoxUtlsFingerprint) ?: d.singBoxUtlsFingerprint,
            singBoxUdpOverTcp = prefs.getBoolean("sb_uot", d.singBoxUdpOverTcp),
            singBoxTunStack = prefs.enum("sb_stack", d.singBoxTunStack),
            singBoxStrictRoute = prefs.getBoolean("sb_strict_route", d.singBoxStrictRoute),
            singBoxStoreCache = prefs.getBoolean("sb_cache", d.singBoxStoreCache),
            singBoxNtpEnabled = prefs.getBoolean("sb_ntp", d.singBoxNtpEnabled),
            singBoxNtpServer = prefs.getString("sb_ntp_server", d.singBoxNtpServer) ?: d.singBoxNtpServer,
            muxEnabled = prefs.getBoolean("mux", d.muxEnabled),
            muxConcurrency = prefs.getInt("mux_concurrency", d.muxConcurrency),
            muxXudpConcurrency = prefs.getInt("mux_xudp_concurrency", d.muxXudpConcurrency),
            muxXudpQuic = prefs.enum("mux_xudp_quic", d.muxXudpQuic),

            fragmentEnabled = prefs.getBoolean("fragment", d.fragmentEnabled),
            fragmentPackets = prefs.enum("fragment_packets", d.fragmentPackets),
            fragmentLength = prefs.str("fragment_length", d.fragmentLength),
            fragmentInterval = prefs.str("fragment_interval", d.fragmentInterval),
            fragmentMaxSplit = prefs.getInt("fragment_maxsplit", d.fragmentMaxSplit),

            autoSelectCheckSeconds = prefs.getInt("auto_check_seconds", d.autoSelectCheckSeconds),
            autoSelectSweepMinutes = prefs.getInt("auto_sweep_minutes", d.autoSelectSweepMinutes),
            autoSelectSwitchMargin = prefs.getInt("auto_switch_margin", d.autoSelectSwitchMargin),
            autoSelectRetry = prefs.getBoolean("auto_retry", d.autoSelectRetry),
            autoSelectExcludedCountries = prefs.getString("auto_excluded_countries", null)
                ?.split(',')?.map { it.trim().uppercase() }?.filter { it.length == 2 }
                ?: d.autoSelectExcludedCountries,

            autoConnectOnBoot = prefs.getBoolean("auto_connect_boot", d.autoConnectOnBoot),
            delayTestUrl = prefs.str("delay_url", d.delayTestUrl),
            realPingConcurrency = prefs.getInt("real_ping_concurrency", d.realPingConcurrency),
            ipApiUrl = prefs.str("ip_api", d.ipApiUrl),
            useRealDelayForTests = prefs.getBoolean("real_delay", d.useRealDelayForTests),

            lastUpdateCheckMs = prefs.getLong("last_update_check", d.lastUpdateCheckMs),
            dismissedUpdateVersion = prefs.str("dismissed_update_version", d.dismissedUpdateVersion),
            dismissedUpdateAtMs = prefs.getLong("dismissed_update_at", d.dismissedUpdateAtMs),
            successfulConnections = prefs.getInt("successful_connections", d.successfulConnections),
            ratePromptLastShownMs = prefs.getLong("rate_prompt_last", d.ratePromptLastShownMs),
            rateNeverAsk = prefs.getBoolean("rate_never_ask", d.rateNeverAsk),

            geoFilesSource = prefs.enum("geo_source", d.geoFilesSource),
            geoSourceMatched = prefs.getBoolean("geo_source_matched", d.geoSourceMatched),

            autoUpdateSubscriptions = prefs.getBoolean("auto_sub", d.autoUpdateSubscriptions),
            subscriptionUpdateIntervalHours = prefs.getInt("sub_interval", d.subscriptionUpdateIntervalHours),
            autoTestAfterUpdate = prefs.getBoolean("auto_test_after_update", d.autoTestAfterUpdate),
            autoRemoveInvalidAfterTest = prefs.getBoolean("auto_remove_invalid", d.autoRemoveInvalidAfterTest),
            autoSortAfterTest = prefs.getBoolean("auto_sort_after_test", d.autoSortAfterTest),

            dnsGlobalResolverEnabled = prefs.getBoolean("dns_override", d.dnsGlobalResolverEnabled),
            dnsGlobalResolvers = prefs.str("dns_override_list", d.dnsGlobalResolvers),
            dnsPoolEnabled = prefs.getBoolean("dns_pool", d.dnsPoolEnabled),
            dnsPoolText = prefs.str("dns_pool_text", d.dnsPoolText),
            dnsPoolFullVerification = prefs.getBoolean("dns_pool_verify", d.dnsPoolFullVerification),
            remoteDnsMode = prefs.str("remote_dns_mode", d.remoteDnsMode),
            remoteDnsPrimary = prefs.str("remote_dns_primary", d.remoteDnsPrimary),
            remoteDnsFallback = prefs.str("remote_dns_fallback", d.remoteDnsFallback),
            dnsWorkerMode = prefs.str("dns_worker_mode", d.dnsWorkerMode),

            torBridgesMode = prefs.str("tor_bridges_mode", d.torBridgesMode),
            torBridgeTransport = prefs.str("tor_bridge_transport", d.torBridgeTransport),
            torOwnBridges = prefs.sealedStr("tor_own_bridges", d.torOwnBridges),
            torEntryNodes = prefs.str("tor_entry", d.torEntryNodes),
            torExitNodes = prefs.str("tor_exit", d.torExitNodes),
            torExcludeNodes = prefs.str("tor_exclude", d.torExcludeNodes),
            torExcludeExitNodes = prefs.str("tor_exclude_exit", d.torExcludeExitNodes),
            torStrictNodes = prefs.getBoolean("tor_strict", d.torStrictNodes),
            torVirtualAddrNetwork = prefs.str("tor_vaddr", d.torVirtualAddrNetwork),
            torHardwareAccel = prefs.getBoolean("tor_hwaccel", d.torHardwareAccel),
            torAvoidDiskWrites = prefs.getBoolean("tor_avoiddisk", d.torAvoidDiskWrites),
            torConnectionPadding = prefs.getBoolean("tor_padding", d.torConnectionPadding),
            torReducedConnectionPadding = prefs.getBoolean("tor_reduced_padding", d.torReducedConnectionPadding),
            torFascistFirewall = prefs.getBoolean("tor_fascist", d.torFascistFirewall),
            torNewCircuitPeriod = prefs.getInt("tor_new_circuit", d.torNewCircuitPeriod),
            torMaxCircuitDirtiness = prefs.getInt("tor_max_dirty", d.torMaxCircuitDirtiness),
            torDormantClientTimeout = prefs.getInt("tor_dormant", d.torDormantClientTimeout),
            torEnforceDistinctSubnets = prefs.getBoolean("tor_distinct", d.torEnforceDistinctSubnets),
            torTrackHostExits = prefs.getBoolean("tor_track_host", d.torTrackHostExits),
            torClientUseIPv4 = prefs.getBoolean("tor_ipv4", d.torClientUseIPv4),
            torClientUseIPv6 = prefs.getBoolean("tor_ipv6", d.torClientUseIPv6),
            torIsolateUid = prefs.getBoolean("tor_iso_uid", d.torIsolateUid),
            torIsolateDestAddr = prefs.getBoolean("tor_iso_addr", d.torIsolateDestAddr),
            torIsolateDestPort = prefs.getBoolean("tor_iso_port", d.torIsolateDestPort),
            torSnowflakeRendezvous = prefs.str("tor_rendezvous", d.torSnowflakeRendezvous),
            torSnowflakeStun = prefs.str("tor_stun", d.torSnowflakeStun),
            torEnabledBridges = prefs.str("tor_enabled_bridges", d.torEnabledBridges),
            torFakeSniEnabled = prefs.getBoolean("tor_fakesni", d.torFakeSniEnabled),
            torFakeSniHosts = prefs.str("tor_fakesni_hosts", d.torFakeSniHosts),

            sshCipher = prefs.str("ssh_cipher", d.sshCipher),
            sshCompression = prefs.getBoolean("ssh_compression", d.sshCompression),
            sshMaxChannels = prefs.getInt("ssh_max_channels", d.sshMaxChannels),

            killSwitch = prefs.getBoolean("kill_switch", d.killSwitch),

            bento = prefs.getString("bento_prefs", null)
                ?.let { runCatching { aiJson.decodeFromString(BentoPrefs.serializer(), it) }.getOrNull() }
                ?: d.bento,
            glass = prefs.getString("glass_prefs", null)
                ?.let { runCatching { aiJson.decodeFromString(GlassPrefs.serializer(), it) }.getOrNull() }
                ?: d.glass,
            noir = prefs.getString("noir_prefs", null)
                ?.let { runCatching { aiJson.decodeFromString(NoirPrefs.serializer(), it) }.getOrNull() }
                ?: d.noir,
            detectServerLocation = prefs.getBoolean("detect_server_location", d.detectServerLocation),
            localProxyAuth = prefs.getBoolean("local_proxy_auth", d.localProxyAuth),
            reconnectOnNetworkChange = prefs.getBoolean("reconnect_on_network_change", d.reconnectOnNetworkChange),
            chainFallbackEnabled = prefs.getBoolean("chain_fallback", d.chainFallbackEnabled),
            ephemeralMode = prefs.getBoolean("ephemeral_mode", d.ephemeralMode),
            allowScreenshots = prefs.getBoolean("allow_screenshots", d.allowScreenshots),

            ai = prefs.sealedStr("ai_settings", "").takeIf { it.isNotEmpty() }
                ?.let { runCatching { aiJson.decodeFromString(AiSettings.serializer(), it) }.getOrNull() }
                ?: d.ai,
        )
    }

    // 3.4.60: persistence runs on a single background thread with
    // latest-wins coalescing. Slider drags fire update() per tick;
    // each used to cross JNI and build ~100 SharedPreferences puts
    // (plus JSON encodes) on the main thread, which stuttered the
    // customize screen. In-memory state still updates synchronously;
    // only the disk write moves. Final state always wins, so an
    // ephemeral toggle can never be overwritten by a queued older
    // full persist.
    private val persistExecutor = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
        Thread(r, "settings-persist").apply { isDaemon = true }
    }
    private val persistScheduled = java.util.concurrent.atomic.AtomicBoolean(false)
    @Volatile private var pendingPersist: AppSettings? = null

    fun update(transform: (AppSettings) -> AppSettings) {
        // FIX: atomic read-transform-write; concurrent updates
        // (UI + connection counters) cannot lose each other.
        val next = _settings.updateAndGet(transform)
        dev.cluvex.zedsecure.core.EphemeralMode.enabled = next.ephemeralMode
        pendingPersist = next
        if (persistScheduled.compareAndSet(false, true)) {
            persistExecutor.execute {
                while (true) {
                    val latest = pendingPersist
                    pendingPersist = null
                    if (latest == null) {
                        persistScheduled.set(false)
                        // A writer may have raced the flag reset.
                        if (pendingPersist != null &&
                            persistScheduled.compareAndSet(false, true)
                        ) {
                            continue
                        }
                        break
                    }
                    persistDecision(latest)
                }
            }
        }
    }

    private fun persistDecision(next: AppSettings) {
        // Ephemeral mode: settings live in memory only. The toggle
        // itself is persisted so the mode survives a restart until
        // the user turns it off; nothing else is written.
        // Rust-first (3.4.55, op m15_settings_persist); only the
        // ephemeral flag crosses. Null/malformed wire, or a reply
        // disagreeing with Kotlin, falls back to Kotlin, so a bad
        // reply cannot persist ephemeral settings or skip the
        // forced LAN-share auth / legacy-key removal in persist().
        val expectedPersist = if (next.ephemeralMode) {
            mapOf("action" to "ephemeral_toggle_only", "put" to "ephemeral_mode=1")
        } else {
            mapOf(
                "action" to "persist_all",
                "forceLanShareAuth" to "1",
                "removeKeys" to "real_origin_code,real_origin_label",
            )
        }
        val rustPersist = rustBrainCall(
            "m15_settings_persist",
            "ephemeralMode=${if (next.ephemeralMode) 1 else 0}",
        )?.let { out ->
            val fields = mutableMapOf<String, String>()
            var malformed = false
            for (line in out.split('\n')) {
                val i = line.indexOf('=')
                if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                    malformed = true
                    break
                }
            }
            if (malformed) null else fields
        }
        val action = rustPersist?.takeIf { it == expectedPersist }
            ?.getValue("action")
            ?: expectedPersist.getValue("action")
        if (action == "ephemeral_toggle_only") {
            prefs.edit().putBoolean("ephemeral_mode", true).apply()
            return
        }
        persist(next)
    }

    private fun persist(s: AppSettings) {
        prefs.edit().apply {
            putString("theme_mode", s.themeMode.name)
            putBoolean("dynamic_color", s.dynamicColor)
            putInt("accent_color", s.accentColor)
            putString("color_style", s.colorStyle.name)
            putString("color_contrast", s.colorContrast.name)
            putString("app_design", s.appDesign.name)
            putBoolean("amoled_black", s.amoledBlack)
            putString("language", s.language.name)
            putArgb("custom_color_download", s.customDownloadColor)
            putArgb("custom_color_upload", s.customUploadColor)
            putArgb("custom_color_download_tile", s.customDownloadTileColor)
            putArgb("custom_color_upload_tile", s.customUploadTileColor)
            putArgb("custom_color_connect", s.customConnectColor)
            putArgb("custom_color_connected", s.customConnectedColor)
            putArgb("custom_color_tap_hint", s.customTapHintColor)
            putArgb("custom_color_server_card", s.customServerCardColor)
            putArgb("custom_color_server_active", s.customServerActiveColor)
            putArgb("custom_color_config_card", s.customConfigCardColor)
            putArgb("custom_color_config_card_text", s.customConfigCardTextColor)
            putString("connect_button_style", s.connectButtonStyle.name)
            putString("nav_bar_style", s.navBarStyle.name)
            putString("nav_tabs", s.navTabs)
            putString("region_code", s.regionCode)
            putString("theme_profile_id", s.themeProfileId)
            putString("card_corner_style", s.cardCornerStyle.name)
            putString("list_density", s.listDensity.name)
            putString("ui_font_scale", s.uiFontScale.name)
            putString("ui_font", s.uiFont.name)
            putFloat("ui_scale", s.uiScale)
            putBoolean("show_server_ping", s.showServerPing)
            putBoolean("show_server_usage", s.showServerUsage)
            putBoolean("monospace_address", s.monospaceAddress)
            putBoolean("speed_notif", s.speedInNotification)
            putBoolean("live_notif", s.liveNotification)
            putString("notif_chip", s.notifChip.name)
            putString("notif_style", s.notifStyle.name)
            putInt("onboarding_version", s.onboardingVersion)
            putString("screen_transition", s.screenTransition.name)
            putBoolean("confirm_remove", s.confirmRemove)
            putBoolean("home_after_select", s.homeAfterSelect)
            putBoolean("traffic_tiles", s.showTrafficTiles)
            putBoolean("traffic_tiles_top", s.trafficTilesAboveHero)
            putString("traffic_tile_size", s.trafficTileSize.name)
            putString("traffic_card_style", s.trafficCardStyle.name)
            putBoolean("double_column", s.doubleColumnDisplay)
            putBoolean("group_all", s.groupAllDisplay)
            putBoolean("reduce_motion", s.reduceMotion)
            putBoolean("speed_fab_at_end", s.speedFabAtEnd)
            putFloat("speed_fab_y", s.speedFabY)
            putString("checked_origin_code", s.verifiedOriginCode)
            putString("checked_origin_label", s.verifiedOriginLabel)

            remove("real_origin_code")
            remove("real_origin_label")

            putString("run_mode", s.runMode.name)

            putBoolean("ipv6", s.enableIpv6)
            putBoolean("prefer_ipv6", s.preferIpv6)
            putBoolean("use_system_ca", s.useSystemCa)
            putBoolean("local_dns", s.localDnsEnabled)
            putBoolean("fake_dns", s.fakeDnsEnabled)
            putString("vpn_dns", s.vpnDns)
            putBoolean("append_http_proxy", s.appendHttpProxy)
            putString("vpn_bypass_lan", s.vpnBypassLan.name)
            putString("vpn_iface_addr", s.vpnInterfaceAddress.name)
            putInt("vpn_mtu", s.vpnMtu)
            putBoolean("use_zeptun", s.useZepTun)
            putString("hev_log_level", s.hevTunLogLevel.name)
            putString("hev_rw_timeout", s.hevTunRwTimeout)

            putBoolean("sniffing", s.sniffingEnabled)
            putBoolean("route_only", s.routeOnly)
            putBoolean("enable_local_proxy", s.enableLocalProxy)
            putBoolean("proxy_sharing", s.proxySharing)
            putBoolean("dynamic_socks_port", s.dynamicSocksPort)
            putInt("socks_port", s.socksPort)
            putInt("local_proxy_port", s.localProxyPort)
            putString("socks_username", s.socksUsername)
            putString("socks_password", SecretBox.seal(s.socksPassword, "settings:socks_password"))
            putBoolean("lan_share_auth", true)
            putBoolean("socks_udp", s.socksEnableUdp)
            putString("remote_dns", s.remoteDns)
            putString("direct_dns", s.directDns)
            putString("dns_hosts", s.dnsHosts)
            putString("log_level", s.logLevel.name)
            putString("outbound_resolve", s.outboundDomainResolve.name)

            putString("domain_strategy", s.domainStrategy.name)
            putString("routing_mode", s.routingMode.name)
            putBoolean("block_ads", s.blockAds)
            putString("custom_proxy_rules", s.customProxyRules)
            putString("custom_direct_rules", s.customDirectRules)
            putString("custom_block_rules", s.customBlockRules)
            putString("rulesets", json.encodeToString(RULESETS, s.rulesets))
            putBoolean("routing_migrated", s.routingMigrated)
            putBoolean("routing_seeded", s.routingSeeded)

            putBoolean("per_app", s.perAppProxyEnabled)
            putBoolean("per_app_bypass", s.perAppBypassMode)
            putStringSet("per_app_set", s.perAppPackages)
            putBoolean("per_app_config", s.perAppConfigEnabled)
            putString("per_app_config_routes", json.encodeToString(ROUTES, s.perAppConfigRoutes))

            putBoolean("sb_mux", s.singBoxMuxEnabled)
            putString("sb_mux_protocol", s.singBoxMuxProtocol.name)
            putInt("sb_mux_connections", s.singBoxMuxMaxConnections)
            putBoolean("sb_mux_padding", s.singBoxMuxPadding)
            putBoolean("sb_brutal", s.singBoxBrutalEnabled)
            putInt("sb_brutal_up", s.singBoxBrutalUpMbps)
            putInt("sb_brutal_down", s.singBoxBrutalDownMbps)
            putBoolean("sb_tls_fragment", s.singBoxTlsFragment)
            putBoolean("sb_record_fragment", s.singBoxTlsRecordFragment)
            putString("sb_utls", s.singBoxUtlsFingerprint)
            putBoolean("sb_uot", s.singBoxUdpOverTcp)
            putString("sb_stack", s.singBoxTunStack.name)
            putBoolean("sb_strict_route", s.singBoxStrictRoute)
            putBoolean("sb_cache", s.singBoxStoreCache)
            putBoolean("sb_ntp", s.singBoxNtpEnabled)
            putString("sb_ntp_server", s.singBoxNtpServer)
            putBoolean("mux", s.muxEnabled)
            putInt("mux_concurrency", s.muxConcurrency)
            putInt("mux_xudp_concurrency", s.muxXudpConcurrency)
            putString("mux_xudp_quic", s.muxXudpQuic.name)

            putBoolean("fragment", s.fragmentEnabled)
            putString("fragment_packets", s.fragmentPackets.name)
            putString("fragment_length", s.fragmentLength)
            putString("fragment_interval", s.fragmentInterval)
            putInt("fragment_maxsplit", s.fragmentMaxSplit)

            putInt("auto_check_seconds", s.autoSelectCheckSeconds)
            putInt("auto_sweep_minutes", s.autoSelectSweepMinutes)
            putInt("auto_switch_margin", s.autoSelectSwitchMargin)
            putBoolean("auto_retry", s.autoSelectRetry)
            putString("auto_excluded_countries", s.autoSelectExcludedCountries.joinToString(","))

            putBoolean("auto_connect_boot", s.autoConnectOnBoot)
            putString("delay_url", s.delayTestUrl)
            putInt("real_ping_concurrency", s.realPingConcurrency)
            putString("ip_api", s.ipApiUrl)
            putBoolean("real_delay", s.useRealDelayForTests)

            putLong("last_update_check", s.lastUpdateCheckMs)
            putString("dismissed_update_version", s.dismissedUpdateVersion)
            putLong("dismissed_update_at", s.dismissedUpdateAtMs)
            putInt("successful_connections", s.successfulConnections)
            putLong("rate_prompt_last", s.ratePromptLastShownMs)
            putBoolean("rate_never_ask", s.rateNeverAsk)

            putString("geo_source", s.geoFilesSource.name)
            putBoolean("geo_source_matched", s.geoSourceMatched)

            putBoolean("auto_sub", s.autoUpdateSubscriptions)
            putInt("sub_interval", s.subscriptionUpdateIntervalHours)
            putBoolean("auto_test_after_update", s.autoTestAfterUpdate)
            putBoolean("auto_remove_invalid", s.autoRemoveInvalidAfterTest)
            putBoolean("auto_sort_after_test", s.autoSortAfterTest)

            putBoolean("dns_override", s.dnsGlobalResolverEnabled)
            putString("dns_override_list", s.dnsGlobalResolvers)
            putBoolean("dns_pool", s.dnsPoolEnabled)
            putString("dns_pool_text", s.dnsPoolText)
            putBoolean("dns_pool_verify", s.dnsPoolFullVerification)
            putString("remote_dns_mode", s.remoteDnsMode)
            putString("remote_dns_primary", s.remoteDnsPrimary)
            putString("remote_dns_fallback", s.remoteDnsFallback)
            putString("dns_worker_mode", s.dnsWorkerMode)

            putString("tor_bridges_mode", s.torBridgesMode)
            putString("tor_bridge_transport", s.torBridgeTransport)
            putString("tor_own_bridges", SecretBox.seal(s.torOwnBridges, "settings:tor_own_bridges"))
            putString("tor_entry", s.torEntryNodes)
            putString("tor_exit", s.torExitNodes)
            putString("tor_exclude", s.torExcludeNodes)
            putString("tor_exclude_exit", s.torExcludeExitNodes)
            putBoolean("tor_strict", s.torStrictNodes)
            putString("tor_vaddr", s.torVirtualAddrNetwork)
            putBoolean("tor_hwaccel", s.torHardwareAccel)
            putBoolean("tor_avoiddisk", s.torAvoidDiskWrites)
            putBoolean("tor_padding", s.torConnectionPadding)
            putBoolean("tor_reduced_padding", s.torReducedConnectionPadding)
            putBoolean("tor_fascist", s.torFascistFirewall)
            putInt("tor_new_circuit", s.torNewCircuitPeriod)
            putInt("tor_max_dirty", s.torMaxCircuitDirtiness)
            putInt("tor_dormant", s.torDormantClientTimeout)
            putBoolean("tor_distinct", s.torEnforceDistinctSubnets)
            putBoolean("tor_track_host", s.torTrackHostExits)
            putBoolean("tor_ipv4", s.torClientUseIPv4)
            putBoolean("tor_ipv6", s.torClientUseIPv6)
            putBoolean("tor_iso_uid", s.torIsolateUid)
            putBoolean("tor_iso_addr", s.torIsolateDestAddr)
            putBoolean("tor_iso_port", s.torIsolateDestPort)
            putString("tor_rendezvous", s.torSnowflakeRendezvous)
            putString("tor_stun", s.torSnowflakeStun)
            putString("tor_enabled_bridges", s.torEnabledBridges)
            putBoolean("tor_fakesni", s.torFakeSniEnabled)
            putString("tor_fakesni_hosts", s.torFakeSniHosts)

            putString("ssh_cipher", s.sshCipher)
            putBoolean("ssh_compression", s.sshCompression)
            putInt("ssh_max_channels", s.sshMaxChannels)

            putBoolean("kill_switch", s.killSwitch)

            putString("bento_prefs", aiJson.encodeToString(BentoPrefs.serializer(), s.bento))
            putString("glass_prefs", aiJson.encodeToString(GlassPrefs.serializer(), s.glass))
            putString("noir_prefs", aiJson.encodeToString(NoirPrefs.serializer(), s.noir))
            putBoolean("detect_server_location", s.detectServerLocation)
            putBoolean("local_proxy_auth", s.localProxyAuth)
            putBoolean("reconnect_on_network_change", s.reconnectOnNetworkChange)
            putBoolean("chain_fallback", s.chainFallbackEnabled)
            putBoolean("ephemeral_mode", s.ephemeralMode)
            putBoolean("allow_screenshots", s.allowScreenshots)
            putString("ai_settings", SecretBox.seal(aiJson.encodeToString(AiSettings.serializer(), s.ai), "settings:ai_settings"))
        }.apply()
    }

    private fun SharedPreferences.str(key: String, fallback: String): String =
        getString(key, null) ?: fallback

    // Rust-first (3.4.55, op m15_settings_value_decode): stored
    // value decoding decisions (enum fallback, ARGB -1<->null,
    // sealed-string reseal, JSON fallback, uiScale clamp). Only
    // presence/validity flags and non-secret scalars cross the
    // wire; sealed values themselves never do. A null brain or
    // a reply field disagreeing with the Kotlin decision
    // returns null here and the Kotlin logic below decides.
    private fun settingsDecodeField(input: String, field: String, expected: String): String? =
        rustBrainField("m15_settings_value_decode", input, field)?.takeIf { it == expected }

    private fun SharedPreferences.uiScale(fallback: Float): Float {
        val stored = getFloat("ui_scale", fallback)
        val kotlin = dev.cluvex.zedsecure.domain.model.UiScale.clamp(stored)
        val rust = settingsDecodeField("uiScale=$stored", "uiScale", kotlin.toString())
            ?.toFloatOrNull()
        return if (rust != null && rust == kotlin) rust else kotlin
    }

    private fun SharedPreferences.rulesets(key: String, fallback: List<RulesetItem>): List<RulesetItem> {
        val raw = getString(key, null) ?: return fallback
        val decoded = runCatching { json.decodeFromString(RULESETS, raw) }.getOrNull()
        val action = settingsDecodeField(
            "jsonPresent=1\njsonDecodes=${if (decoded != null) 1 else 0}",
            "jsonAction",
            if (decoded != null) "use_decoded" else "use_default",
        )
        return if (action == "use_decoded" && decoded != null) decoded else decoded ?: fallback
    }

    private fun SharedPreferences.perAppRoutes(key: String, fallback: Map<String, String>): Map<String, String> {
        val raw = getString(key, null) ?: return fallback
        val decoded = runCatching { json.decodeFromString(ROUTES, raw) }.getOrNull()
        val action = settingsDecodeField(
            "jsonPresent=1\njsonDecodes=${if (decoded != null) 1 else 0}",
            "jsonAction",
            if (decoded != null) "use_decoded" else "use_default",
        )
        return if (action == "use_decoded" && decoded != null) decoded else decoded ?: fallback
    }

    private fun SharedPreferences.argb(key: String): Long? {
        val stored = getLong(key, -1L)
        val kotlin = stored.takeIf { it >= 0L }
        val rust = settingsDecodeField(
            "argbStored=$stored\nargbValue=${kotlin?.toString().orEmpty()}",
            "argb",
            kotlin?.toString().orEmpty(),
        )
        return if (rust != null) rust.takeIf { it.isNotEmpty() }?.toLongOrNull() ?: kotlin else kotlin
    }

    private fun SharedPreferences.Editor.putArgb(key: String, value: Long?) {
        val kotlin = value ?: -1L
        val rust = settingsDecodeField(
            "argbStored=$kotlin\nargbValue=${value?.toString().orEmpty()}",
            "argbStoredOut",
            kotlin.toString(),
        )?.toLongOrNull()
        putLong(key, if (rust != null && rust == kotlin) rust else kotlin)
    }

    private fun SharedPreferences.sealedStr(key: String, fallback: String): String {
        val stored = getString(key, null) ?: return fallback
        val plain = runCatching { SecretBox.open(stored, "settings:$key") }.getOrNull()
        val kotlinAction = when {
            plain == null -> "fallback"
            !SecretBox.isSealed(stored) && plain.isNotEmpty() -> "use_and_reseal"
            else -> "use"
        }
        // Flags only: the sealed/plain value never crosses.
        val action = settingsDecodeField(
            "sealedPresent=1" +
                "\nsealedOpens=${if (plain != null) 1 else 0}" +
                "\nsealedIsSealed=${if (SecretBox.isSealed(stored)) 1 else 0}" +
                "\nsealedNonEmpty=${if (plain?.isNotEmpty() == true) 1 else 0}",
            "sealedAction",
            kotlinAction,
        ) ?: kotlinAction
        if (action == "fallback" || plain == null) return fallback
        if (action == "use_and_reseal") {
            runCatching {
                edit().putString(key, SecretBox.seal(plain, "settings:$key")).commit()
            }
        }
        return plain
    }

    private inline fun <reified T : Enum<T>> SharedPreferences.enum(key: String, fallback: T): T {
        val name = getString(key, null) ?: return fallback
        val kotlin = runCatching { enumValueOf<T>(name) }.getOrDefault(fallback)
        if (name.any { it == '\n' || it == '\r' }) return kotlin
        val allowed = enumValues<T>().joinToString(",") { it.name }
        val rust = settingsDecodeField(
            "enumAllowed=$allowed\nenumValue=$name\nenumDefault=${fallback.name}",
            "enumValue",
            kotlin.name,
        )
        return rust?.let { runCatching { enumValueOf<T>(it) }.getOrNull() } ?: kotlin
    }

    companion object {
        private const val PREFS_NAME = "zed_settings"
        private const val KEY_ROUTING_DEFAULTS_MIGRATED = "routing_defaults_migrated"
        private const val KEY_BENTO_INTRO = "bento_design_intro"
        private const val KEY_HEV_DEFAULT = "hev_default_tun"
        private const val KEY_SAFETY_DEFAULTS_V1 = "safety_defaults_v1"
        private const val KEY_SAFETY_DEFAULTS_V2 = "safety_defaults_v2"
        private const val LEGACY_RENDEZVOUS = "amp"
        private const val LEGACY_DIRECT_DNS = "223.5.5.5"

        private val json = Json { ignoreUnknownKeys = true }
        private val aiJson = Json { ignoreUnknownKeys = true; encodeDefaults = true; coerceInputValues = true }
        private val RULESETS = ListSerializer(RulesetItem.serializer())
        private val ROUTES = MapSerializer(String.serializer(), String.serializer())

        fun readLanguageTag(context: Context): String? {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val name = prefs.getString("language", null) ?: return null
            // Rust-first (3.4.54, op extra12_language_rtl,
            // language mode only); Kotlin lookup is the fallback.
            return languageTagForStoredName(name)
        }
    }
}
