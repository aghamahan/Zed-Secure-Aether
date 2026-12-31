package dev.cluvex.zedsecure.core

import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Looper
import android.os.ParcelFileDescriptor
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.amirzr.flutter_v2ray_client.v2ray.core.HevTunCore
import dev.cluvex.zedsecure.R
import dev.cluvex.zedsecure.data.settings.SettingsRepository
import dev.cluvex.zedsecure.domain.config.LocalPorts
import dev.cluvex.zedsecure.domain.config.RoutingMigration
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.domain.model.RulesetItem
import dev.cluvex.zedsecure.domain.model.VpnBypassLan
import dev.cluvex.zedsecure.domain.model.VpnInterfaceAddress
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import dev.cluvex.zedsecure.domain.config.effectiveLocalProxyPort
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject

class ZedVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    @Volatile private var tun: ParcelFileDescriptor? = null
    private var statsJob: Job? = null
    private var notifSettingsJob: Job? = null
    private var lastDownBps = 0L
    private var lastUpBps = 0L
    private var lastTotalDown = 0L
    private var lastTotalUp = 0L
    @Volatile private var remark: String = ""
    private val notifications by lazy { VpnNotifications(this) }

    private var stage: VpnNotifications.Stage = VpnNotifications.Stage.Preparing

    private var connectWhen: Long = 0L

    private var showSpeed: Boolean = true
    private var livePromotion: Boolean = true
    private var bentoCard: Boolean = false
    private var notifChip: dev.cluvex.zedsecure.domain.model.NotifChip =
        dev.cluvex.zedsecure.domain.model.NotifChip.Speed
    @Volatile private var psiphon: PsiphonController? = null
    @Volatile private var geph: GephController? = null
    @Volatile private var aether: AetherController? = null
    @Volatile private var aetherHandshakePsiphon: PsiphonController? = null
    @Volatile private var aetherHandshakeGeph: GephController? = null
    @Volatile private var perAppLocalCores: List<StartPlanner.LocalCore> = emptyList()
    private val perAppCoreStops = java.util.Collections.synchronizedList(mutableListOf<() -> Unit>())
    @Volatile private var aetherHandshakeJob: Job? = null
    // 3.4.48 !IR race cores (losers killed on winner).
    @Volatile private var aetherRace: List<AetherController> = emptyList()
    @Volatile private var aetherRaceJob: Job? = null
    @Volatile private var dnsTunnel: DnsTunnelController? = null
    @Volatile private var masterDns: MasterDnsController? = null
    @Volatile private var tor: dev.cluvex.zedsecure.core.tor.TorController? = null
    @Volatile private var ssh: SshController? = null
    @Volatile private var sniSpoof: SniSpoofController? = null

    @Volatile
    private var sniSpoofEdge: String? = null
    @Volatile private var openConnect: OpenConnectController? = null
    @Volatile private var singBox: SingBoxEngine? = null

    private var singBoxLastUp = 0L
    private var singBoxLastDown = 0L
    @Volatile private var kind: String = VpnManager.KIND_XRAY
    @Volatile private var engineName: String = dev.cluvex.zedsecure.domain.config.VpnProfile.ENGINE_XRAY

    @Volatile private var outerPsiphon: PsiphonController? = null
    @Volatile private var outerAether: AetherController? = null
    private var outerTor: dev.cluvex.zedsecure.core.tor.TorController? = null
    private var outerSsh: SshController? = null
    private var outerDnsTunnel: DnsTunnelController? = null
    private var crossOuterKind: String? = null
    private var crossInnerKind: String? = null
    @Volatile private var carrierOnFront = false

    @Volatile private var userStop = false
    @Volatile private var killSwitchEnabled = false

    @Volatile private var killSwitchActive = false
    @Volatile private var holdingTunActive = false

    // True from startTunnel until connected/stopped: a failure in
    // the Connecting phase must hold traffic too, not leak direct.
    @Volatile private var connectAttemptActive = false

    @Volatile private var reconnecting = false
    private var geoReloadJob: Job? = null
    private var holdWatch: android.net.ConnectivityManager.NetworkCallback? = null
    private val holdNetworks = java.util.Collections.synchronizedSet(HashSet<android.net.Network>())
    private var retryJob: Job? = null
    private var attemptJob: Job? = null
    @Volatile private var attemptStartedAt = 0L
    private var retryDelayMs = RETRY_FIRST_MS

    @Volatile private var connected = false

    @Volatile private var proxyOnly = false
    private var localAuth: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.Credentials? = null

    private var autoSelectSession = false
    private var networkWatch: android.net.ConnectivityManager.NetworkCallback? = null
    private var networkTypeWatch: android.net.ConnectivityManager.NetworkCallback? = null
    private var underlyingWatch: android.net.ConnectivityManager.NetworkCallback? = null
    @Volatile private var underlyingNetwork: android.net.Network? = null
    private var underlyingJob: kotlinx.coroutines.Job? = null
    private var networkTypeJob: Job? = null
    @Volatile private var builtNetworkType: String? = null
    @Volatile private var swappingCore = false

    // Item 3 one-shot guards, reset per session.
    @Volatile private var chainEscalated = false
    @Volatile private var gephFallbackTried = false
    @Volatile private var fallbackDescriptor: ParcelFileDescriptor? = null
    @Volatile private var fallbackTunMtu = 1400
    @Volatile private var pinRelaunched = false
    // 3.4.10: terminal exit-policy rejection; hold-retry must go
    // to Geph, never restart the same Aether loop.
    @Volatile private var aetherTerminalExitRejected = false
    @Volatile private var lastAetherExitPolicy = ""
    // 3.4.38: NAT64 countries already tried for this "!IR"
    // attempt; registration timeout rotates NL -> GB -> FI -> US,
    // bounded, never IR. Reset on a fresh "!IR" startAether.
    private val nat64Tried = java.util.Collections.synchronizedSet(mutableSetOf<String>())

    private val startLock = kotlinx.coroutines.sync.Mutex()

    private var hevIpv4: String = VpnInterfaceAddress.Option2.ipv4Client
    private var hevIpv6: String? = null
    private var hevLogLevel: String = HevTunCore.DEFAULT_LOG_LEVEL
    private var hevRwTimeout: String = HevTunCore.DEFAULT_RW_TIMEOUT

    private var useZepTun: Boolean = true

    private var appGuard: FlowGuard? = null

    private var localProxyPort: Int = LocalPorts.XRAY_SOCKS

    override fun attachBaseContext(base: Context) {
        val tag = SettingsRepository.readLanguageTag(base)
        super.attachBaseContext(dev.cluvex.zedsecure.core.platform.LocaleManager.wrap(base, tag))
    }

    override fun onCreate() {
        super.onCreate()
        current = this
        VpnSocketGuard.service = this
        notifications.createChannel()
        watchScreen()

        // 3.4.34: no Xray warm-up in onCreate; the core loads lazily
        // when the selected connection actually needs it.
        XrayController.onCoreShutdown = { disconnectLog("XRAY_CORE_SHUTDOWN"); onTunnelFailed(null) }
        FrontCore.onLost = { disconnectLog("FRONT_CORE_LOST"); onTunnelFailed(null) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastCommandId = startId
        val command = intent?.getStringExtra(VpnManager.EXTRA_COMMAND)

        if (command != VpnManager.CMD_STOP) {
            val wentForeground = runCatching {
                startInForeground(
                    if (connected) connectedNotification(0, 0, 0, 0) else connectingNotification(),
                )
            }.isSuccess
            if (!wentForeground) {
                Log.w(TAG, "could not enter the foreground; standing down")
                VpnManager.onError(getString(R.string.engine_missing_config))
                stopSelf()
                return START_NOT_STICKY
            }
        }
        when {
            command == VpnManager.CMD_START -> {
                val config = intent.getStringExtra(VpnManager.EXTRA_CONFIG)
                    ?: intent.getStringExtra(VpnManager.EXTRA_CONFIG_PATH)?.let { path ->

                        runCatching {
                            java.io.File(path).let { f ->
                                // FIX: cap the pending-config size before reading.
                                require(f.length() in 1..4_194_304L) { "pending config too large" }
                                val stored = f.readText()
                                f.delete()
                                SecretBox.open(stored, "pending-config")
                            }
                        }
                            .getOrNull()
                    }
                remark = intent.getStringExtra(VpnManager.EXTRA_REMARK).orEmpty()
                val socksPort = intent.getIntExtra(VpnManager.EXTRA_SOCKS_PORT, LocalPorts.XRAY_SOCKS)
                kind = intent.getStringExtra(VpnManager.EXTRA_KIND) ?: VpnManager.KIND_XRAY
                engineName = intent.getStringExtra(VpnManager.EXTRA_ENGINE) ?: dev.cluvex.zedsecure.domain.config.VpnProfile.ENGINE_XRAY
                proxyOnly = intent.getBooleanExtra(VpnManager.EXTRA_PROXY_ONLY, false)
                if (config.isNullOrBlank()) {
                    VpnManager.onError(getString(R.string.engine_missing_config))
                    stopForeground(Service.STOP_FOREGROUND_REMOVE)
                    stopSelf()
                    return START_NOT_STICKY
                }

                if (Ikev2Controller.isActive) Ikev2Controller.stop(this)

                resetSessionState()
                killSwitchEnabled = SettingsRepository(this).settings.value.killSwitch
                userStop = false
                connectAttemptActive = !proxyOnly
        stage = VpnNotifications.Stage.Preparing
                startMark = stopRequests.get()
                startInForeground(connectingNotification())
                scope.launch {
                    startLock.withLock {
                        awaitTeardown()
                        if (tun != null || singBox != null) stopEngines()
                        startTunnel(config, socksPort, kind)
                    }
                }
            }
            command == VpnManager.CMD_STOP -> entryDecision("cmd_stop", allowProxyOnly = false)

            command == VpnManager.CMD_START_ACTIVE ->
                entryDecision("cmd_start_active", allowProxyOnly = true)

            intent?.action == VpnService.SERVICE_INTERFACE ->
                entryDecision("service_interface", allowProxyOnly = false)

            intent == null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isAlwaysOn ->
                entryDecision("always_on", allowProxyOnly = false)
            else -> stopEverything()
        }
        return START_STICKY
    }

    // Rust-first (3.4.56, op extra12b_entry_decision): entry and
    // state flags only; consent, Private DNS gate and profile stay
    // in Kotlin. Rust selects the branch only on exact equality
    // with the Kotlin decision; null/malformed/disagreeing wire
    // falls back to the previous Kotlin branch unchanged.
    private fun entryDecision(entry: String, allowProxyOnly: Boolean) {
        val state = VpnManager.status.value.state
        val on = state.isActive || state.isTransitioning
        val kotlinDecision = when {
            entry == "cmd_stop" -> "stop_everything"
            on -> "foreground_only_already_active"
            allowProxyOnly -> "start_active_allow_proxy_only"
            else -> "start_active_no_proxy_only"
        }
        val rustDecision = rustBrainCall(
            "extra12b_entry_decision",
            "entry=$entry\nstate=${state.name}\n" +
                "sdkInt=${Build.VERSION.SDK_INT}\n" +
                "isAlwaysOn=${if (isAlwaysOn) 1 else 0}",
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
            val expectedDnsGate =
                if (kotlinDecision.contains("start")) "1" else "0"
            if (fields.keys != setOf(
                    "decision", "entry", "dnsGateRequired", "directWindow",
                ) ||
                fields["decision"] != kotlinDecision ||
                fields["entry"] != entry ||
                fields["dnsGateRequired"] != expectedDnsGate ||
                fields["directWindow"] != "0"
            ) {
                null
            } else {
                fields.getValue("decision")
            }
        }
        when (rustDecision ?: kotlinDecision) {
            "stop_everything" -> { userStop = true; stopEverything() }
            "foreground_only_already_active" ->
                startInForeground(
                    if (connected) connectedNotification(0, 0, 0, 0)
                    else connectingNotification(),
                )
            else -> startActiveProfile(allowProxyOnly = allowProxyOnly)
        }
    }

    private fun startActiveProfile(allowProxyOnly: Boolean) {
        val state = VpnManager.status.value.state
        if (state.isActive || state.isTransitioning) {
            startInForeground(if (connected) connectedNotification(0, 0, 0, 0) else connectingNotification())
            return
        }
        if (Ikev2Controller.isActive) Ikev2Controller.stop(this)
        resetSessionState()
        // Arm kill switch at connect-intent time, before planning, so a
        // planning failure during switch/reconnect holds traffic instead
        // of releasing it direct. startTunnel re-arms with real proxyOnly.
        killSwitchEnabled = SettingsRepository(this).settings.value.killSwitch
        userStop = false
        connectAttemptActive = true
        val container = (application as dev.cluvex.zedsecure.ZedSecureApp).container
        val activeProfile = container.configRepository.activeProfile()
        remark = activeProfile?.name.orEmpty()
        kind = VpnManager.KIND_XRAY
        engineName = activeProfile?.engineLabel ?: dev.cluvex.zedsecure.domain.config.VpnProfile.ENGINE_XRAY
        proxyOnly = false
        stage = VpnNotifications.Stage.Preparing
        val mark = stopRequests.get()
        startMark = mark

        startInForeground(connectingNotification())
        scope.launch {
            val plan = StartPlanner(this@ZedVpnService).planActive(allowProxyOnly)
            if (stopRequests.get() != mark) return@launch
            when (plan) {
                is StartPlanner.Plan.Start -> {
                    if (!plan.proxyOnly && runCatching { prepare(this@ZedVpnService) != null }.getOrDefault(true)) {
                        VpnManager.onError(getString(R.string.vpn_permission_denied))
                        stopEverything()
                        return@launch
                    }
                    VpnManager.onStarting(plan.remark)
                    remark = plan.remark
                    kind = plan.kind
                    engineName = plan.engine
                    proxyOnly = plan.proxyOnly
                    perAppLocalCores = plan.localCores
                    // FIX: every start entry shares the same lock.
                    startLock.withLock { startTunnel(plan.configJson, plan.socksPort, plan.kind) }
                }
                is StartPlanner.Plan.Ikev2 -> {
                    VpnManager.onError(getString(R.string.engine_ikev2_needs_app))
                    stopEverything()
                }
                is StartPlanner.Plan.Failure -> {
                    VpnManager.onError(plan.message)
                    stopEverything()
                }
            }
        }
    }

    private fun startTunnel(configJson: String, socksPort: Int, kind: String) {
        if (!awaitTeardown()) {
            // FIX: never start over a still-closing session; hold
            // traffic fail-closed instead of "connecting anyway".
            LogBus.append("E/Disconnect: previous session still closing; start held fail-closed")
            holdTraffic(null)
            return
        }
        if (sealed || stopRequests.get() != startMark) {
            LogBus.append("I/Disconnect came before the tunnel started; not starting it")
            VpnManager.onDisconnected(keepError = true)
            return
        }
        // 3.4.34 single-core guarantee: whatever a previous session
        // left running stops here, before the engaged core starts.
        // The holding/previous TUN is untouched, so traffic stays
        // captured (fail-closed) across the switch: no direct
        // window between stopping the old core and the new TUN.
        stopEngines()
        if (kind != VpnManager.KIND_CROSS_CHAIN) {
            LogBus.append(
                "I/" + EngagedCores.forKind(kind, proxyOnly).logLine(),
            )
        }
        val settings = SettingsRepository(this).settings.value
        EphemeralMode.enabled = settings.ephemeralMode
        val guard = SecurityGuard.check(this)
        if (guard.unsafe) {
            LogBus.append(
                "W/Security: unsafe device state (${guard.reasons.joinToString()}); " +
                    "LAN sharing and sensitive features are disabled",
            )
        }
        killSwitchEnabled = settings.killSwitch
        userStop = false
        killSwitchActive = false
        connected = false
        connectAttemptActive = !proxyOnly
        if (!proxyOnly) {
            // 3.4.52 Rust-first: extra12b_private_dns_gate decides.
            // Automatic Private DNS (no hostname) blocks fail-closed;
            // null/malformed Rust output blocks too, never Kotlin allow.
            val host = PrivateDns.manualHost(this)
            val ack = getSharedPreferences("security_ack", MODE_PRIVATE)
                .getString("private_dns_host", null)
            val gate = RustBrain.brainCall(
                "extra12b_private_dns_gate",
                "entry=app\nsdkInt=${Build.VERSION.SDK_INT}\nproxyOnly=0\n" +
                    "ackMatchesHost=0\n---\n" + // ack no longer bypasses: DoT is outside TUN
                    PrivateDns.snapshotLines(this),
            )
            val decision = gate?.lineSequence()
                ?.firstOrNull { it.startsWith("decision=") }
                ?.substringAfter('=')
            // Rust-first (3.4.57, op m15o_private_dns_gate): synthetic
            // networks only (host flag, never the hostname), ack empty
            // per current policy. OR-block only: this gate can add a
            // fail-closed block, never allow what extra12b blocked.
            val m15oNetworks = PrivateDns.snapshotLines(this).lineSequence()
                .filter { it.isNotBlank() }
                .joinToString(";") { line ->
                    val f = line.split('|')
                    "${f.getOrElse(0) { "0" }}:${f.getOrElse(1) { "0" }}:" +
                        "${f.getOrElse(2) { "0" }}:${if (f.getOrElse(3) { "0" } == "1") "h" else ""}"
                }
            val m15oBlock = RustGate36.fields(
                "m15o_private_dns_gate",
                "sdk=${Build.VERSION.SDK_INT}\nnetworks=$m15oNetworks\n" +
                    "proxyOnly=0\nacknowledgedHost=\ncarrier=0",
            )?.let { f ->
                f.keys == setOf("active", "manualHost", "acknowledged", "action", "blockDotPort853") &&
                    f["action"] == "block_fail_closed"
            } == true
            if (decision == null || decision.startsWith("block_") || m15oBlock) {
                LogBus.append("E/Private DNS gate blocked fail-closed (Rust decision=${decision ?: "none"}). Open the app to review.")
                VpnManager.onError(getString(R.string.private_dns_warning_title))
                stopEverything()
                return
            }
            if (PrivateDns.isActive(this)) {
                LogBus.append("W/Private DNS is active and acknowledged: DoT port 853 is blocked in tunnel routing where the routing front applies.")
            }
        }
        showSpeed = settings.speedInNotification
        livePromotion = settings.liveNotification
        notifChip = settings.notifChip
        bentoCard = !settings.liveNotification && settings.notifStyle == dev.cluvex.zedsecure.domain.model.NotifStyle.Bento
        val iface = settings.vpnInterfaceAddress
        hevIpv4 = iface.ipv4Client
        hevIpv6 = if (settings.enableIpv6) iface.ipv6Client else null
        appGuard = if (proxyOnly) null else FlowGuard.forApps(this, settings)
        useZepTun = settings.useZepTun && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && appGuard == null
        if (settings.useZepTun && appGuard != null) {
            LogBus.append("I/tun split tunneling is on, so hev carries the tunnel: zeptun cannot check which app opened a connection")
        }
        localProxyPort = settings.effectiveLocalProxyPort
        hevLogLevel = settings.hevTunLogLevel.value
        hevRwTimeout = settings.hevTunRwTimeout
        // 3.4.3: local proxy auth is mandatory in every mode
        // (including proxy-only) with a fresh random token per
        // start; the old opt-out toggle no longer disables it.
        localAuth = dev.cluvex.zedsecure.domain.config.LocalProxyAuth.begin()

        if (proxyOnly) {
            if (kind == VpnManager.KIND_XRAY) { startProxyOnly(configJson, socksPort); return }
            if (kind in StartPlanner.PROXY_ENGINES) { startEngineProxyOnly(configJson, settings); return }
            proxyOnly = false
        }

        if (kind == VpnManager.KIND_OPENCONNECT || kind == VpnManager.KIND_SINGBOX) {
            // 3.4.22: holding TUN first, so engine start/swap has no
            // direct window; the engine TUN replaces it on establish.
            if (!ensureKillSwitchTun()) {
                LogBus.append("E/Holding TUN could not be established; not starting engine direct")
                VpnManager.onError(getString(R.string.engine_no_interface))
                stopEverything()
                return
            }
            if (kind == VpnManager.KIND_OPENCONNECT) startOpenConnect(configJson, settings)
            else startSingBox(configJson, settings)
            return
        }

        val dnsInChain = kind == VpnManager.KIND_DNS_TUNNEL || kind == VpnManager.KIND_MASTERDNS ||
            (kind == VpnManager.KIND_CROSS_CHAIN && crossChainHasDnsTunnel(configJson))
        // 3.4.13: cap TUN MTU at 1400 for the hev-bridged cores
        // (Aether/Psiphon/Geph all weak at the 1500 default:
        // encapsulation overhead fragments/blackholes on mobile).
        val tunMtu = if (dnsInChain) 1280
        else settings.vpnMtu.coerceIn(1000, 1400)

        val kotlinBypassLan = shouldBypassLan(settings, configJson, kind)
        // Rust-first (3.4.57, op m15o_lan_route_plan): enum/kind and
        // booleans only, never configJson or the edge IP. AND
        // fail-closed: Rust can only turn LAN bypass off, never on;
        // route insertion and excludeRoute fallback stay Kotlin.
        val lanPlan = RustGate36.fields(
            "m15o_lan_route_plan",
            "vpnBypassLan=${settings.vpnBypassLan.name}\nkind=$kind\n" +
                "configRoutesPrivateDirect=${RustGate36.flag(kotlinBypassLan)}\n" +
                "rulesetPrivateDirect=${RustGate36.flag(kotlinBypassLan)}\n" +
                "excludeIpPresent=${RustGate36.flag(kind == VpnManager.KIND_SNISPOOF)}\n" +
                "excludeRouteSupported=${RustGate36.flag(Build.VERSION.SDK_INT >= 33)}\n" +
                "splitRoutesPresent=0",
        )
        val bypassLan = kotlinBypassLan &&
            (lanPlan == null || lanPlan["bypassLan"] == "1")

        val spoofBypassIp =
            if (kind == VpnManager.KIND_SNISPOOF) sniSpoofEdgeIp(configJson) else null

        sniSpoofEdge = spoofBypassIp
        val descriptor = try {
            Builder().apply {
                setSession(remark.ifBlank { "Z Security" })
                setMtu(tunMtu)

                addAddress(iface.ipv4Router, 30)
                // Always capture IPv6, even when the IPv6 setting is
                // off: without an address+route here, IPv6 traffic
                // bypasses the TUN entirely on v6 networks (leak).
                // With the setting off hev has no IPv6 netif and drops
                // it, so apps fall back to IPv4 inside the tunnel.
                addAddress(iface.ipv6Router, 126)
                addLanAwareRoutes(bypassLan, ipv6 = true, excludeIp = spoofBypassIp)
                applyAppRules(settings)

                if (kind == VpnManager.KIND_XRAY) {
                    val vpnDns = if (settings.localDnsEnabled) emptyList()
                    else vpnDnsServers(settings.vpnDns, settings.enableIpv6)
                    if (vpnDns.isNotEmpty()) vpnDns.forEach { runCatching { addDnsServer(it) } }
                    else addDnsServersFrom(configJson)
                } else {
                    val primary = if (settings.remoteDnsMode == "custom") {
                        settings.remoteDnsPrimary.ifBlank { "8.8.8.8" }
                    } else "8.8.8.8"
                    val fallback = if (settings.remoteDnsMode == "custom") {
                        settings.remoteDnsFallback.ifBlank { "1.1.1.1" }
                    } else "1.1.1.1"
                    runCatching { addDnsServer(primary) }
                    runCatching { addDnsServer(fallback) }
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) setMetered(false)
            }.establish()
        } catch (e: Exception) {
            Log.e(TAG, "establish failed", e)
            null
        }
        if (descriptor == null) {
            VpnManager.onError(getString(R.string.engine_no_interface))
            stopEverything()
            return
        }
        val held = tun
        holdingTunActive = false
        tun = descriptor
        if (held != null && held !== descriptor) runCatching { held.close() }
        advance(VpnNotifications.Stage.Interface)

        VpnManager.setActiveKind(kind)

        when (kind) {
            VpnManager.KIND_PSIPHON -> startPsiphon(configJson, descriptor, tunMtu)
            VpnManager.KIND_GEPH -> startGeph(configJson, descriptor, tunMtu)
            VpnManager.KIND_AETHER -> startAether(configJson, descriptor, tunMtu)
            VpnManager.KIND_DNS_TUNNEL -> startDnsTunnel(configJson, descriptor, tunMtu, settings)
            VpnManager.KIND_MASTERDNS -> startMasterDns(configJson, descriptor, tunMtu, settings)
            VpnManager.KIND_TOR -> startTor(settings, descriptor, tunMtu)
            VpnManager.KIND_SSH -> startSsh(configJson, descriptor, tunMtu, settings)
            VpnManager.KIND_SNISPOOF -> startSniSpoof(configJson, socksPort, descriptor, tunMtu)
            VpnManager.KIND_CROSS_CHAIN -> startCrossChain(configJson, descriptor, tunMtu, settings)
            else -> startXray(configJson, socksPort, descriptor, tunMtu)
        }
    }

    private fun startSniSpoof(configJson: String, socksPort: Int, descriptor: ParcelFileDescriptor, tunMtu: Int) {
        scope.launch {
            try {
                val wrapper = JSONObject(configJson)
                val xray = wrapper.getJSONObject("xray")
                val sni = wrapper.getJSONObject("sni")
                val fakeSni = sni.optString("fakeSni")
                val cleanIp = sni.optString("cleanIp")

                if (!SniSpoofController.rootAvailable()) {
                    VpnManager.onError(getString(R.string.snispoof_needs_root))
                    stopEverything(); return@launch
                }

                val orig = readProxyOutbound(xray)
                if (orig == null) {
                    VpnManager.onError(getString(R.string.engine_snispoof_no_outbound))
                    stopEverything(); return@launch
                }
                val (realHost, realPort) = orig

                val connectIp = sniSpoofEdge ?: cleanIp.ifBlank {
                    runCatching { java.net.InetAddress.getByName(realHost).hostAddress }.getOrNull() ?: realHost
                }
                val listenPort = LocalPortPicker.pick(SNISPOOF_PORT)
                val controller = SniSpoofController(this@ZedVpnService, "$connectIp:$realPort", fakeSni, listenPort)
                sniSpoof = controller
                if (!controller.start()) {
                    VpnManager.onError(getString(R.string.snispoof_needs_root))
                    stopEverything(); return@launch
                }
                writeProxyOutbound(xray, "127.0.0.1", listenPort)

                val port = freePairFor(socksPort)
                if (!XrayController.start(this@ZedVpnService, ported(xray.toString(), port))) {
                    VpnManager.onError(coreStartError())
                    stopEverything(); return@launch
                }

                if (!bridge(descriptor, port, tunMtu, pipeline = true)) return@launch

                if (!TunnelReadiness.verify(port, timeoutMs = 7_000, attempts = 4)) {
                    val reason = if ((sniSpoof?.ackTimeouts ?: 0) > 0) {
                        R.string.snispoof_no_ack
                    } else {
                        R.string.snispoof_no_traffic
                    }
                    VpnManager.onError(getString(reason))
                    stopEverything(); return@launch
                }
                VpnManager.activeSocksPort = port
                finishConnected()
            } catch (e: Exception) {
                Log.e(TAG, "sni-spoof start failed", e)
                VpnManager.onError(engineFailed(R.string.engine_failed_snispoof, e.message))
                stopEverything()
            }
        }
    }

    private fun readProxyOutbound(xray: JSONObject): Pair<String, Int>? {
        val ob = proxyOutbound(xray) ?: return null
        val settings = ob.optJSONObject("settings") ?: return null
        val node = settings.optJSONArray("vnext")?.optJSONObject(0)
            ?: settings.optJSONArray("servers")?.optJSONObject(0) ?: return null
        val host = node.optString("address").ifBlank { return null }
        val port = node.optInt("port", 0).takeIf { it > 0 } ?: return null
        return host to port
    }

    private fun writeProxyOutbound(xray: JSONObject, host: String, port: Int) {
        val ob = proxyOutbound(xray) ?: return
        val settings = ob.optJSONObject("settings") ?: return
        val node = settings.optJSONArray("vnext")?.optJSONObject(0)
            ?: settings.optJSONArray("servers")?.optJSONObject(0) ?: return
        node.put("address", host); node.put("port", port)
    }

    private fun proxyOutbound(xray: JSONObject): JSONObject? {
        val arr = xray.optJSONArray("outbounds") ?: return null
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            if (o.optString("tag") == "proxy") return o
        }
        return arr.optJSONObject(0)
    }

    private fun startSsh(
        configJson: String,
        descriptor: ParcelFileDescriptor?,
        tunMtu: Int,
        appSettings: AppSettings,
    ) {
        val sshProfile = try {
            kotlinx.serialization.json.Json.decodeFromString(
                dev.cluvex.zedsecure.domain.config.SshProfile.serializer(), configJson,
            )
        } catch (e: Exception) {
            Log.e(TAG, "bad SSH config", e)
            VpnManager.onError(getString(R.string.engine_invalid_config_ssh))
            stopEverything(); return
        }
        scope.launch {
            val controller = SshController(
                profile = sshProfile,
                cipher = appSettings.sshCipher,
                compression = appSettings.sshCompression,
                listenPort = LocalPorts.SSH,
                maxListenPort = LocalPorts.SSH_MAX,
            )
            ssh = controller
            val port = controller.start()
            if (port < 0) {
                VpnManager.onError(engineFailed(R.string.engine_failed_ssh, controller.lastError))
                stopEverything(); return@launch
            }
            bridgeEngine(descriptor, port, tunMtu)
        }
    }

    private fun startTor(settings: AppSettings, descriptor: ParcelFileDescriptor?, tunMtu: Int) {
        val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
        val torPort = LocalPortPicker.pickRandom()
        val controller = dev.cluvex.zedsecure.core.tor.TorController(
            context = this,
            settings = settings,
            onBootstrapped = {
                if (bridged.compareAndSet(false, true)) bridgeEngine(descriptor, torPort, tunMtu, onion = true)
            },
            onProgress = { pct -> LogBus.append("I/Tor bootstrap $pct%") },
            onStopped = { reason ->
                onTunnelFailed(reason)
            },
            socksPort = torPort,
        )
        tor = controller
        if (!controller.start()) stopEverything() else armTorBootstrapDeadline(bridged)
    }

    private fun startDnsTunnel(
        configJson: String,
        descriptor: ParcelFileDescriptor?,
        tunMtu: Int,
        appSettings: AppSettings,
    ) {
        val dnsProfile = try {
            kotlinx.serialization.json.Json.decodeFromString(
                dev.cluvex.zedsecure.domain.config.DnsTunnelProfile.serializer(), configJson,
            )
        } catch (e: Exception) {
            Log.e(TAG, "bad DNS-tunnel config", e)
            VpnManager.onError(getString(R.string.engine_invalid_config_dnstunnel))
            stopEverything(); return
        }
        val pool = if (appSettings.dnsPoolEnabled) {
            appSettings.dnsPoolText.split('\n', ',').map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
        } else emptyList()
        val controller = DnsTunnelController(
            dnsProfile,
            listenPort = LocalPorts.DNS_TUNNEL,
            maxListenPort = LocalPorts.DNS_TUNNEL_MAX,
            pool = pool,
            poolFullVerification = appSettings.dnsPoolFullVerification,
        )
        dnsTunnel = controller
        val port = controller.start()
        if (port < 0) {
            VpnManager.onError(engineFailed(R.string.engine_failed_dnstunnel, controller.lastError))
            stopEverything(); return
        }

        val upstreamPort = if (dnsProfile.sshEnabled && dnsProfile.sshHost.isNotBlank()) {
            val sshProfile = dev.cluvex.zedsecure.domain.config.SshProfile(
                host = dnsProfile.sshHost,
                port = dnsProfile.sshPort,
                username = dnsProfile.sshUsername,
                authType = dnsProfile.sshAuthType,
                password = dnsProfile.sshPassword,
                privateKey = dnsProfile.sshPrivateKey,
                keyPassphrase = dnsProfile.sshKeyPassphrase,
                hostKey = dnsProfile.sshHostKey,
            )
            val sshController = SshController(
                profile = sshProfile,
                cipher = appSettings.sshCipher,
                compression = appSettings.sshCompression,
                listenPort = LocalPorts.SSH_OVER_DNS,
                maxListenPort = LocalPorts.SSH_OVER_DNS_MAX,
                proxySocksHost = "127.0.0.1",
                proxySocksPort = port,
                // 3.4.23: the DNS-tunnel listener requires the
                // session token (exit auth stays inside zeddns).
                proxySocksUser = localAuth?.user.orEmpty(),
                proxySocksPass = localAuth?.pass.orEmpty(),
                through = dnsProfile.domain,
            )
            ssh = sshController
            val sshPort = sshController.start()
            if (sshPort < 0) {
                VpnManager.onError(engineFailed(R.string.engine_failed_ssh_over_dns, sshController.lastError))
                stopEverything(); return
            }
            Log.i(TAG, "DNS+SSH: SSH SOCKS on $sshPort (via DNS tunnel $port)")
            sshPort
        } else {
            port
        }

        bridgeEngine(descriptor, upstreamPort, tunMtu, unreachable = R.string.dns_tunnel_unreachable)
    }

    private fun startMasterDns(
        configJson: String,
        descriptor: ParcelFileDescriptor?,
        tunMtu: Int,
        appSettings: AppSettings,
    ) {
        val profile = try {
            kotlinx.serialization.json.Json.decodeFromString(
                dev.cluvex.zedsecure.domain.config.MasterDnsProfile.serializer(), configJson,
            )
        } catch (e: Exception) {
            Log.e(TAG, "bad MasterDNS config", e)
            VpnManager.onError(getString(R.string.engine_invalid_config_masterdns))
            stopEverything(); return
        }

        val effective = if (appSettings.dnsGlobalResolverEnabled && appSettings.dnsGlobalResolvers.isNotBlank()) {
            profile.copy(resolvers = appSettings.dnsGlobalResolvers)
        } else profile
        val pool = if (appSettings.dnsPoolEnabled) {
            appSettings.dnsPoolText.split('\n', ',').map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
        } else emptyList()
        val controller = MasterDnsController(
            effective, filesDir,
            listenPort = LocalPorts.MASTER_DNS,
            maxListenPort = LocalPorts.MASTER_DNS_MAX,
            pool = pool,
            poolFullVerification = appSettings.dnsPoolFullVerification,
        )
        masterDns = controller
        val port = controller.start()
        if (port < 0) {
            if (controller.stopped) return
            VpnManager.onError(masterDnsError(controller))
            stopEverything(); return
        }

        if (!controller.awaitReady(MASTERDNS_IDLE_TIMEOUT_MS, MASTERDNS_MAX_WAIT_MS)) {
            if (controller.stopped) return
            VpnManager.onError(masterDnsError(controller))
            stopEverything(); return
        }
        bridgeEngine(descriptor, port, tunMtu)
    }

    private fun masterDnsError(c: MasterDnsController): String = when (val f = c.failure) {
        is MasterDnsController.Failure.NoUsableResolver ->
            getString(R.string.masterdns_no_resolver, f.tried)
        is MasterDnsController.Failure.SessionRefused ->
            getString(R.string.masterdns_session_refused, f.usable, f.reason.ifBlank { "—" })
        is MasterDnsController.Failure.Stalled ->
            getString(R.string.masterdns_stalled, f.checked, f.total, f.usable)
        is MasterDnsController.Failure.Other ->
            getString(R.string.masterdns_failed_reason, f.reason.take(200))
        null -> getString(R.string.masterdns_failed)
    }

    private fun startOpenConnect(configJson: String, appSettings: AppSettings) {
        VpnManager.setActiveKind(kind)
        val profile = try {
            kotlinx.serialization.json.Json.decodeFromString(
                dev.cluvex.zedsecure.domain.config.OpenConnectProfile.serializer(), configJson,
            )
        } catch (e: Exception) {
            Log.e(TAG, "bad OpenConnect config", e)
            VpnManager.onError(getString(R.string.engine_invalid_config_openconnect))
            stopEverything(); return
        }
        val controller = OpenConnectController(
            service = this,
            profile = profile,
            filesDir = filesDir,
            onLog = { level, msg -> Log.println(if (level <= 0) Log.ERROR else Log.INFO, "OpenConnect", msg) },

            configureBuilder = { b -> b.applyAppRules(appSettings, selfInTunnel = true) },

            fallbackDns = appSettings.vpnDns.split(',', ' ').map { it.trim() }.filter { it.isNotEmpty() },
            onUp = { finishConnected() },
            onDown = { reason -> onTunnelFailed(reason) },
        )
        openConnect = controller
        if (!controller.start()) stopEverything()
    }

    /**
     * 3.4.16 per-app config exits: start each assigned managed
     * core (Aether/Psiphon/Geph) on its own loopback SOCKS port
     * before sing-box, whose package_name rules route each app
     * to its own config. Cores that are not up yet fail closed
     * (no direct outbound in the generated config). Stopped in
     * stopEngines with the rest of the session.
     */
    private fun startPerAppLocalCores(): Boolean {
        if (perAppLocalCores.isEmpty()) return true
        // Explicit per-app routing the user configured: each
        // assigned profile is its own named exit beside sing-box.
        // Counted in the log, never a hidden extra core.
        LogBus.append(
            "I/cores engaged=sing_box+" +
                perAppLocalCores.joinToString("+") { it.kind } +
                " (explicit per-app exits)",
        )
        synchronized(perAppCoreStops) { if (perAppCoreStops.isNotEmpty()) return true }
        for (core in perAppLocalCores) {
            runCatching {
                when (core.kind) {
                    VpnManager.KIND_AETHER -> {
                        val profile = kotlinx.serialization.json.Json.decodeFromString(
                            dev.cluvex.zedsecure.domain.config.AetherProfile.serializer(),
                            core.configJson,
                        )
                        val controller = AetherController(
                            context = this,
                            profile = profile,
                            workDirName = "aether-perapp-" +
                                core.profileId.hashCode().toUInt().toString(16),
                            socksPort = core.socksPort,
                            httpPort = LocalPortPicker.pickRandom(setOf(core.socksPort)),
                            onEstablished = { Log.i(TAG, "per-app aether exit up on ${core.socksPort}") },
                            onStopped = { Log.w(TAG, "per-app aether exit stopped: $it") },
                        )
                        controller.start()
                        synchronized(perAppCoreStops) { perAppCoreStops += { controller.stop() } }
                    }
                    VpnManager.KIND_PSIPHON -> {
                        val controller = PsiphonController(
                            service = this,
                            configJson = core.configJson,
                            onSocksPort = {},
                            onEstablished = { Log.i(TAG, "per-app psiphon exit up on ${core.socksPort}") },
                            onStopped = { Log.w(TAG, "per-app psiphon exit stopped: $it") },
                        )
                        controller.start()
                        synchronized(perAppCoreStops) { perAppCoreStops += { controller.stop() } }
                    }
                    VpnManager.KIND_GEPH -> {
                        val profile = gephProfileOf(core.configJson)
                        if (profile != null) {
                            val controller = GephController(
                                this, stem = "perapp-" + core.profileId.take(8),
                            )
                            synchronized(perAppCoreStops) { perAppCoreStops += { controller.stop() } }
                            scope.launch(kotlinx.coroutines.Dispatchers.IO) {
                                if (controller.start(profile, core.socksPort, 0)) {
                                    controller.awaitReady(40_000L)
                                }
                            }
                        }
                    }
                }
            }.onFailure {
                Log.e(TAG, "per-app core ${core.kind} failed to start", it)
                return false
            }
        }
        return true
    }

    private fun startSingBox(configJson: String, appSettings: AppSettings) {
        if (!startPerAppLocalCores()) {
            VpnManager.onError("per-app exit failed to start")
            stopEverything()
            return
        }
        VpnManager.setActiveKind(kind)
        advance(VpnNotifications.Stage.Engine)
        val engine = SingBoxEngine(
            service = this,
            session = remark,
            settings = appSettings,
            onLog = { LogBus.append(it) },
            onStopped = { reason -> onTunnelFailed(reason) },
        )
        singBox = engine
        singBoxLastUp = 0L
        singBoxLastDown = 0L
        val securedJson = localAuth?.let { dev.cluvex.zedsecure.domain.config.LocalProxyAuth.secureSingBox(configJson, it) } ?: configJson
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            try {
                engine.start(securedJson)
            } catch (e: Exception) {
                Log.e(TAG, "sing-box failed to start", e)
                VpnManager.onError(engineFailed(R.string.engine_singbox_failed, e.message))
                stopEverything()
                return@launch
            }
            VpnManager.activeSocksPort = dev.cluvex.zedsecure.domain.config.SingBoxConfigs.localPortOf(configJson)
            advance(VpnNotifications.Stage.Tunnel)
            finishConnected()
        }
    }

    private fun engineFailed(res: Int, reason: String?): String =
        reason?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { getString(R.string.engine_failed_with_reason, getString(res), it.take(240)) }
            ?: getString(res)

    private fun coreStartError(error: String? = XrayController.lastError): String {
        val raw = error ?: return getString(R.string.core_start_failed)

        Regex("failed to (?:check|load) code ([^ ]+) from ([^ :]+)").find(raw)?.let { m ->
            return getString(R.string.core_geo_code_missing, m.groupValues[1], m.groupValues[2])
        }

        Regex("failed to open (geoip[^ :]*\\.dat|geosite[^ :]*\\.dat)").find(raw)?.let { m ->
            return getString(R.string.core_geo_file_missing, m.groupValues[1])
        }
        return getString(R.string.core_start_failed_reason, raw.take(240))
    }

    private fun startEngineProxyOnly(configJson: String, settings: AppSettings) {
        killSwitchEnabled = false
        connectAttemptActive = false
        VpnManager.setActiveKind(kind)
        val dns = kind == VpnManager.KIND_DNS_TUNNEL || kind == VpnManager.KIND_MASTERDNS
        val mtu = if (dns) 1280 else settings.vpnMtu.coerceIn(1000, 9000)
        when (kind) {
            VpnManager.KIND_PSIPHON -> startPsiphon(configJson, null, mtu)
            VpnManager.KIND_GEPH -> startGeph(configJson, null, mtu)
            VpnManager.KIND_AETHER -> startAether(configJson, null, mtu)
            VpnManager.KIND_DNS_TUNNEL -> startDnsTunnel(configJson, null, mtu, settings)
            VpnManager.KIND_MASTERDNS -> startMasterDns(configJson, null, mtu, settings)
            VpnManager.KIND_TOR -> startTor(settings, null, mtu)
            VpnManager.KIND_SSH -> startSsh(configJson, null, mtu, settings)
            // Cross-chain needs the TUN bridge; never silently start
            // nothing in proxy-only mode.
            else -> {
                VpnManager.onError(getString(R.string.crosschain_outer_failed))
                stopEverything()
            }
        }
    }

    private fun startProxyOnly(configJson: String, socksPort: Int) {
        killSwitchEnabled = false
        connectAttemptActive = false
        VpnManager.setActiveKind(kind)
        advance(VpnNotifications.Stage.Engine)
        if (!XrayController.start(this, ported(configJson, socksPort))) {
            VpnManager.onError(coreStartError())
            stopEverything()
            return
        }
        onXrayStarted()
        VpnManager.activeSocksPort = socksPort
        finishConnected()
    }

    private fun vpnDnsServers(value: String, ipv6: Boolean): List<String> =
        value.split(',', ' ', '\n', ';')
            .map { it.trim() }
            .filter { it.isNotEmpty() && XrayJsonBuilder.isIpLiteral(it) }
            .filter { ipv6 || !it.contains(':') }
            .distinct()

    private fun startXray(configJson: String, preferredPort: Int, descriptor: ParcelFileDescriptor, tunMtu: Int) {
        val socksPort = freePairFor(preferredPort)
        if (!XrayController.start(this, ported(configJson, socksPort))) {
            VpnManager.onError(coreStartError())
            stopEverything()
            return
        }
        onXrayStarted()

        if (!bridge(descriptor, socksPort, tunMtu, pipeline = true)) return
        VpnManager.activeSocksPort = socksPort
        finishConnected()
    }

    private fun ported(json: String, port: Int): String {
        val moved = XrayJsonBuilder.withLocalPorts(json, LocalPorts.XRAY_SOCKS, port)
        return localAuth?.let { dev.cluvex.zedsecure.domain.config.LocalProxyAuth.secureXray(moved, it, port) } ?: moved
    }

    private fun freePairFor(preferred: Int): Int {
        val deadline = System.currentTimeMillis() + PORT_WAIT_MS
        while (true) {
            if (LocalPortPicker.isFree(preferred) && LocalPortPicker.isFree(preferred + 1)) return preferred
            if (System.currentTimeMillis() >= deadline) break
            Thread.sleep(PORT_RETRY_MS)
        }
        return LocalPortPicker.pickPair(preferred + 2).also {
            LogBus.append("W/Engine port $preferred is taken by another app; using $it")
        }
    }

    private fun onXrayStarted() {
        autoSelectSession = AutoSelect.activate()
        if (!autoSelectSession) return
        LogBus.append("I/Auto-select: started over ${AutoSelect.session.value?.memberProfiles?.size ?: 0} servers")
        watchNetworkChanges()
    }

    private fun pollAutoSelect() {
        val events = AutoSelect.poll()
        val session = AutoSelect.session.value ?: return
        val container = (application as dev.cluvex.zedsecure.ZedSecureApp).container
        val selectedId = session.selectedProfileId ?: return
        container.configRepository.rememberAutoSelectPick(session.profileId, selectedId)
        val picked = container.configRepository.profile(selectedId) ?: return
        val label = getString(R.string.auto_notif_remark, picked.name)
        if (label != remark || picked.engineLabel != engineName) {
            remark = label
            engineName = picked.engineLabel
            VpnManager.onConnected(remark)
        }
        events.forEach { e ->
            val from = session.memberProfiles[e.from]?.let { container.configRepository.profile(it)?.name } ?: e.from
            val to = session.memberProfiles[e.to]?.let { container.configRepository.profile(it)?.name } ?: e.to
            LogBus.append("I/Auto-select: ${e.reason} $from -> $to")
        }
    }

    private fun watchNetworkChanges() {
        if (networkWatch != null) return
        val callback = object : android.net.ConnectivityManager.NetworkCallback() {
            private var current: android.net.Network? = null
            private var pending: Job? = null

            override fun onAvailable(network: android.net.Network) {
                TunnelReadiness.noteNetworkChanged()
                val previous = current
                current = network

                // Rust-first (3.4.57, op extra12b_network_change):
                // synthetic network ids only. Rust ignore is accepted
                // only on exact equality with the Kotlin ignore;
                // mismatch/null keeps the Kotlin watcher unchanged.
                val kotlinIgnore = previous == null || previous == network
                val rustNet = RustGate36.fields(
                    "extra12b_network_change",
                    "event=available\nkind=autoselect\nautoSelectSession=1\n" +
                        "previousNetwork=${if (previous == null) -1 else 1}\n" +
                        "currentNetwork=${if (previous == network) 1 else 2}",
                )
                if (kotlinIgnore &&
                    (rustNet == null || rustNet["decision"] == "ignore_first_or_same_network")
                ) return
                if (kotlinIgnore) return
                pending?.cancel()

                pending = scope.launch {
                    delay(NETWORK_SETTLE_MS)
                    LogBus.append("I/Auto-select: network changed, re-measuring every server")
                    AutoSelect.networkChanged()
                }
            }
        }
        UnderlyingNetwork.watch(this, callback)
            .onSuccess { networkWatch = callback }
            .onFailure { Log.w(TAG, "network watch unavailable", it) }
    }

    private fun stopAutoSelectSession() {
        networkWatch?.let { UnderlyingNetwork.unwatch(this, it) }
        networkWatch = null
        if (autoSelectSession) AutoSelect.end()
        autoSelectSession = false
    }

    private fun startPsiphon(configJson: String, descriptor: ParcelFileDescriptor?, tunMtu: Int) {
        val socksPort = java.util.concurrent.atomic.AtomicInteger(0)
        val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
        val controller = PsiphonController(
            service = this,
            configJson = configJson,
            onSocksPort = { port -> socksPort.set(port) },
            onEstablished = {
                if (bridged.compareAndSet(false, true)) bridgeEngine(descriptor, socksPort.get(), tunMtu)
            },
            onStopped = { reason ->
                onTunnelFailed(reason)
            },
            onRegion = { region -> VpnManager.onExitCountry(region) },
        )
        psiphon = controller
        if (!controller.start()) stopEverything()
    }

    /** The Geph profile (with its unsealed secret) from the engine config. */
    private fun gephProfileOf(configJson: String): dev.cluvex.zedsecure.domain.config.GephProfile? =
        runCatching {
            kotlinx.serialization.json.Json.decodeFromString(
                dev.cluvex.zedsecure.domain.config.GephProfile.serializer(), configJson,
            )
        }.getOrNull()?.takeIf { it.isValid }

    private fun startGeph(configJson: String, descriptor: ParcelFileDescriptor?, tunMtu: Int, exitPolicy: String = "") {
        val profile = gephProfileOf(configJson)
        if (profile == null) {
            VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return
        }
        if (!GephController.isSupported(this)) {
            VpnManager.onError(getString(R.string.geph_missing)); stopEverything(); return
        }
        val controller = GephController(this)
        geph = controller
        val port = LocalPortPicker.pickRandom()
        val httpPort = 0 // no unauthenticated HTTP listener; TUN bridge uses SOCKS only
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            if (!controller.start(profile, port, httpPort) || !controller.awaitReady()) {
                if (geph !== controller) return@launch
                // Same failure path as Psiphon: onTunnelFailed routes
                // through the kill-switch hold when it is armed.
                onTunnelFailed(controller.failureMessage())
                return@launch
            }
            if (geph !== controller) return@launch
            // 3.4.24: Geph fallback carrying an explicit Aether
            // policy must prove its exit before bridging; unknown
            // or IR exit for "!IR" is fail-closed, never bridged.
            if (exitPolicy.isNotBlank()) {
                var loc: String? = null
                repeat(3) { if (loc == null) { loc = TunnelReadiness.exitLoc(port); if (loc == null) Thread.sleep(1_000) } }
                val ok = if (exitPolicy == "!IR") loc != null && loc != "IR"
                    else loc == exitPolicy
                if (!ok) {
                    LogBus.append("E/Geph fallback exit loc ${loc ?: "?"} does not honor policy $exitPolicy; fail-closed")
                    controller.stop(); if (geph === controller) geph = null
                    onTunnelFailed("Geph exit does not honor exit policy")
                    return@launch
                }
            }
            bridgeEngine(descriptor, port, tunMtu)
        }
    }

    /**
     * Geph handshake-steering stage (3.4.16): Geph pinned to the
     * explicit exit country carries only Aether's handshake, like
     * the Psiphon helper. Returns false when no usable Geph
     * profile exists so the caller falls through to Psiphon.
     * Failure/timeout advances to the Psiphon stage; it never
     * launches Aether direct itself.
     */
    private fun startGephSteering(
        profile: dev.cluvex.zedsecure.domain.config.AetherProfile,
        configJson: String,
        descriptor: ParcelFileDescriptor?,
        tunMtu: Int,
        suppressPin: Boolean,
        exitCountry: String,
        exitPolicy: String = exitCountry,
    ): Boolean {
        if (!GephController.isSupported(this)) {
            Log.w(TAG, "geph steering unavailable: core not supported")
            return false
        }
        val container = (application as dev.cluvex.zedsecure.ZedSecureApp).container
        val gephVpnProfile = container.configRepository.profiles.value
            .firstOrNull { it.gephSettings() != null }
        if (gephVpnProfile == null) {
            Log.w(TAG, "geph steering unavailable: no geph profile")
            return false
        }
        // The stored profile carries no secret; it is sealed
        // separately and unsealed only here (same as StartPlanner).
        val secret = container.configRepository
            .storedGephSecret(gephVpnProfile.subscriptionId)
        if (secret == null) {
            Log.w(TAG, "geph steering unavailable: no stored geph secret")
            return false
        }
        val pinned = gephVpnProfile.gephSettings()!!.copy(
            secret = secret, allowDirect = false,
            exitCountry = exitCountry, exitCity = "", exitHostname = "",
        )
        if (!pinned.isValid) {
            Log.w(TAG, "geph steering unavailable: pinned profile invalid")
            return false
        }
        val controller = GephController(this, stem = "helper")
        aetherHandshakeGeph = controller
        val stopMark = stopRequests.get()
        val port = LocalPortPicker.pickRandom()
        Log.i(TAG, "aether exit $exitCountry: geph handshake helper pinned to $exitCountry")
        LogBus.append("I/Aether: geph handshake helper for exit $exitCountry")
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            val ready = controller.start(pinned, port, 0) &&
                controller.awaitReady(40_000L)
            val current = aetherHandshakeGeph === controller &&
                stopRequests.get() == stopMark && !userStop && !sealed
            if (!current) {
                if (aetherHandshakeGeph === controller) aetherHandshakeGeph = null
                controller.stop()
                return@launch
            }
            // awaitReady proves traffic, not the exit country:
            // verify it through the helper SOCKS before steering.
            var loc: String? = null
            if (ready) repeat(3) { if (loc == null) { loc = TunnelReadiness.exitLoc(port); if (loc == null) Thread.sleep(1_000) } }
            val kotlinLocOk = ready && if (exitPolicy == "!IR") loc != null && loc != "IR"
                else loc == exitCountry
            // Rust-first (3.4.57, ops geph_steering_outcome and
            // m15o_geph_steering_result): flags/policy/loc only, secret
            // presence never crosses. Launch requires Kotlin locOk AND
            // every parseable Rust locOk; null falls back to Kotlin.
            // tryGephFallback below remains the fallback arbiter.
            val gephFallbackAllowed = descriptor != null && !gephFallbackTried &&
                !userStop && !connected &&
                container.settingsRepository.settings.value.chainFallbackEnabled &&
                lastAetherExitPolicy.startsWith("US-STRICT").not()
            val notIrNat64 = dev.cluvex.zedsecure.domain.config.AetherProfile
                .notIrNat64Country(profile) != null
            val rustOutcome = RustGate36.fields(
                "geph_steering_outcome",
                "ready=${RustGate36.flag(ready)}\ncurrent=1\nexitPolicy=$exitPolicy\n" +
                    "pinCountry=$exitCountry\nloc=${loc ?: ""}\n" +
                    "notIrNat64Available=${RustGate36.flag(notIrNat64)}\n" +
                    "gephFallbackAvailable=${RustGate36.flag(gephFallbackAllowed)}",
            )
            val rustResult = RustGate36.fields(
                "m15o_geph_steering_result",
                "ready=${RustGate36.flag(ready)}\nexitPolicy=$exitPolicy\n" +
                    "pinnedCountry=$exitCountry\nloc=${loc ?: ""}\nsessionCurrent=1\n" +
                    "notIrNat64Available=${RustGate36.flag(notIrNat64)}\n" +
                    "gephFallbackAllowed=${RustGate36.flag(gephFallbackAllowed)}",
            )
            val locOk = kotlinLocOk &&
                (rustOutcome == null || rustOutcome["locOk"] == "1") &&
                (rustResult == null || rustResult["locOk"] == "1")
            if (ready && !locOk) {
                Log.w(TAG, "geph helper exit country is not $exitCountry; not steering")
            }
            if (locOk && aetherHandshakeGeph === controller &&
                stopRequests.get() == stopMark && !userStop && !sealed
            ) {
                Log.i(TAG, "geph handshake helper ready; launching Aether steered")
                launchAether(
                    profile, descriptor, tunMtu, null,
                    handshakeSocksPort = port, verifyExitLoc = true, suppressPin = suppressPin,
                )
            } else {
                if (aetherHandshakeGeph === controller) aetherHandshakeGeph = null
                controller.stop()
                // 3.4.24: "!IR" next stage is the core-native
                // gool+nat64 NL exit (stricter than !IR), not the
                // weak Psiphon helper gate (device log 16:11: two
                // 40s helper attempts, zero tunnels). Explicit
                // MASQUE keeps steering and falls to Psiphon.
                val nat64 = dev.cluvex.zedsecure.domain.config.AetherProfile
                    .notIrNat64Country(profile)
                if (exitPolicy == "!IR" && nat64 != null) {
                    Log.w(TAG, "geph handshake helper failed; gool+nat64 $nat64 native for !IR, no psiphon gate")
                    LogBus.append("W/Aether: geph helper failed; gool+nat64 $nat64 for !IR")
                    launchAether(
                        profile.copy(exitCountry = nat64), descriptor, tunMtu, null,
                        handshakeSocksPort = null, verifyExitLoc = true,
                        suppressPin = true,
                    )
                } else if (tryGephFallback(descriptor, tunMtu, force = true)) {
                    // 3.4.24: explicit MASQUE (device config) is
                    // never overridden to gool, for ANY foreign
                    // exit (US/NL/GB/FI/!IR/other). If Geph
                    // steering fails, healthy Geph full tunnel
                    // pinned to the policy country (NL for !IR)
                    // with loc proof is next, not the weak
                    // Psiphon helper gate.
                    Log.w(TAG, "geph steering failed; geph fallback for exit $exitPolicy")
                } else {
                    // 3.4.24 (Van/kain): no Geph profile / fallback
                    // disabled must not fall onto the weak Psiphon
                    // helper or release traffic; hold fail-closed.
                    Log.w(TAG, "geph steering/fallback unavailable; holding fail-closed, no psiphon gate")
                    LogBus.append("E/Aether: foreign exit unavailable without Geph; fail-closed hold")
                    onTunnelFailed("Foreign exit unavailable without Geph fallback")
                }
            }
        }
        return true
    }

    private fun startAether(
        configJson: String,
        descriptor: ParcelFileDescriptor?,
        tunMtu: Int,
        upstreamSocksPort: Int? = null,
        suppressPin: Boolean = false,
        steeringAttempt: Int = 0,
    ) {
        val profile = runCatching {
            kotlinx.serialization.json.Json.decodeFromString(
                dev.cluvex.zedsecure.domain.config.AetherProfile.serializer(), configJson,
            )
        }.getOrNull()
        if (profile == null) {
            VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return
        }
        val kotlinExitPolicy = when {
            profile.usStateStrict && profile.exitCountry.trim().uppercase() == "US" -> "US-STRICT"
            else -> profile.exitCountry.trim().uppercase()
        }
        // Rust-first (3.4.57, op m15o_exit_policy): policy/protocol/
        // transport/scan-mode strings and blank flags only; team,
        // endpoint and US-state values never cross. Rust policy is
        // used only on exact equality with Kotlin; null/mismatch
        // keeps the Kotlin policy unchanged.
        val rustExitPolicy = RustGate36.fields(
            "m15o_exit_policy",
            "exitCountry=${profile.exitCountry}\nprotocol=${profile.protocol}\n" +
                "transport=${profile.transport}\nteamBlank=${RustGate36.flag(profile.team.isBlank())}\n" +
                "usStateStrict=${RustGate36.flag(profile.usStateStrict)}\nscanMode=${profile.scanMode}\n" +
                "endpointBlank=${RustGate36.flag(profile.endpoint.isBlank())}\n" +
                "usStateBlank=${RustGate36.flag(profile.usState.isBlank())}\nlocs=",
        )?.get("lastAetherExitPolicy")?.takeIf { it == kotlinExitPolicy }
        lastAetherExitPolicy = rustExitPolicy ?: kotlinExitPolicy
        // Exit-country steering: with an exit policy and MASQUE/HTTP3,
        // first bring Psiphon up abroad (in the chosen country, or
        // anywhere for "!IR") and let Aether do only its handshake
        // through it, so Cloudflare hands out that exit while traffic
        // itself stays direct. The core then enforces AETHER_EXIT_LOC.
        // Skipped with a carrier upstream (the core rejects the
        // combination) and for Zero Trust profiles.
        // Single-flight: a previous steering helper/job must not be
        // overwritten and left running by a second start.
        aetherHandshakeJob?.cancel(); aetherHandshakeJob = null
        aetherHandshakePsiphon?.stop(); aetherHandshakePsiphon = null
        aetherHandshakeGeph?.stop(); aetherHandshakeGeph = null
        val exitCountry = profile.exitCountry.trim().uppercase()
        // 3.4.17: explicit exit in a NAT64 country (US/NL/GB/FI)
        // runs the core's own gool+nat64 method
        // (`aether --gool --nat64 US`, core help v2.5.0): the core
        // registers its WireGuard identity from inside WARP
        // through a public NAT64 there, so the exit lands in that
        // country with NO helper tunnel. This replaces the dead
        // Psiphon-helper gate for these countries (device log
        // 01:24: helper forced, zero tunnels, never connected).
        // verifyExitLoc ties Connected to the proven exit: if
        // NAT64 does not answer and the core dials direct, an IR
        // exit is rejected fail-closed, never silently accepted.
        // Endpoint-cache pin is suppressed: a MASQUE endpoint pin
        // must not steer the gool hops. TLS pinning untouched.
        // 3.4.48 (ماهان, from healthy 3.4.46; 3.4.47 set aside):
        // ONLY "!IR" (any country except Iran) becomes the
        // Aether Light parallel race. Empty/any-country, US and
        // every other path below are exactly the healthy 3.4.46
        // behaviour, untouched. Protocol/core untouched.
        if (upstreamSocksPort == null && exitCountry == "!IR" &&
            dev.cluvex.zedsecure.domain.config.AetherProfile.goolNat64Country(
                profile.copy(exitCountry = "NL"),
            ) != null
        ) {
            startAetherRace(profile, descriptor, tunMtu)
            return
        }
        // Rust-first (3.4.57, ops aether_steering_plan and
        // m15o_aether_start_route): policy/protocol/transport and
        // flags only, team value never crosses. The !IR race above
        // is not in Rust and already returned. Both Rust plans are
        // cross-checked against the Kotlin branch category below;
        // a parseable Rust hold for a foreign attempt-0 exit can
        // only add the same fail-closed hold Kotlin already takes,
        // never a direct launch. Null/mismatch: Kotlin branches
        // below run unchanged; startGephSteering stays the arbiter.
        val gephSteeringAvailable = GephController.isSupported(this) &&
            (application as dev.cluvex.zedsecure.ZedSecureApp).container
                .configRepository.profiles.value.any { it.gephSettings() != null }
        val steerInput = "exitCountry=$exitCountry\nprotocol=${profile.protocol}\n" +
            "transport=${profile.transport}\nteamBlank=${RustGate36.flag(profile.team.isBlank())}\n" +
            "steeringAttempt=$steeringAttempt\nsuppressPin=${RustGate36.flag(suppressPin)}\n" +
            "gephSteeringAvailable=${RustGate36.flag(gephSteeringAvailable)}"
        val rustPlan = RustGate36.fields(
            "aether_steering_plan",
            steerInput + "\nhasUpstreamSocks=${RustGate36.flag(upstreamSocksPort != null)}",
        )
        val rustRoute = RustGate36.fields(
            "m15o_aether_start_route",
            steerInput + "\nupstreamPresent=${RustGate36.flag(upstreamSocksPort != null)}",
        )
        val rustHold = rustPlan?.get("plan") == "hold_fail_closed" ||
            rustRoute?.get("action") == "hold_fail_closed"
        if (rustHold && steeringAttempt == 0 &&
            (exitCountry == "!IR" || (exitCountry.length == 2 && exitCountry != "IR")) &&
            dev.cluvex.zedsecure.domain.config.AetherProfile.goolNat64Country(profile) == null &&
            dev.cluvex.zedsecure.domain.config.AetherProfile.notIrNat64Country(profile) == null &&
            upstreamSocksPort == null && profile.team.isBlank()
        ) {
            // Same hold the Kotlin branch below takes when Geph
            // steering is unavailable; Rust only confirms it.
            Log.w(TAG, "rust steering plan holds foreign exit $exitCountry fail-closed")
        }
        val nat64Country = dev.cluvex.zedsecure.domain.config.AetherProfile
            .goolNat64Country(profile)
            ?.takeIf { upstreamSocksPort == null }
        if (nat64Country != null) {
            Log.i(TAG, "aether exit $nat64Country: gool+nat64 native, no helper")
            LogBus.append("I/Aether: gool+nat64 exit $nat64Country (no helper)")
            launchAether(
                profile, descriptor, tunMtu, null,
                handshakeSocksPort = null, verifyExitLoc = true,
                suppressPin = true,
            )
            return
        }
        // 3.4.25: "!IR" goes core-native gool+nat64 NL FIRST,
        // no Geph/Psiphon helper gate (3.4.24 log: helper
        // pinned NL, only then Aether). NL exit is stricter
        // than !IR and verifyExitLoc keeps it fail-closed.
        if (profile.exitCountry.trim().uppercase() == "!IR") {
            nat64Tried.clear()
            nat64Tried += dev.cluvex.zedsecure.domain.config.AetherProfile.NOT_IR_NAT64_COUNTRY
        }
        val notIrNat64 = dev.cluvex.zedsecure.domain.config.AetherProfile
            .notIrNat64Country(profile)?.takeIf { upstreamSocksPort == null }
        if (notIrNat64 != null) {
            Log.i(TAG, "aether exit !IR: gool+nat64 $notIrNat64 native, no helper")
            LogBus.append("I/Aether: gool+nat64 $notIrNat64 exit for !IR (no helper)")
            launchAether(
                profile.copy(exitCountry = notIrNat64), descriptor, tunMtu, null,
                handshakeSocksPort = null, verifyExitLoc = true,
                suppressPin = true,
            )
            return
        }
        val steer = upstreamSocksPort == null &&
            exitCountry.isNotBlank() && exitCountry != "IR" &&
            profile.team.isBlank() &&
            dev.cluvex.zedsecure.domain.config.AetherProfile
                .handshakeSteerable(profile.protocol, profile.transport)
        if (!steer) {
            launchAether(profile, descriptor, tunMtu, upstreamSocksPort, handshakeSocksPort = null, suppressPin = suppressPin)
            return
        }
        // 3.4.16: Geph steering first. The upstream Aether core
        // starts its own psiphon console binary for
        // --handshake-via <region>; this app ships no such binary
        // (zedcore is a library), so steering used our own Psiphon
        // helper with DisableTactics -- and on this network its
        // data plane dies (connected, then failed to activate,
        // zero bytes; 3.4.15 log, retry included). Geph carries
        // data on the same network and pins an exit country, so
        // it carries the handshake first; Psiphon helper is the
        // next stage, direct fail-closed launch the last. Exit
        // policy and TLS pinning are untouched.
        // 3.4.24 root cause (device log 16:11): "!IR" is 3 chars,
        // so the length==2 gate skipped healthy Geph steering and
        // fell into the weak Psiphon helper (2x40s, zero tunnels),
        // then direct IR rejection. "!IR" now steers via Geph
        // pinned to NL with loc != IR proof; without a Geph
        // profile it uses core-native gool+nat64 NL directly.
        // Psiphon is no longer the gate for "!IR".
        if (steeringAttempt == 0 && (exitCountry.length == 2 || exitCountry == "!IR")) {
            val pin = if (exitCountry == "!IR")
                dev.cluvex.zedsecure.domain.config.AetherProfile.NOT_IR_NAT64_COUNTRY
            else exitCountry
            if (startGephSteering(
                    profile, configJson, descriptor, tunMtu, suppressPin, pin,
                    exitPolicy = exitCountry,
                )
            ) return
            val nat64 = dev.cluvex.zedsecure.domain.config.AetherProfile
                .notIrNat64Country(profile)
            if (exitCountry == "!IR" && nat64 != null) {
                Log.i(TAG, "aether exit !IR: gool+nat64 $nat64 native, no helper")
                LogBus.append("I/Aether: gool+nat64 $nat64 exit for !IR (no helper)")
                launchAether(
                    profile.copy(exitCountry = nat64), descriptor, tunMtu, null,
                    handshakeSocksPort = null, verifyExitLoc = true,
                    suppressPin = true,
                )
                return
            }
        }
        // 3.4.24 (Van/kain): without a Geph profile, explicit
        // foreign MASQUE must not fall onto the Psiphon helper
        // gate (2x40s zero tunnels on device) nor launch direct
        // into a certain IR rejection. Hold fail-closed.
        if (steeringAttempt == 0 && (exitCountry == "!IR" ||
                (exitCountry.length == 2 && exitCountry != "IR"))
        ) {
            Log.w(TAG, "no geph steering for foreign exit $exitCountry; holding fail-closed, no psiphon gate")
            LogBus.append("E/Aether: foreign exit $exitCountry unavailable without Geph; fail-closed hold")
            onTunnelFailed("Foreign exit unavailable without Geph steering")
            return
        }
        val region = exitCountry.takeIf {
            it in dev.cluvex.zedsecure.domain.config.PsiphonRegions.CODES
        } ?: ""
        val socksPort = LocalPortPicker.pickRandom()
        val httpPort = LocalPortPicker.pickRandom(setOf(socksPort))
        val socks = java.util.concurrent.atomic.AtomicInteger(socksPort)
        val gate = AetherHandshakeGate()
        val stopMark = stopRequests.get()
        Log.i(TAG, "aether exit $exitCountry: psiphon handshake helper region '${region.ifBlank { "any" }}'")
        lateinit var helper: PsiphonController
        // Exactly one launch wins: steered (helper established) or
        // fallback (deadline / helper stopped). The fallback keeps the
        // profile untouched, so AETHER_EXIT_LOC and TLS pinning still
        // apply in the core; only the steering is skipped.
        fun launchFallback(why: String) {
            val current = aetherHandshakePsiphon === helper &&
                stopRequests.get() == stopMark && !userStop && !sealed
            if (!gate.tryLaunchFallback(current)) return
            val job = aetherHandshakeJob
            // Do not cancel ourselves when called from the 40s
            // timeout job; cancellation must not abort fallback.
            // Never cancel here: fallback may be running inside
            // that very timeout job. Gate prevents double launch.
            if (aetherHandshakeJob === job) aetherHandshakeJob = null
            if (aetherHandshakePsiphon === helper) aetherHandshakePsiphon = null
            Thread({ helper.stop() }, "psiphon-helper-stop").apply { isDaemon = true }.start()
            // Recheck after stop(): a stop landing in between must
            // not launch into a dead/newer session.
            if (stopRequests.get() != stopMark || userStop || sealed) return
            Log.w(TAG, "aether handshake helper $why; launching Aether directly without steering (TLS pinning enforced)")
            launchAether(
                profile, descriptor, tunMtu, null,
                handshakeSocksPort = null, verifyExitLoc = true, suppressPin = suppressPin,
            )
        }
        // 3.4.15: one fresh helper retry before the direct
        // fallback. With an explicit non-IR exit policy the direct
        // launch is deterministically rejected (direct exit lands
        // in IR; device log exit US -> IR rejected -> Geph), so a
        // single helper death must not end steering. The retry
        // re-enters startAether (fresh gate/ports/helper); the old
        // helper's callbacks fail their currency check against the
        // new helper and cannot launch. Exit policy and TLS
        // pinning are untouched; final fallback is unchanged.
        val retried = java.util.concurrent.atomic.AtomicBoolean(false)
        fun retryOrFallback(why: String) {
            val current = aetherHandshakePsiphon === helper &&
                stopRequests.get() == stopMark && !userStop && !sealed
            val kotlinRetry = steeringAttempt == 0 && current &&
                !gate.isLaunched && !retried.get()
            // Rust-first (3.4.56, op aether_helper_retry):
            // attempt/currency/gate flags only; helper identity,
            // stop mark and profile stay in Kotlin. The Rust
            // action selects the branch only on exact equality
            // with the Kotlin retry decision (including next
            // attempt and markRetried); null/malformed/
            // disagreeing wire falls back to Kotlin unchanged.
            // The retried CAS below remains the arbiter, so a
            // race can still only fall back, never retry twice.
            val rustRetry = rustBrainCall(
                "aether_helper_retry",
                "steeringAttempt=$steeringAttempt\n" +
                    "current=${if (current) 1 else 0}\n" +
                    "gateLaunched=${if (gate.isLaunched) 1 else 0}\n" +
                    "alreadyRetried=${if (retried.get()) 1 else 0}",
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
                val action = fields["action"]
                if (fields.keys != setOf(
                        "action", "nextSteeringAttempt", "markRetried",
                    ) ||
                    action != (if (kotlinRetry) "retry_helper" else "launch_fallback") ||
                    fields["nextSteeringAttempt"] != (if (kotlinRetry) "1" else "0") ||
                    fields["markRetried"] != (if (kotlinRetry) "1" else "0")
                ) {
                    null
                } else {
                    action == "retry_helper"
                }
            }
            // Rust-first (3.4.57, op m15o_handshake_helper_failure):
            // exact equality with the Kotlin retry decision; the
            // retried CAS remains the arbiter either way.
            val rustHelperFailure = RustGate36.exact(
                "m15o_handshake_helper_failure",
                "steeringAttempt=$steeringAttempt\nsessionCurrent=${RustGate36.flag(current)}\n" +
                    "gateLaunched=${RustGate36.flag(gate.isLaunched)}\n" +
                    "alreadyRetried=${RustGate36.flag(retried.get())}",
                mapOf(
                    "action" to if (kotlinRetry) "retry_steering_helper_once"
                        else "launch_fallback_direct_verified",
                    "nextSteeringAttempt" to if (kotlinRetry) "1" else "0",
                ),
            )
            val retryDecision = if (rustHelperFailure) kotlinRetry else (rustRetry ?: kotlinRetry)
            if (retryDecision &&
                retried.compareAndSet(false, true)
            ) {
                Log.w(TAG, "aether handshake helper $why; retrying steering helper once (attempt 2)")
                // Detach before stopping so the old helper's
                // onStopped cannot pass the currency check and
                // launch the direct fallback during the retry.
                if (aetherHandshakePsiphon === helper) aetherHandshakePsiphon = null
                Thread({ helper.stop() }, "psiphon-helper-stop").apply { isDaemon = true }.start()
                startAether(
                    configJson, descriptor, tunMtu,
                    suppressPin = suppressPin, steeringAttempt = 1,
                )
                return
            }
            launchFallback(why)
        }
        helper = PsiphonController(
            service = this,
            configJson = dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder.build(
                // MODE_DIRECT disables tactics: server tactics forced
                // in-proxy dial parameters that fail VerifySignature
                // (missing public key) for most candidates on a direct
                // connection, while the same Psiphon inside Aether
                // connects in seconds. Pool capped: one tunnel needed.
                profile = dev.cluvex.zedsecure.domain.config.PsiphonProfile(
                    country = region,
                    mode = dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder.MODE_DIRECT,
                ),
                dataDirPath = java.io.File(filesDir, "psiphon").apply { mkdirs() }.absolutePath,
                socksPort = socksPort,
                httpPort = httpPort,
                connectionWorkerPoolSize = 8,
                tunnelPoolSize = 1,
                // 3.4.15: helper carries only the handshake; plain
                // SSH connected then failed activation on device
                // (exit US log), so helper uses obfuscated/fronted
                // protocols only. See HELPER_PROTOCOLS.
                limitProtocols = dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder.HELPER_PROTOCOLS,
            ),
            onSocksPort = { port -> socks.set(port) },
            onEstablished = {
                // Same currency check as the fallback: a user stop or
                // a newer session during the helper must not launch
                // Aether into a stopped session.
                val current = aetherHandshakePsiphon === helper &&
                    stopRequests.get() == stopMark && !userStop && !sealed
                if (!current) {
                    if (aetherHandshakePsiphon === helper) aetherHandshakePsiphon = null
                    helper.stop()
                } else if (gate.tryLaunchSteered(current)) {
                    val job = aetherHandshakeJob
                    job?.cancel()
                    if (aetherHandshakeJob === job) aetherHandshakeJob = null
                    if (stopRequests.get() == stopMark && !userStop && !sealed) {
                        launchAether(profile, descriptor, tunMtu, null, handshakeSocksPort = socks.get(), verifyExitLoc = true, suppressPin = suppressPin)
                    }
                }
            },
            onStopped = { reason ->
                if (!gate.isLaunched) retryOrFallback("stopped: $reason")
            },
        )
        aetherHandshakePsiphon = helper
        if (!helper.start()) {
            retryOrFallback("failed to start")
            return
        }
        if (!gate.isLaunched) {
            aetherHandshakeJob = scope.launch {
                delay(AETHER_HANDSHAKE_TIMEOUT_MS)
                kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) {
                    retryOrFallback("timed out after ${AETHER_HANDSHAKE_TIMEOUT_MS / 1000}s")
                }
            }
        }
    }


    /**
     * 3.4.48: "!IR" fastest-global race (Aether Light method,
     * fixed): NL/GB/FI/US gool+nat64 cores in parallel, each own
     * SOCKS port, token and work dir; TUN held, no traffic
     * bridged during race; first proven exit wins, losers
     * stopped, winner token adopted before bridge. Hard cap
     * 45s like Aether Light; probes use each core's own token
     * (3.4.47 used the session token against per-core tokens,
     * so readiness could never pass). After cap: fail-closed
     * hold, never IR/direct.
     */
    private fun startAetherRace(
        profile: dev.cluvex.zedsecure.domain.config.AetherProfile,
        descriptor: ParcelFileDescriptor?,
        tunMtu: Int,
    ) {
        val countries = listOf("NL", "GB", "FI", "US")
        val stopMark = stopRequests.get()
        val lock = Any()
        val controllers = mutableMapOf<String, AetherController>()
        val creds = mutableMapOf<String, dev.cluvex.zedsecure.domain.config.LocalProxyAuth.Credentials>()
        val dead = mutableSetOf<String>()
        var winner: String? = null
        val usedPorts = mutableSetOf<Int>()
        fun pickPort(): Int {
            while (true) {
                val port = LocalPortPicker.pickRandom(usedPorts)
                if (usedPorts.add(port)) return port
            }
        }
        Log.i(TAG, "aether race !IR: NL/GB/FI/US parallel cap=45s")
        LogBus.append("I/Aether: race NL/GB/FI/US fastest non-IR (cap 45s)")
        for (country in countries) {
            val cred = dev.cluvex.zedsecure.domain.config.LocalProxyAuth.fresh()
            creds[country] = cred
            lateinit var controller: AetherController
            controller = AetherController(
                context = this,
                profile = profile.copy(
                    exitCountry = country,
                    scanMode = dev.cluvex.zedsecure.domain.config.AetherProfile.SCAN_TURBO,
                    endpoint = "",
                    usState = "",
                    usStateStrict = false,
                ),
                socksPort = pickPort(),
                httpPort = pickPort(),
                verifyExitLoc = true,
                onEstablished = { port ->
                    val losers: List<AetherController>
                    val won: Boolean
                    synchronized(lock) {
                        if (winner != null || stopRequests.get() != stopMark || userStop || sealed) {
                            losers = emptyList(); won = false
                        } else {
                            winner = country; won = true
                            losers = controllers.filterKeys { it != country }.values.toList()
                        }
                    }
                    if (!won) controller.stop() else {
                        aetherRaceJob?.cancel(); aetherRaceJob = null
                        losers.forEach { it.stop() }
                        val winCred = creds[country]!!
                        localAuth = winCred
                        dev.cluvex.zedsecure.domain.config.LocalProxyAuth.adopt(winCred)
                        aether = controller
                        aetherRace = listOf(controller)
                        Log.i(TAG, "aether race winner $country; losers killed, one core remains")
                        LogBus.append("I/Aether: race winner $country (fastest non-IR)")
                        VpnManager.onExitCountry(country)
                        bridgeEngine(descriptor, port, tunMtu)
                    }
                },
                onStopped = { reason ->
                    val allDead: Boolean
                    val winnerDied: Boolean
                    synchronized(lock) {
                        if (winner == null) dead += country
                        allDead = winner == null && dead.size >= countries.size
                        winnerDied = winner == country
                    }
                    Log.w(TAG, "aether race $country out: $reason")
                    if (winnerDied && stopRequests.get() == stopMark && !userStop && !sealed) {
                        // Winner core died after bridging: fail
                        // closed, never direct/IR.
                        onTunnelFailed("Aether race winner stopped; holding fail-closed")
                    } else if (allDead && stopRequests.get() == stopMark && !userStop && !sealed) {
                        aetherRaceJob?.cancel(); aetherRaceJob = null
                        aetherRace = emptyList()
                        onTunnelFailed("Aether race: no non-IR exit proven; holding fail-closed")
                    }
                },
                workDirName = "aether-race-" + country.lowercase(),
                localAuthOverride = cred,
            )
            controllers[country] = controller
        }
        aetherRace = controllers.values.toList()
        controllers.values.forEach { it.start() }
        aetherRaceJob = scope.launch {
            delay(45_000L)
            val timedOut = synchronized(lock) { winner == null }
            if (timedOut && stopRequests.get() == stopMark && !userStop && !sealed) {
                Log.w(TAG, "aether race cap 45s expired; fail-closed, no IR/direct")
                LogBus.append("E/Aether: race cap 45s, no non-IR exit; fail-closed")
                controllers.values.forEach { it.stop() }
                aetherRace = emptyList()
                onTunnelFailed("Aether race timed out; holding fail-closed")
            }
        }
    }

    private fun launchAether(
        profile: dev.cluvex.zedsecure.domain.config.AetherProfile,
        descriptor: ParcelFileDescriptor?,
        tunMtu: Int,
        upstreamSocksPort: Int?,
        handshakeSocksPort: Int?,
        verifyExitLoc: Boolean = false,
        suppressPin: Boolean = false,
    ) {
        // Item 3 applies to the single tunnel only: an explicit
        // cross-chain (upstream set) is never pinned, measured into
        // the single-tunnel cache, or escalated.
        val singleTunnel = upstreamSocksPort == null
        val networkKind = if (singleTunnel) NetworkKind.current(this) else null
        val rawPinnedEntry = if (singleTunnel && networkKind != null) {
            EndpointCacheStore.get(this, networkKind)
        } else {
            null
        }
        // Rust-first (3.4.57, op m15o_endpoint_cache): synthetic
        // endpoint sentinel, protocol/transport and quality numbers
        // only; the real endpoint never crosses. AND fail-closed:
        // Rust can only close pinning, never open it; null keeps
        // the Kotlin eligibility below unchanged.
        val rustPinEligible = rawPinnedEntry?.let { entry ->
            RustGate36.fields(
                "m15o_endpoint_cache",
                "nowMs=${System.currentTimeMillis()}\n" +
                    "incumbentEndpoint=INCUMBENT\nincumbentProtocol=${entry.protocol}\n" +
                    "incumbentTransport=${entry.transport}\nincumbentLossRatio=${entry.lossRatio}\n" +
                    "incumbentMedianPingMs=${entry.medianPingMs}\n" +
                    "incumbentMeasuredAtMs=${entry.measuredAtMs}\n" +
                    "incumbentPinFailures=${entry.pinFailures}\n" +
                    "singleTunnel=${RustGate36.flag(singleTunnel)}\n" +
                    "suppressPin=${RustGate36.flag(suppressPin)}\n" +
                    "networkKindPresent=${RustGate36.flag(networkKind != null)}\n" +
                    "profileEndpointBlank=${RustGate36.flag(profile.endpoint.isBlank())}\n" +
                    "teamBlank=${RustGate36.flag(profile.team.isBlank())}\n" +
                    "profileProtocol=${profile.protocol}\nprofileTransport=${profile.transport}",
            )?.get("pinEligible")
        }
        val pinnedEntry = if (singleTunnel && !suppressPin && networkKind != null &&
            profile.endpoint.isBlank() && profile.team.isBlank() &&
            rustPinEligible != "0"
        ) {
            rawPinnedEntry?.takeIf { entry ->
                EndpointCache.isFresh(entry, System.currentTimeMillis()) &&
                    entry.protocol == profile.protocol && entry.transport == profile.transport
            }
        } else {
            null
        }
        if (singleTunnel && networkKind != null && profile.endpoint.isBlank()) {
            Log.i(TAG, "endpoint cache ${if (pinnedEntry != null) "hit" else "miss"} kind=$networkKind")
        }
        // User pin always wins: pinnedEntry only exists when the
        // profile endpoint is blank.
        val effectiveProfile = pinnedEntry?.let { profile.copy(endpoint = it.endpoint) } ?: profile
        val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
        lateinit var controller: AetherController
        val aetherSocks = LocalPortPicker.pickRandom()
        controller = AetherController(
            context = this,
            profile = effectiveProfile,
            socksPort = aetherSocks,
            httpPort = LocalPortPicker.pickRandom(setOf(aetherSocks)),
            upstreamSocksPort = upstreamSocksPort,
            handshakeSocksPort = handshakeSocksPort,
            verifyExitLoc = verifyExitLoc,
            onSteeringDead = if (handshakeSocksPort != null) {
                { scope.launch { relaunchAetherDirectly(profile, descriptor, tunMtu, suppressPin, bridged, controller) } }
            } else {
                null
            },
            onQuality = if (singleTunnel && networkKind != null && profile.team.isBlank()) {
                { endpoint, loss, ping ->
                    val measured = EndpointEntry(
                        endpoint = endpoint,
                        protocol = profile.protocol,
                        transport = profile.transport,
                        lossRatio = loss,
                        medianPingMs = ping,
                        measuredAtMs = System.currentTimeMillis(),
                    )
                    EndpointCacheStore.mergeMeasured(this, networkKind, measured)
                    Log.i(TAG, "endpoint quality kind=$networkKind loss=$loss pingMs=$ping")
                }
            } else {
                null
            },
            onEstablished = { port ->
                if (bridged.compareAndSet(false, true)) {
                    // A pinned endpoint that connected clears its
                    // failure count even if quality probing fails.
                    if (pinnedEntry != null && networkKind != null && pinnedEntry.pinFailures > 0) {
                        EndpointCacheStore.put(this, networkKind, pinnedEntry.copy(pinFailures = 0))
                    }
                    bridgeEngine(descriptor, port, tunMtu)
                }
            },
            // A superseded controller must not fail the live session.
            // 3.4.50: single NAT64 country uses its race work
            // dir (fresh per-country gool identity, GB race
            // proved registration there); the shared "aether"
            // gool identity repeatedly timed out registering
            // for US single. Empty/any-country keeps "aether".
            workDirName = dev.cluvex.zedsecure.domain.config.AetherProfile
                .goolNat64Country(effectiveProfile)
                ?.takeIf { upstreamSocksPort == null && handshakeSocksPort == null }
                ?.let { "aether-race-" + it.lowercase() } ?: "aether",
            onStopped = { reason ->
                if (aether === controller) {
                    onAetherStopped(
                        reason, profile, descriptor, tunMtu, upstreamSocksPort,
                        networkKind, pinnedEntry, bridged.get(),
                    )
                }
            },
        )
        aether?.stop()
        aether = controller
        val chainBefore = chainEscalated || gephFallbackTried
        if (!controller.start() &&
            chainBefore == (chainEscalated || gephFallbackTried)
        ) stopEverything()
        // 3.4.7: a steered launch can still die after the helper
        // established (device log: Psiphon tunnel up, then EOF /
        // keepalive timeout ~26s later, Aether bootstrap through
        // the dead handshake SOCKS refused, core reconnecting
        // forever, probe budget minutes long). Steering must never
        // gate the connection: if the steered core has not bridged
        // within the watchdog, drop it and the helper and relaunch
        // Aether directly once, exit-loc verified fail-closed and
        // TLS pinning enforced, exactly like the helper-timeout
        // fallback. The holding TUN stays up throughout, so no
        // direct-traffic window opens.
        if (handshakeSocksPort != null) {
            val mark = startMark
            scope.launch {
                delay(AETHER_STEERED_WATCHDOG_MS)
                if (bridged.get() || connected || aether !== controller) return@launch
                if (sealed || userStop || swappingCore || reconnecting) return@launch
                if (stopRequests.get() != mark) return@launch
                Log.w(
                    TAG,
                    "steered Aether did not establish within " +
                        "${AETHER_STEERED_WATCHDOG_MS / 1000}s (helper tunnel lost or " +
                        "bootstrap refused); relaunching Aether directly " +
                        "(exit-loc verified, TLS pinning enforced)",
                )
                relaunchAetherDirectly(profile, descriptor, tunMtu, suppressPin, bridged, controller)
            }
        }
    }

    /**
     * 3.4.7 watchdog and 3.4.9 bootstrap-refused signal share this:
     * drop the steered core and helper, relaunch Aether directly
     * once, exit-loc verified fail-closed, TLS pinning enforced,
     * holding TUN up throughout (no direct-traffic window).
     * Exactly one relaunch wins via [directRelaunched].
     */
    private val directRelaunched = java.util.concurrent.atomic.AtomicBoolean(false)

    private fun relaunchAetherDirectly(
        profile: dev.cluvex.zedsecure.domain.config.AetherProfile,
        descriptor: ParcelFileDescriptor?,
        tunMtu: Int,
        suppressPin: Boolean,
        bridged: java.util.concurrent.atomic.AtomicBoolean,
        controller: AetherController,
    ) {
        // Rust-first (3.4.57, op m15o_aether_direct_relaunch): flags
        // and policy only; secret presence is not sent (preflight is
        // profile/settings only), so a Rust/Kotlin mismatch falls
        // back to the Kotlin branches below and the CAS arbiter.
        val relaunchNat64 = dev.cluvex.zedsecure.domain.config.AetherProfile
            .notIrNat64Country(profile)
        val relaunchPol = profile.exitCountry.trim().uppercase()
        val relaunchForeign = relaunchPol == "!IR" ||
            (relaunchPol.length == 2 && relaunchPol != "IR")
        val relaunchGuards = !bridged.get() && !connected && aether === controller &&
            !sealed && !userStop && !swappingCore && !reconnecting && !directRelaunched.get()
        val relaunchGephAllowed = descriptor != null && !gephFallbackTried &&
            !userStop && !connected &&
            (application as dev.cluvex.zedsecure.ZedSecureApp).container
                .settingsRepository.settings.value.chainFallbackEnabled
        val kotlinRelaunchAction = when {
            !relaunchGuards -> "ignore"
            relaunchForeign && relaunchNat64 == null && relaunchGephAllowed -> "geph_fallback"
            relaunchForeign && relaunchNat64 == null -> "hold_fail_closed"
            relaunchNat64 != null -> "launch_gool_nat64_not_ir"
            else -> "launch_direct_verified"
        }
        RustGate36.exact(
            "m15o_aether_direct_relaunch",
            "exitCountry=$relaunchPol\nbridged=${RustGate36.flag(bridged.get())}\n" +
                "connected=${RustGate36.flag(connected)}\n" +
                "controllerCurrent=${RustGate36.flag(aether === controller)}\n" +
                "sealed=${RustGate36.flag(sealed)}\nuserStop=${RustGate36.flag(userStop)}\n" +
                "swappingCore=${RustGate36.flag(swappingCore)}\n" +
                "reconnecting=${RustGate36.flag(reconnecting)}\n" +
                "directRelaunched=${RustGate36.flag(directRelaunched.get())}\n" +
                "notIrNat64Available=${RustGate36.flag(relaunchNat64 != null)}\n" +
                "descriptorPresent=${RustGate36.flag(descriptor != null)}\n" +
                "gephFallbackAllowed=${RustGate36.flag(relaunchGephAllowed)}\n" +
                "suppressPin=${RustGate36.flag(suppressPin)}",
            mapOf(
                "action" to kotlinRelaunchAction,
                "directRelaunched" to if (kotlinRelaunchAction == "ignore") "0" else "1",
                "verifyExitLoc" to "1",
                "suppressPin" to if (kotlinRelaunchAction == "launch_gool_nat64_not_ir" ||
                    suppressPin) "1" else "0",
            ),
        )
        if (bridged.get() || connected || aether !== controller) return
        if (sealed || userStop || swappingCore || reconnecting) return
        if (!directRelaunched.compareAndSet(false, true)) return
        LogBus.append("W/Aether: steered handshake failed; direct relaunch")
        // Detach first so the deliberate stop cannot escalate
        // into chain fallback via onAetherStopped.
        aether = null
        controller.stop()
        aetherHandshakeJob?.cancel(); aetherHandshakeJob = null
        val helper = aetherHandshakePsiphon
        aetherHandshakePsiphon = null
        aetherHandshakeGeph?.stop(); aetherHandshakeGeph = null
        if (helper != null) {
            Thread({ helper.stop() }, "psiphon-helper-stop")
                .apply { isDaemon = true }.start()
        }
        if (sealed || userStop) return
        // 3.4.24 (Van/kain): explicit foreign MASQUE relaunch
        // direct is a certain IR rejection; go Geph fallback
        // (policy-pinned, loc-proven) directly.
        val pol = profile.exitCountry.trim().uppercase()
        if ((pol == "!IR" || (pol.length == 2 && pol != "IR")) &&
            dev.cluvex.zedsecure.domain.config.AetherProfile.notIrNat64Country(profile) == null &&
            descriptor != null && tryGephFallback(descriptor, tunMtu, force = true)
        ) return
        // 3.4.24 (kain): direct relaunch of "!IR" is a certain
        // IR rejection; go core-native gool+nat64 NL instead.
        val nat64 = dev.cluvex.zedsecure.domain.config.AetherProfile
            .notIrNat64Country(profile)
        // 3.4.24 (Van/kain): explicit foreign relaunch direct is
        // a certain IR rejection; if Geph fallback was refused
        // (disabled/no profile/policy), hold fail-closed instead
        // of launching direct or releasing traffic.
        if (nat64 == null && (pol == "!IR" || (pol.length == 2 && pol != "IR"))) {
            LogBus.append("E/Aether: foreign relaunch held fail-closed; no direct launch")
            onTunnelFailed("Foreign exit relaunch held fail-closed")
            return
        }
        launchAether(
            if (nat64 != null) profile.copy(exitCountry = nat64) else profile,
            descriptor, tunMtu, null,
            handshakeSocksPort = null, verifyExitLoc = true,
            suppressPin = if (nat64 != null) true else suppressPin,
        )
    }

    /** Geph stage from any chain failure; stops the Psiphon carrier
     * first so it cannot tear down a healthy Geph session later. */
    private fun tryGephFallback(descriptor: ParcelFileDescriptor?, tunMtu: Int, force: Boolean = false): Boolean {
        if (descriptor == null || gephFallbackTried || userStop || connected) return false
        val container = (application as dev.cluvex.zedsecure.ZedSecureApp).container
        // 3.4.24 (Van/kain): force must not bypass the user's
        // chainFallbackEnabled gate; disabled means fail-closed
        // hold at the caller, never silent engine switch.
        if (!container.settingsRepository.settings.value.chainFallbackEnabled) {
            LogBus.append("W/Geph fallback blocked: chain fallback disabled by user; fail-closed")
            return false
        }
        val gephVpnProfile = container.configRepository.profiles.value
            .firstOrNull { it.gephSettings() != null } ?: return false
        // Stored profile carries no secret (sealed separately);
        // without unsealing here the fallback died config_invalid.
        val secret = container.configRepository
            .storedGephSecret(gephVpnProfile.subscriptionId) ?: return false
        // 3.4.22: fallback must not silently bypass explicit Aether exit policy.
        val aetherPolicy = lastAetherExitPolicy
        if (aetherPolicy.startsWith("US-STRICT")) {
            LogBus.append("E/Geph fallback blocked: explicit Aether exit policy $aetherPolicy cannot be honored by Geph; fail-closed")
            return false
        }
        val gephProfile = gephVpnProfile.gephSettings()!!.copy(
            secret = secret, allowDirect = false,
            // 3.4.24: "!IR" is honored by pinning Geph to NL and
            // proving loc != IR in startGeph before bridging.
            exitCountry = when {
                aetherPolicy.length == 2 -> aetherPolicy
                aetherPolicy == "!IR" ->
                    dev.cluvex.zedsecure.domain.config.AetherProfile.NOT_IR_NAT64_COUNTRY
                else -> gephVpnProfile.gephSettings()!!.exitCountry
            },
            exitCity = if (aetherPolicy.length == 2 || aetherPolicy == "!IR") "" else gephVpnProfile.gephSettings()!!.exitCity,
            exitHostname = if (aetherPolicy.length == 2 || aetherPolicy == "!IR") "" else gephVpnProfile.gephSettings()!!.exitHostname,
        )
        // Rust-first (3.4.57, op m15o_geph_fallback_gate): flags,
        // policy and pinned exit strings only; secret value never
        // crosses, only its presence. AND fail-closed: a parseable
        // Rust refusal blocks; null/mismatch keeps Kotlin checks
        // above (which already passed) unchanged.
        val gephSettings = gephVpnProfile.gephSettings()!!
        val rustGephGate = RustGate36.fields(
            "m15o_geph_fallback_gate",
            "descriptorPresent=1\ngephFallbackTried=0\nuserStop=0\nconnected=0\n" +
                "chainFallbackEnabled=1\ngephProfilePresent=1\ngephSecretPresent=1\n" +
                "lastAetherExitPolicy=$aetherPolicy\n" +
                "gephExitCountry=${gephSettings.exitCountry}\n" +
                "gephExitCity=${gephSettings.exitCity}\n" +
                "gephExitHostname=${gephSettings.exitHostname}",
        )
        if (rustGephGate != null && rustGephGate["allowed"] != "1") return false
        gephFallbackTried = true
        killSwitchEnabled = true
        outerPsiphon?.stop(); outerPsiphon = null
        // One account, one core: stop the steering helper before
        // the fallback tunnel starts on the same account.
        aetherHandshakeGeph?.stop(); aetherHandshakeGeph = null
        kind = VpnManager.KIND_GEPH
        VpnManager.onFallback("Geph")
        LogBus.append("W/Aether: auto-fallback to Geph")
        val gephJson = kotlinx.serialization.json.Json.encodeToString(
            dev.cluvex.zedsecure.domain.config.GephProfile.serializer(), gephProfile,
        )
        startGeph(gephJson, descriptor, tunMtu, exitPolicy = aetherPolicy)
        return true
    }

    /**
     * Item 3 failure path for single-tunnel Aether: pin failure
     * relaunch (once, unpinned, through startAether so steering and
     * exit-loc verification still apply), then chain fallback
     * escalation (once, only if the user enabled it), else the
     * original error. Kill-switch/swap/reconnect guards mirror
     * onTunnelFailed so escalation never fights its retry.
     */
    private fun onAetherStopped(
        reason: String?,
        profile: dev.cluvex.zedsecure.domain.config.AetherProfile,
        descriptor: ParcelFileDescriptor?,
        tunMtu: Int,
        upstreamSocksPort: Int?,
        networkKind: String?,
        pinnedEntry: EndpointEntry?,
        establishedOnce: Boolean,
    ) {
        val sessionCurrent = stopRequests.get() == startMark && !sealed
        val terminalExit = reason?.contains("excluded country") == true
        if (terminalExit) aetherTerminalExitRejected = true
        if (!establishedOnce && pinnedEntry != null && networkKind != null &&
            !pinRelaunched && sessionCurrent && !userStop &&
            !swappingCore
        ) {
            pinRelaunched = true
            val updated = EndpointCache.onPinFailure(pinnedEntry)
            EndpointCacheStore.put(this, networkKind, updated)
            Log.w(
                TAG,
                "pinned endpoint failed (failures=${pinnedEntry.pinFailures + 1}); " +
                    "relaunching unpinned once",
            )
            val configJson = kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.AetherProfile.serializer(),
                profile.copy(endpoint = ""),
            )
            startAether(configJson, descriptor, tunMtu, suppressPin = true)
            return
        }
        if (!establishedOnce && descriptor != null) {
            val container = (application as dev.cluvex.zedsecure.ZedSecureApp).container
            val settings = container.settingsRepository.settings.value
            val psiphonProfiles = container.configRepository.profiles.value
                .filter { it.psiphonSettings() != null }
            val wrapper = if (psiphonProfiles.size == 1) {
                runCatching {
                    StartPlanner(this).chainFallbackWrapper(psiphonProfiles.single(), profile)
                }.getOrNull()
            } else {
                null
            }
            LogBus.append(
                "I/Aether: fallback check chainEnabled=" + settings.chainFallbackEnabled +
                    " psiphonProfiles=" + psiphonProfiles.size +
                    " wrapper=" + (wrapper != null) +
                    " gephProfile=" + (container.configRepository.profiles.value.any { it.gephSettings() != null }) +
                    " terminalExit=" + terminalExit +
                    " reconnecting=" + reconnecting +
                    " killSwitchActive=" + killSwitchActive,
            )
            // 3.4.10: Psiphon steering already proved unstable and
            // direct exit is deterministically IR; a Psiphon-carrier
            // chain would repeat the same loop. Go straight to Geph.
            // 3.4.24 (Van): any foreign-exit failure goes to
            // healthy Geph (policy-pinned, loc-proven) before the
            // weak Psiphon chain, not only terminal IR rejection.
            val foreignPolicy = lastAetherExitPolicy == "!IR" ||
                (lastAetherExitPolicy.length == 2 && lastAetherExitPolicy != "IR")
            // 3.4.38 (device log): "!IR" gool identity
            // registration timed out in NL; rotate to the next
            // NAT64 country (bounded NL/GB/FI/US) before Geph.
            // Holding TUN stays up, exit-loc verified, never IR.
            if (lastAetherExitPolicy == "!IR" && !userStop && !swappingCore &&
                reason?.contains("registration timeout") == true
            ) {
                nat64Tried += profile.exitCountry.trim().uppercase()
                val next = listOf("NL", "GB", "FI", "US")
                    .firstOrNull { it !in nat64Tried }
                if (next != null) {
                    nat64Tried += next
                    Log.w(TAG, "aether registration timeout; rotating NAT64 country to $next")
                    LogBus.append("W/Aether: registration timeout; trying NAT64 $next (never IR)")
                    launchAether(
                        profile.copy(exitCountry = next), descriptor, tunMtu, null,
                        handshakeSocksPort = null, verifyExitLoc = true,
                        suppressPin = true,
                    )
                    return
                }
                LogBus.append("E/Aether: registration timeout in all NAT64 countries; fail-closed")
            }
            if ((terminalExit || foreignPolicy) && !userStop && !swappingCore) {
                if (tryGephFallback(descriptor, tunMtu, force = true)) return
                // 3.4.24 (Van/kain): no Geph profile / fallback
                // disabled must not fall onto the Psiphon chain
                // or release traffic; hold fail-closed.
                LogBus.append("E/Aether: foreign exit held fail-closed; no psiphon chain")
                onTunnelFailed(reason ?: "Foreign exit held fail-closed")
                return
            }
            val decision = ChainFallback.decide(
                userEnabledChainFallback = settings.chainFallbackEnabled,
                explicitCrossChainProfile = upstreamSocksPort != null,
                alreadyEscalated = chainEscalated,
                userStopped = userStop || swappingCore,
                sessionCurrent = sessionCurrent,
                establishedOnce = establishedOnce,
                pairingAvailable = wrapper != null,
            )
            if (decision == ChainFallbackDecision.ESCALATE && wrapper != null) {
                chainEscalated = true
                fallbackDescriptor = descriptor
                fallbackTunMtu = tunMtu
                // Fail-closed chain: kill switch stays armed for the
                // whole Aether -> Psiphon -> Geph sequence even if the
                // user had turned it off; no direct window on switch.
                killSwitchEnabled = true
                VpnManager.onFallback("Psiphon")
                kind = VpnManager.KIND_CROSS_CHAIN
                Log.w(TAG, "chain fallback after direct failure")
                LogBus.append("W/Aether: direct connection failed; chain fallback via Psiphon carrier")
                startCrossChain(wrapper, descriptor, tunMtu, settings)
                return
            }
            // Auto-fallback stage 2: Geph, only with a Geph profile,
            // the holding TUN up (descriptor != null) and no user
            // stop. Never direct, never while established.
            val gephProfile = container.configRepository.profiles.value
                .firstNotNullOfOrNull { it.gephSettings() }
            val stage = AutoFallback.next(
                current = if (chainEscalated) FallbackStage.PSIPHON_CHAIN else FallbackStage.AETHER,
                autoFallbackEnabled = settings.chainFallbackEnabled,
                userStopped = userStop || swappingCore,
                establishedOnce = establishedOnce,
                psiphonPairingAvailable = wrapper != null,
                gephProfileAvailable = gephProfile != null,
                killSwitchHolding = descriptor != null,
            )
            // Rust-first (3.4.57, ops extra12b_chain_fallback and
            // m15o_aether_stopped_decision): flags/policy only, raw
            // reason and wrapper never cross (synthetic reason).
            // Exact equality with the Kotlin decision/stage above;
            // NAT64 rotation and terminal/foreign branches already
            // returned, so they are not modelled here. Mismatch or
            // null keeps Kotlin; tryGephFallback stays the arbiter.
            val gephAllowedHere = descriptor != null && !gephFallbackTried &&
                !userStop && !connected && settings.chainFallbackEnabled &&
                gephProfile != null && !lastAetherExitPolicy.startsWith("US-STRICT")
            RustGate36.exact(
                "extra12b_chain_fallback",
                "userEnabled=${RustGate36.flag(settings.chainFallbackEnabled)}\n" +
                    "explicitCrossChain=${RustGate36.flag(upstreamSocksPort != null)}\n" +
                    "alreadyEscalated=${RustGate36.flag(chainEscalated)}\n" +
                    "userStopped=${RustGate36.flag(userStop || swappingCore)}\n" +
                    "sessionCurrent=${RustGate36.flag(sessionCurrent)}\n" +
                    "establishedOnce=${RustGate36.flag(establishedOnce)}\n" +
                    "pairingAvailable=${RustGate36.flag(wrapper != null)}\n" +
                    "gephAvailable=${RustGate36.flag(gephProfile != null)}\n" +
                    "killSwitchHolding=${RustGate36.flag(descriptor != null)}\n" +
                    "currentStage=${if (chainEscalated) "PSIPHON_CHAIN" else "AETHER"}",
                mapOf(
                    "decision" to if (decision == ChainFallbackDecision.ESCALATE)
                        "escalate_chain" else "surface_error",
                    "nextStage" to stage.name,
                    "directWindow" to "0",
                ),
            )
            val kotlinStoppedAction = when {
                decision == ChainFallbackDecision.ESCALATE && wrapper != null ->
                    "chain_escalate_psiphon_carrier"
                stage == FallbackStage.GEPH && gephAllowedHere -> "geph_fallback"
                else -> "tunnel_failed"
            }
            RustGate36.exact(
                "m15o_aether_stopped_decision",
                "establishedOnce=${RustGate36.flag(establishedOnce)}\n" +
                    "sessionCurrent=${RustGate36.flag(sessionCurrent)}\n" +
                    "userStop=${RustGate36.flag(userStop)}\n" +
                    "swappingCore=${RustGate36.flag(swappingCore)}\n" +
                    "descriptorPresent=1\nreason=${if (terminalExit) "excluded country" else ""}\n" +
                    "lastAetherExitPolicy=$lastAetherExitPolicy\n" +
                    "pinnedEntryPresent=${RustGate36.flag(pinnedEntry != null)}\n" +
                    "networkKindPresent=${RustGate36.flag(networkKind != null)}\n" +
                    "pinRelaunched=${RustGate36.flag(pinRelaunched)}\n" +
                    "chainFallbackEnabled=${RustGate36.flag(settings.chainFallbackEnabled)}\n" +
                    "explicitCrossChain=${RustGate36.flag(upstreamSocksPort != null)}\n" +
                    "chainEscalated=${RustGate36.flag(chainEscalated)}\n" +
                    "pairingAvailable=${RustGate36.flag(wrapper != null)}\n" +
                    "gephProfileAvailable=${RustGate36.flag(gephProfile != null)}\n" +
                    "gephFallbackAllowed=${RustGate36.flag(gephAllowedHere)}",
                mapOf(
                    "action" to kotlinStoppedAction,
                    "terminalExitRejected" to RustGate36.flag(terminalExit).toString(),
                    "foreignPolicy" to RustGate36.flag(foreignPolicy).toString(),
                    "chainDecision" to decision.name,
                    "autoFallbackStage" to stage.name,
                    "killSwitchEnabled" to if (kotlinStoppedAction == "tunnel_failed") "0" else "1",
                    "suppressPin" to "0",
                ),
            )
            if (stage == FallbackStage.GEPH && tryGephFallback(descriptor, tunMtu)) return
        }
        onTunnelFailed(reason)
    }

    private fun bridgeEngine(
        descriptor: ParcelFileDescriptor?,
        enginePort: Int,
        tunMtu: Int,
        onion: Boolean = false,
        unreachable: Int? = null,
    ) {
        if (enginePort <= 0) {
            VpnManager.onError(getString(R.string.crosschain_inner_failed))
            stopEverything(); return
        }
        val front = runCatching { StartPlanner(this).engineFront(enginePort, onion) }
            .onFailure { Log.e(TAG, "the routing front could not be built", it) }
            .getOrNull()
        val port = freePairFor(localProxyPort)
        if (front == null || !FrontCore.start(this, ported(front, port))) {
            VpnManager.onError(coreStartError(FrontCore.lastError))
            stopEverything(); return
        }
        if (descriptor != null) {
            if (!bridge(descriptor, port, tunMtu, pipeline = true)) return
        } else {
            advance(VpnNotifications.Stage.Engine)
        }
        if (unreachable != null && !TunnelReadiness.verify(port)) {
            VpnManager.onError(getString(unreachable))
            stopEverything(); return
        }
        // 3.4.41 rollback: no TLS-trace gate before Connected
        // (3.4.27 semantics); exit country is reported async by
        // the engine controller, unknown stays unknown.
        VpnManager.activeSocksPort = port
        finishConnected()
    }

    private fun bridge(
        descriptor: ParcelFileDescriptor,
        socksPort: Int,
        tunMtu: Int,
        pipeline: Boolean = false,
    ): Boolean {
        advance(VpnNotifications.Stage.Engine)

        val startHev = {
            HevTunCore.start(
                context = this,
                tun = descriptor,
                socksPort = socksPort,
                mtu = tunMtu,
                ipv4 = hevIpv4,
                ipv6 = hevIpv6,
                preferIpv6 = hevIpv6 != null,
                socksUser = localAuth?.user,
                socksPass = localAuth?.pass,
                pipeline = pipeline,
                logLevel = hevLogLevel,
                rwTimeout = hevRwTimeout,
                flowCheck = appGuard,
            )
        }
        var onZepTun = false
        val ok = if (useZepTun) {
            onZepTun = ZepTunCore.start(
                service = this,
                tun = descriptor,
                socksPort = socksPort,
                mtu = tunMtu,
                ipv4 = hevIpv4,
                ipv6 = hevIpv6,
                socksUser = localAuth?.user,
                socksPass = localAuth?.pass,
                pipeline = pipeline,
                logLevel = hevLogLevel,
                rwTimeout = hevRwTimeout,
            )
            if (onZepTun) {
                LogBus.append("I/tun zeptun ${ZepTunCore.version} carrying the tunnel")
                true
            } else {
                Log.w(TAG, "zeptun did not start; falling back to hev")
                LogBus.append("W/tun zeptun did not start, falling back to hev")
                startHev()
            }
        } else {
            startHev()
        }

        if (ok && onZepTun) {
            scope.launch {
                kotlinx.coroutines.delay(ZEPTUN_PROOF_MS)
                if (tun !== descriptor) return@launch
                if (!ZepTunCore.carryingTraffic()) {
                    LogBus.append("W/tun zeptun carried nothing (${ZepTunCore.stats()}), switching to hev")
                    Log.w(TAG, "zeptun carried nothing (${ZepTunCore.stats()}); switching to hev")
                    ZepTunCore.stop()
                    if (!startHev()) {
                        VpnManager.onError(getString(R.string.engine_failed_tunnel))
                        stopEverything()
                    }
                }
            }
        }

        if (!ok) {
            VpnManager.onError(getString(R.string.engine_failed_tunnel))
            stopEverything()
        } else {
            advance(VpnNotifications.Stage.Tunnel)
        }
        return ok
    }

    private fun advance(next: VpnNotifications.Stage) {
        if (connected) return
        stage = next
        runCatching { notify(connectingNotification()) }
        ZedWidgetProvider.refresh(this, force = true)
    }

    private fun connectingNotification(): android.app.Notification =
        notifications.build(
            server = remark,
            phase = VpnNotifications.Phase.Connecting(stage),
            protocolLabel = protocolLabel(),
            livePromotion = livePromotion,
        )

    private fun protocolLabel(): String {
        val label = when (kind) {
            VpnManager.KIND_PSIPHON -> "Psiphon"
            VpnManager.KIND_GEPH -> "Geph"
            VpnManager.KIND_AETHER -> "Aether"
            VpnManager.KIND_DNS_TUNNEL -> "DNS"
            VpnManager.KIND_MASTERDNS -> "MasterDNS"
            VpnManager.KIND_TOR -> "Tor"
            VpnManager.KIND_SSH -> "SSH"
            VpnManager.KIND_OPENCONNECT -> "OpenConnect"
            VpnManager.KIND_SINGBOX -> "sing-box"
            VpnManager.KIND_IKEV2 -> "IKEv2"
            VpnManager.KIND_SNISPOOF -> "Xray · SNI"

            VpnManager.KIND_CROSS_CHAIN ->
                "${engineLabel(crossInnerKind)} exit via ${engineLabel(crossOuterKind)} carrier"
            else -> engineName
        }
        return if (proxyOnly) "$label · Proxy" else label
    }

    private fun engineLabel(k: String?): String = when (k) {
        VpnManager.KIND_PSIPHON -> "Psiphon"
        VpnManager.KIND_GEPH -> "Geph"
        VpnManager.KIND_AETHER -> "Aether"
        VpnManager.KIND_DNS_TUNNEL -> "DNS"
        VpnManager.KIND_MASTERDNS -> "MasterDNS"
        VpnManager.KIND_TOR -> "Tor"
        VpnManager.KIND_SSH -> "SSH"
        else -> "Xray"
    }

    private fun finishConnected() {
        if (sealed || stopRequests.get() != startMark) {
            dropLateStart()
            return
        }
        connected = true
        if (reconnecting) LogBus.append("I/Kill switch: reconnected; traffic flows through the VPN again")
        reconnecting = false
        stopHoldWatch()
        retryDelayMs = RETRY_FIRST_MS
        geoReloadJob?.cancel()
        geoReloadJob = scope.launch {
            dev.cluvex.zedsecure.data.assets.GeoAutoFetch.ready.collect { reloadForGeoFiles() }
        }
        stage = VpnNotifications.Stage.Connected
        connectWhen = System.currentTimeMillis()
        watchNotificationSettings()
        VpnManager.onConnected(remark)
        notify(connectedNotification(0, 0, 0, 0))
        ZedWidgetProvider.refresh(this, force = true)
        startStatsLoop()
        watchNetworkType()
        watchUnderlyingNetwork()
    }

    private fun watchUnderlyingNetwork() {
        if (underlyingWatch != null || (kind != VpnManager.KIND_XRAY && kind != VpnManager.KIND_CROSS_CHAIN)) return
        val rebuilds = kind == VpnManager.KIND_XRAY && SettingsRepository(this).settings.value.reconnectOnNetworkChange
        underlyingNetwork = null
        val callback = object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: android.net.Network) {
                TunnelReadiness.noteNetworkChanged()
                val previous = underlyingNetwork
                underlyingNetwork = network
                // Rust-first (3.4.57, op extra12b_network_change):
                // synthetic ids; exact-equality ignore only, the
                // settle/rebuild guards below stay Kotlin.
                val kotlinIgnore = previous == null || previous == network
                val rustNet = RustGate36.fields(
                    "extra12b_network_change",
                    "event=available\nkind=$kind\n" +
                        "reconnectOnNetworkChange=${RustGate36.flag(rebuilds)}\n" +
                        "connected=${RustGate36.flag(connected)}\n" +
                        "swappingCore=${RustGate36.flag(swappingCore)}\n" +
                        "autoSelectSession=${RustGate36.flag(autoSelectSession)}\n" +
                        "previousNetwork=${if (previous == null) -1 else 1}\n" +
                        "currentNetwork=${if (previous == network) 1 else 2}",
                )
                if (kotlinIgnore &&
                    (rustNet == null || rustNet["decision"] == "ignore_first_or_same_network")
                ) return
                if (kotlinIgnore) return
                underlyingJob?.cancel()
                underlyingJob = scope.launch {
                    delay(NETWORK_SETTLE_MS)
                    while (swappingCore) delay(SWAP_POLL_MS)
                    if (rebuilds && !autoSelectSession) rebuildForNetworkChange() else moveSingBoxServers()
                }
            }
        }
        UnderlyingNetwork.watch(this, callback)
            .onSuccess { underlyingWatch = callback }
            .onFailure { Log.w(TAG, "network change watch unavailable", it) }
    }

    private fun stopUnderlyingWatch() {
        underlyingJob?.cancel()
        underlyingJob = null
        underlyingWatch?.let { UnderlyingNetwork.unwatch(this, it) }
        underlyingWatch = null
        underlyingNetwork = null
    }

    private fun moveSingBoxServers() {
        if (!connected) return
        val moved = runCatching { libv2ray.Libv2ray.networkChanged() }.getOrDefault(0L)
        if (moved > 0) LogBus.append("I/Network: the network changed; moved $moved sing-box connections to the new one")
    }

    private fun rebuildForNetworkChange() {
        if (!connected || kind != VpnManager.KIND_XRAY || swappingCore || killSwitchActive || reconnecting) return
        networkTypeJob?.cancel()
        val plan = StartPlanner(this).planActive(allowProxyOnly = proxyOnly)
        val sameSession = plan is StartPlanner.Plan.Start && plan.kind == VpnManager.KIND_XRAY &&
            plan.proxyOnly == proxyOnly && plan.remark == remark &&
            plan.socksPort == (VpnManager.activeSocksPort ?: plan.socksPort)
        if (!sameSession) {
            LogBus.append("W/Network: the network changed; reconnect to move the tunnel onto it")
            return
        }
        swappingCore = true
        val started = try {
            val config = (plan as StartPlanner.Plan.Start).let { ported(it.configJson, it.socksPort) }
            XrayController.start(this, config) || run {
                Thread.sleep(SWAP_RETRY_MS)
                XrayController.start(this, config)
            }
        } finally {
            swappingCore = false
        }
        if (started) {
            builtNetworkType = NetworkKind.current(this)
            LogBus.append("I/Network: the network changed; the tunnel was rebuilt on the new one")
        } else {
            VpnManager.onError(coreStartError())
            stopEverything()
        }
    }

    private fun watchNetworkType() {
        if (networkTypeWatch != null || kind != VpnManager.KIND_XRAY || autoSelectSession) return
        val settings = SettingsRepository(this).settings.value
        val dependent = dev.cluvex.zedsecure.domain.config.RoutingMigration.effectiveRulesets(settings)
            .any { it.enabled && it.networkType.isNotEmpty() }
        if (!dependent) return
        builtNetworkType = NetworkKind.current(this)
        val callback = object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: android.net.Network, caps: android.net.NetworkCapabilities) {
                TunnelReadiness.noteNetworkChanged()
                val type = NetworkKind.of(caps) ?: return
                if (type == builtNetworkType) return
                networkTypeJob?.cancel()
                networkTypeJob = scope.launch {
                    delay(NETWORK_SETTLE_MS)
                    rebuildForNetworkType(type)
                }
            }
        }
        UnderlyingNetwork.watch(this, callback)
            .onSuccess { networkTypeWatch = callback }
            .onFailure { Log.w(TAG, "network type watch unavailable", it) }
    }

    private fun stopNetworkTypeWatch() {
        networkTypeJob?.cancel()
        networkTypeJob = null
        networkTypeWatch?.let { UnderlyingNetwork.unwatch(this, it) }
        networkTypeWatch = null
    }

    private fun rebuildForNetworkType(type: String) {
        if (!connected || kind != VpnManager.KIND_XRAY || autoSelectSession) return
        underlyingJob?.cancel()
        val plan = StartPlanner(this).planActive(allowProxyOnly = proxyOnly)
        val sameSession = plan is StartPlanner.Plan.Start && plan.kind == VpnManager.KIND_XRAY &&
            plan.proxyOnly == proxyOnly && plan.remark == remark &&
            plan.socksPort == (VpnManager.activeSocksPort ?: plan.socksPort)
        if (!sameSession) {
            builtNetworkType = type
            LogBus.append("W/Routing: the network is now $type; reconnect to use the rules for it")
            return
        }
        swappingCore = true
        val started = try {
            (plan as StartPlanner.Plan.Start).let { XrayController.start(this, ported(it.configJson, it.socksPort)) }
        } finally {
            swappingCore = false
        }
        if (started) {
            builtNetworkType = type
            LogBus.append("I/Routing: the network is now $type; the rules for it are in use")
        } else {
            VpnManager.onError(coreStartError())
            stopEverything()
        }
    }

    private fun reloadForGeoFiles() {
        if (!connected || kind != VpnManager.KIND_XRAY) return
        if (autoSelectSession) {
            LogBus.append("I/Routing: geo files arrived; reconnect to use the rules that need them")
            return
        }
        val plan = StartPlanner(this).planActive(allowProxyOnly = proxyOnly)
        val sameSession = plan is StartPlanner.Plan.Start && plan.kind == VpnManager.KIND_XRAY &&
            plan.proxyOnly == proxyOnly && plan.remark == remark &&
            plan.socksPort == (VpnManager.activeSocksPort ?: plan.socksPort)
        if (!sameSession) {
            LogBus.append("I/Routing: geo files arrived; reconnect to use the rules that need them")
            return
        }
        swappingCore = true
        val started = try {
            (plan as StartPlanner.Plan.Start).let { XrayController.start(this, ported(it.configJson, it.socksPort)) }
        } finally {
            swappingCore = false
        }
        if (started) {
            LogBus.append("I/Routing: geo files loaded; every routing rule is in use now")
        } else {
            VpnManager.onError(coreStartError())
            stopEverything()
        }
    }

    private fun connectedNotification(
        downBps: Long,
        upBps: Long,
        totalDown: Long,
        totalUp: Long,
    ): android.app.Notification = notifications.build(
        server = remark,
        phase = VpnNotifications.Phase.Connected,
        protocolLabel = protocolLabel(),
        downBps = downBps,
        upBps = upBps,
        totalDown = totalDown,
        totalUp = totalUp,
        connectedAt = connectWhen,
        showSpeed = showSpeed,
        livePromotion = livePromotion,
        chip = notifChip,
        bentoCard = bentoCard,
    )

    private var lastUidRx = -1L
    private var lastUidTx = -1L

    private fun uidTrafficDelta(): Pair<Long, Long> {
        val uid = android.os.Process.myUid()
        val rx = android.net.TrafficStats.getUidRxBytes(uid)
        val tx = android.net.TrafficStats.getUidTxBytes(uid)
        val unsupported = android.net.TrafficStats.UNSUPPORTED.toLong()
        if (rx == unsupported || tx == unsupported) return 0L to 0L
        val delta = if (lastUidRx < 0) {
            0L to 0L
        } else {
            (rx - lastUidRx).coerceAtLeast(0) to (tx - lastUidTx).coerceAtLeast(0)
        }
        lastUidRx = rx
        lastUidTx = tx
        return delta
    }

    private val powerManager by lazy { getSystemService(POWER_SERVICE) as android.os.PowerManager }

    private fun startStatsLoop() {
        statsJob?.cancel()
        statsJob = scope.launch {
            val startedAt = android.os.SystemClock.elapsedRealtime()
            var lastTickAt = startedAt
            var elapsed: Int
            var totalDown = 0L
            var totalUp = 0L

            var waitMs = dev.cluvex.zedsecure.domain.power.PowerPolicy.cadence(screenOn = true).tickMs
            var lastPollSec = 0
            var lastNotifySec = 0
            var wasAwake = true
            var shownKey: String? = null
            var lastDataProbeSec = 0
            var dataProbeFailures = 0
            var dataProbeRunning = false
            // 3.4.57 watchdog fix: real user traffic since the last
            // probe proves the data plane alive even when the probe
            // itself fails (transient cellular loss, probe host or
            // DNS hiccup). Only consecutive probe failures with zero
            // traffic may declare the plane dead; a false kill also
            // reconnects onto a different US colo/state.
            val trafficSinceProbe = java.util.concurrent.atomic.AtomicLong(0)
            while (isActive) {
                kotlinx.coroutines.withTimeoutOrNull(waitMs) { statsWake.receive() }
                val running = when (kind) {
                    VpnManager.KIND_PSIPHON -> psiphon?.isRunning == true
                    VpnManager.KIND_GEPH -> geph?.isRunning == true
                    VpnManager.KIND_AETHER -> aether?.isRunning == true
                    VpnManager.KIND_DNS_TUNNEL -> dnsTunnel?.isRunning == true
                    VpnManager.KIND_MASTERDNS -> masterDns?.isRunning == true
                    VpnManager.KIND_TOR -> tor?.isRunning == true
                    VpnManager.KIND_SSH -> ssh?.isRunning == true
                    VpnManager.KIND_OPENCONNECT -> openConnect?.isRunning == true
                    VpnManager.KIND_SINGBOX -> singBox?.isRunning == true

                    VpnManager.KIND_CROSS_CHAIN ->
                        engineAlive(crossInnerKind, outer = false) && engineAlive(crossOuterKind, outer = true)
                    else -> swappingCore || XrayController.isRunning
                }
                if (!running) { disconnectLog("STATS_CORE_NOT_RUNNING"); onTunnelFailed(null); break }
                val now = android.os.SystemClock.elapsedRealtime()
                val spanMs = (now - lastTickAt).coerceAtLeast(1L)
                lastTickAt = now
                elapsed = ((now - startedAt) / 1000).toInt()
                val awake = runCatching { powerManager.isInteractive }.getOrDefault(true)
                val cadence = dev.cluvex.zedsecure.domain.power.PowerPolicy.cadence(screenOn = awake)
                waitMs = cadence.tickMs

                val pollEvery = cadence.autoPollSeconds
                if (autoSelectSession && elapsed - lastPollSec >= pollEvery) {
                    lastPollSec = elapsed
                    pollAutoSelect()
                }

                val (down, up) = if (FrontCore.isRunning && !carrierOnFront) FrontCore.readTrafficDelta() else when (kind) {
                    VpnManager.KIND_XRAY, VpnManager.KIND_SNISPOOF -> XrayController.readTrafficDelta()

                    VpnManager.KIND_PSIPHON, VpnManager.KIND_AETHER, VpnManager.KIND_GEPH -> uidTrafficDelta()
                    VpnManager.KIND_OPENCONNECT -> { openConnect?.pokeStats(); openConnect?.trafficDelta() ?: (0L to 0L) }

                    VpnManager.KIND_SINGBOX -> singBox?.let { engine ->
                        val down = (engine.downlinkTotal - singBoxLastDown).coerceAtLeast(0)
                        val up = (engine.uplinkTotal - singBoxLastUp).coerceAtLeast(0)
                        singBoxLastDown = engine.downlinkTotal
                        singBoxLastUp = engine.uplinkTotal
                        down to up
                    } ?: (0L to 0L)

                    else -> XrayController.readTrafficDelta()
                }
                // Rust-first (3.4.55, op extra12b_stats_aggregate):
                // one delta sample per tick, numbers only. Null or
                // malformed wire, fallback_kotlin, or any field
                // disagreeing with the Kotlin sums below (incl. a
                // negative delta, which Rust would clamp) falls
                // back to the Kotlin body unchanged.
                val rustStats = rustBrainCall(
                    "extra12b_stats_aggregate",
                    "mode=delta\nelapsedMs=${now - startedAt}\n---\n$down,$up,$spanMs",
                )?.let { out ->
                    val f = mutableMapOf<String, String>()
                    for (line in out.split('\n')) {
                        val i = line.indexOf('=')
                        if (i <= 0 || f.put(line.substring(0, i), line.substring(i + 1)) != null) {
                            return@let null
                        }
                    }
                    val rustDown = f["totalDown"]?.toLongOrNull()
                    val rustUp = f["totalUp"]?.toLongOrNull()
                    val rustDownBps = f["downBps"]?.toLongOrNull()
                    val rustUpBps = f["upBps"]?.toLongOrNull()
                    if (f["decision"] != "ok" || f["fallback_kotlin"] == "1" ||
                        f["samples"] != "1" || f["rejected"] != "0" ||
                        rustDown != down || rustUp != up ||
                        rustDownBps != down * 1000L / spanMs ||
                        rustUpBps != up * 1000L / spanMs ||
                        f["elapsedSeconds"]?.toLongOrNull() != elapsed.toLong()
                    ) {
                        null
                    } else {
                        longArrayOf(rustDown!!, rustUp!!, rustDownBps!!, rustUpBps!!)
                    }
                }
                totalDown += rustStats?.get(0) ?: down
                totalUp += rustStats?.get(1) ?: up
                trafficSinceProbe.addAndGet(down + up)

                val downBps = rustStats?.get(2) ?: (down * 1000L / spanMs)
                val upBps = rustStats?.get(3) ?: (up * 1000L / spanMs)
                VpnManager.onMetrics(elapsed, downBps, upBps, totalDown, totalUp)
                lastDownBps = downBps
                lastUpBps = upBps
                lastTotalDown = totalDown
                lastTotalUp = totalUp

                // 3.4.52 data-plane watchdog: connected + core alive
                // but DNS/data EOF (device log) must not sit green
                // with no traffic. Probe through tunnel SOCKS only;
                // two consecutive failures hold fail-closed/retry.
                val probePort = VpnManager.activeSocksPort
                // 3.4.61: real user traffic since the last probe is
                // itself proof the data plane lives (the 3.4.57 logic
                // already treated it that way after a failed probe),
                // so skip the network probe entirely while traffic
                // flows. In silence the probe runs exactly as before.
                if (awake && connected && !userStop && !dataProbeRunning &&
                    elapsed >= 120 && elapsed - lastDataProbeSec >= 60 &&
                    trafficSinceProbe.get() > 0
                ) {
                    trafficSinceProbe.set(0)
                    lastDataProbeSec = elapsed
                    dataProbeFailures = 0
                }
                if (awake && connected && !userStop && !dataProbeRunning &&
                    probePort != null && probePort > 0 && elapsed >= 120 &&
                    elapsed - lastDataProbeSec >= 60
                ) {
                    lastDataProbeSec = elapsed
                    dataProbeRunning = true
                    val sessionAtProbe = startMark
                    val trafficAtProbe = trafficSinceProbe.getAndSet(0)
                    scope.launch(kotlinx.coroutines.Dispatchers.IO) {
                        val ok = TunnelReadiness.verify(
                            probePort, timeoutMs = 10_000, attempts = 2,
                            credentials = localAuth,
                        )
                        dataProbeRunning = false
                        if (sessionAtProbe != startMark || userStop || !connected) return@launch
                        val trafficDuringProbe = trafficSinceProbe.get()
                        if (ok || trafficAtProbe > 0 || trafficDuringProbe > 0) {
                            if (!ok) {
                                LogBus.append(
                                    "W/Data-plane probe failed but traffic is flowing; not killing tunnel",
                                )
                            }
                            dataProbeFailures = 0
                        } else {
                            dataProbeFailures++
                            LogBus.append("W/Data-plane probe failed ($dataProbeFailures/3); DNS/data may be dead")
                            if (dataProbeFailures >= 3) {
                                disconnectLog("DATA_PLANE_DEAD")
                                onTunnelFailed(null)
                            }
                        }
                    }
                }
                if (!awake) {
                    wasAwake = false
                    continue
                }
                val woke = !wasAwake
                wasAwake = true
                if (woke || elapsed - lastNotifySec >= cadence.notifySeconds) {
                    lastNotifySec = elapsed
                    if (showSpeed) {
                        val key = notificationKey(downBps, upBps, totalDown, totalUp, elapsed)
                        if (woke || key != shownKey) {
                            shownKey = key
                            notify(connectedNotification(downBps, upBps, totalDown, totalUp))
                        }
                    }
                    ZedWidgetProvider.refresh(this@ZedVpnService)
                }
            }
        }
    }

    private val notifyLock = Any()
    @Volatile private var foregroundShown = false

    private fun notify(notification: android.app.Notification) {
        synchronized(notifyLock) {
            if (!foregroundShown) return
            getSystemService(NotificationManager::class.java)?.notify(VpnNotifications.NOTIFICATION_ID, notification)
        }
    }

    private val statsWake = kotlinx.coroutines.channels.Channel<Unit>(kotlinx.coroutines.channels.Channel.CONFLATED)
    private var screenReceiver: android.content.BroadcastReceiver? = null

    private fun watchScreen() {
        if (screenReceiver != null) return
        val receiver = object : android.content.BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                statsWake.trySend(Unit)
            }
        }
        val filter = android.content.IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
        }
        runCatching {
            androidx.core.content.ContextCompat.registerReceiver(
                this, receiver, filter, androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED,
            )
        }.onSuccess { screenReceiver = receiver }
    }

    private fun unwatchScreen() {
        screenReceiver?.let { runCatching { unregisterReceiver(it) } }
        screenReceiver = null
    }

    private fun notificationKey(downBps: Long, upBps: Long, totalDown: Long, totalUp: Long, elapsed: Int): String =
        listOf(
            dev.cluvex.zedsecure.ui.format.formatRate(downBps), dev.cluvex.zedsecure.ui.format.formatRate(upBps),
            dev.cluvex.zedsecure.ui.format.formatBytes(totalDown), dev.cluvex.zedsecure.ui.format.formatBytes(totalUp),
            remark, engineName, elapsed / 60,
        ).joinToString("|")

    private fun VpnService.Builder.applyAppRules(settings: AppSettings, selfInTunnel: Boolean = false) {
        // Rust-first (3.4.57, op m15o_app_rules): flags/count only,
        // package names never cross. Exact equality cross-check;
        // Builder calls below stay Kotlin either way.
        val splitOn = settings.perAppProxyEnabled && settings.perAppPackages.isNotEmpty()
        val kotlinMode = when {
            !splitOn -> "all_except_self"
            settings.perAppBypassMode -> "bypass_listed_plus_self"
            else -> "allow_listed_only"
        }
        val kotlinSelfAllowed = if (splitOn && settings.perAppBypassMode) false else selfInTunnel
        RustGate36.exact(
            "m15o_app_rules",
            "selfInTunnel=${RustGate36.flag(selfInTunnel)}\n" +
                "perAppProxyEnabled=${RustGate36.flag(settings.perAppProxyEnabled)}\n" +
                "perAppPackageCount=${settings.perAppPackages.size}\n" +
                "perAppBypassMode=${RustGate36.flag(settings.perAppBypassMode)}",
            mapOf(
                "mode" to kotlinMode,
                "selfAllowed" to RustGate36.flag(kotlinSelfAllowed).toString(),
                "selfDisallowed" to RustGate36.flag(!kotlinSelfAllowed).toString(),
            ),
        )
        val self = packageName
        if (!settings.perAppProxyEnabled || settings.perAppPackages.isEmpty()) {
            if (!selfInTunnel) runCatching { addDisallowedApplication(self) }
            return
        }
        if (settings.perAppBypassMode) {
            (settings.perAppPackages + self).forEach { pkg ->
                runCatching { addDisallowedApplication(pkg) }
            }
        } else {
            settings.perAppPackages.forEach { pkg ->
                if (pkg == self && !selfInTunnel) return@forEach
                runCatching { addAllowedApplication(pkg) }
            }
            if (selfInTunnel && self !in settings.perAppPackages) {
                runCatching { addAllowedApplication(self) }
            }
        }
    }

    private fun sniSpoofEdgeIp(configJson: String): String? = sniSpoofEdgeIpOrNull(configJson).also {
        if (it == null) Log.w(TAG, "SNI-spoof: could not resolve the edge IP; it will NOT be excluded")
        else Log.i(TAG, "SNI-spoof edge resolved to $it")
    }

    private fun sniSpoofEdgeIpOrNull(configJson: String): String? = runCatching {
        val wrapper = JSONObject(configJson)
        val sni = wrapper.optJSONObject("sni") ?: return null
        val clean = sni.optString("cleanIp").orEmpty()
        if (clean.isNotBlank()) return clean
        val xray = wrapper.optJSONObject("xray") ?: return null
        val host = readProxyOutbound(xray)?.first ?: return null
        java.net.InetAddress.getByName(host).hostAddress
    }.getOrNull()

    private fun VpnService.Builder.addLanAwareRoutes(
        bypassLan: Boolean,
        ipv6: Boolean,
        excludeIp: String? = null,
    ) {
        if (excludeIp != null && Build.VERSION.SDK_INT >= 33) {
            val excluded = runCatching {
                excludeRoute(android.net.IpPrefix(java.net.InetAddress.getByName(excludeIp), 32))
                true
            }.getOrDefault(false)
            if (excluded) {
                Log.i(TAG, "excludeRoute: SNI-spoof edge $excludeIp kept off the tunnel")
                if (bypassLan) {
                    LAN_BYPASS_ROUTES.forEach { cidr ->
                        val slash = cidr.indexOf('/')
                        runCatching { addRoute(cidr.substring(0, slash), cidr.substring(slash + 1).toInt()) }
                    }
                } else {
                    addRoute("0.0.0.0", 0)
                }
                if (ipv6) runCatching { addRoute("::", 0) }
                return
            }
        }

        if (!bypassLan && excludeIp != null) {
            val split = RouteSplit.defaultExcluding(excludeIp)
            if (split.isNotEmpty()) {
                Log.i(TAG, "routing around SNI-spoof edge $excludeIp (${split.size} routes)")
                split.forEach { (addr, prefix) -> runCatching { addRoute(addr, prefix) } }
                if (ipv6) runCatching { addRoute("::", 0) }
                return
            }
        }
        if (bypassLan) {
            LAN_BYPASS_ROUTES.forEach { cidr ->
                val slash = cidr.indexOf('/')
                runCatching { addRoute(cidr.substring(0, slash), cidr.substring(slash + 1).toInt()) }
            }
        } else {
            addRoute("0.0.0.0", 0)
        }
        if (!ipv6) return
        if (bypassLan) {
            addRoute("2000::", 3)
            addRoute("fc00::", 18)
        } else {
            addRoute("::", 0)
        }
    }

    private fun shouldBypassLan(settings: AppSettings, configJson: String, kind: String): Boolean =
        when (settings.vpnBypassLan) {
            VpnBypassLan.Bypass -> true
            VpnBypassLan.NotBypass -> false
            VpnBypassLan.FollowConfig ->
                if (kind == VpnManager.KIND_XRAY || kind == VpnManager.KIND_SNISPOOF) {
                    configRoutesPrivateDirect(configJson)
                } else {
                    RoutingMigration.effectiveRulesets(settings).any { rule ->
                        rule.enabled && rule.outboundTag == RulesetItem.OUTBOUND_DIRECT &&
                            (rule.domain.any(::isPrivateMatcher) || rule.ip.any(::isPrivateMatcher))
                    }
                }
        }

    private fun configRoutesPrivateDirect(configJson: String): Boolean = runCatching {
        val root = JSONObject(configJson)

        val xray = root.optJSONObject("xray") ?: root
        val rules = xray.optJSONObject("routing")?.optJSONArray("rules") ?: return false
        for (i in 0 until rules.length()) {
            val rule = rules.optJSONObject(i) ?: continue
            if (rule.optString("outboundTag") != "direct") continue
            for (key in arrayOf("domain", "ip")) {
                val arr = rule.optJSONArray(key) ?: continue
                for (j in 0 until arr.length()) {
                    if (isPrivateMatcher(arr.optString(j))) return true
                }
            }
        }
        false
    }.getOrDefault(false)

    private fun isPrivateMatcher(entry: String): Boolean =
        entry == "geoip:private" || entry == "geosite:private" ||
            entry == "192.168.0.0/16" || entry == "10.0.0.0/8" || entry == "172.16.0.0/12"

    private fun VpnService.Builder.addDnsServersFrom(configJson: String) {
        var added = false
        runCatching {
            val dns = JSONObject(configJson).optJSONObject("dns") ?: return@runCatching
            val servers = dns.optJSONArray("servers") ?: return@runCatching
            for (i in 0 until servers.length()) {
                val entry = servers.opt(i)
                val addr = when (entry) {
                    is String -> entry
                    is JSONObject -> entry.optString("address").ifBlank { null }
                    else -> null
                }
                if (addr != null && !addr.startsWith("http")) {
                    runCatching { addDnsServer(addr); added = true }
                }
            }
        }
        if (!added) {
            runCatching { addDnsServer("1.1.1.1") }
            runCatching { addDnsServer("8.8.8.8") }
        }
    }

    private fun watchNotificationSettings() {
        notifSettingsJob?.cancel()
        val repository = (application as dev.cluvex.zedsecure.ZedSecureApp).container.settingsRepository
        notifSettingsJob = scope.launch {
            repository.settings
                .map { s ->
                    listOf(s.speedInNotification, s.liveNotification, s.notifChip, s.notifStyle, s.appDesign, s.bento.palette, s.accentColor, s.dynamicColor)
                }
                .distinctUntilChanged()
                .drop(1)
                .collect {
                    val s = repository.settings.value
                    showSpeed = s.speedInNotification
                    livePromotion = s.liveNotification
                    notifChip = s.notifChip
                    bentoCard = !s.liveNotification && s.notifStyle == dev.cluvex.zedsecure.domain.model.NotifStyle.Bento
                    if (connected) notify(connectedNotification(lastDownBps, lastUpBps, lastTotalDown, lastTotalUp))
                }
        }
    }

    private fun stopEngines() {
        geoReloadJob?.cancel()
        geoReloadJob = null
        notifSettingsJob?.cancel()
        notifSettingsJob = null
        statsJob?.cancel()
        stopNetworkTypeWatch()
        stopUnderlyingWatch()
        stopAutoSelectSession()
        psiphon?.stop(); psiphon = null
        geph?.stop(); geph = null
        aether?.stop(); aether = null
        aetherRaceJob?.cancel(); aetherRaceJob = null
        aetherRace.forEach { if (it !== aether) it.stop() }; aetherRace = emptyList()
        aetherHandshakeJob?.cancel(); aetherHandshakeJob = null
        aetherHandshakePsiphon?.stop(); aetherHandshakePsiphon = null
        aetherHandshakeGeph?.stop(); aetherHandshakeGeph = null
        synchronized(perAppCoreStops) { perAppCoreStops.forEach { runCatching { it() } }; perAppCoreStops.clear() }
        dnsTunnel?.stop(); dnsTunnel = null
        masterDns?.stop(); masterDns = null
        tor?.stop(); tor = null
        ssh?.stop(); ssh = null
        sniSpoof?.stop(); sniSpoof = null
        openConnect?.stop(); openConnect = null
        singBox?.stop(); singBox = null
        outerPsiphon?.stop(); outerPsiphon = null
        outerAether?.stop(); outerAether = null
        outerTor?.stop(); outerTor = null
        outerSsh?.stop(); outerSsh = null
        outerDnsTunnel?.stop(); outerDnsTunnel = null
        ZepTunCore.stop()
        HevTunCore.stop()
        FrontCore.stop()
        XrayController.stop()
    }

    private fun resetSessionState() {
        statsJob?.cancel()
        statsJob = null
        connected = false
        connectAttemptActive = false
        connectWhen = 0L
        crossInnerKind = null
        carrierOnFront = false
        chainEscalated = false
        gephFallbackTried = false
        pinRelaunched = false
        aetherTerminalExitRejected = false
        directRelaunched.set(false)

        lastUidRx = -1L
        lastUidTx = -1L
    }

    private val stopRequests = java.util.concurrent.atomic.AtomicInteger()

    @Volatile private var startMark = 0

    @Volatile private var lastCommandId = 0

    @Volatile private var latestStopId = 0

    @Volatile private var sealed = false

    private val teardownLock = java.util.concurrent.locks.ReentrantLock()

    private val teardownDone = teardownLock.newCondition()

    @Volatile private var teardownsPending = 0

    private val teardownRunner = java.util.concurrent.ThreadPoolExecutor(
        0, 1, 5L, java.util.concurrent.TimeUnit.SECONDS, java.util.concurrent.LinkedBlockingQueue<Runnable>(),
    ) { task -> Thread(task, "zed-teardown") }

    private val ownsEngines: Boolean
        get() = current.let { it == null || it === this }

    // 3.4.19 diagnostic: every teardown path names itself with a
    // stable code, session mark and seconds since Connected, so a
    // device log identifies the kill sender. No ports/secrets.
    private fun disconnectLog(code: String, reason: String? = null) {
        val secs = if (connectWhen > 0) (System.currentTimeMillis() - connectWhen) / 1000 else -1
        LogBus.append(
            "W/disconnect code=$code session=$startMark connected=$connected " +
                "afterConnectedSec=$secs kind=$kind reason=${reason?.take(120) ?: "-"}",
        )
    }

    private fun stopEverything() {
        // Rust-first (3.4.57, ops m15o_stop_everything_decision and
        // m15o_orchestration_simulate): state flags only, snapshot
        // before any mutation. Exact equality for the decision;
        // simulation is shadow-only with rollback=1 and its output
        // is never applied. User stop always tears down in Kotlin.
        val kotlinHold = ownsEngines && !userStop && !proxyOnly &&
            (killSwitchEnabled || chainEscalated || gephFallbackTried) &&
            (connected || reconnecting || connectAttemptActive)
        RustGate36.exact(
            "m15o_stop_everything_decision",
            "ownsEngines=${RustGate36.flag(ownsEngines)}\n" +
                "killSwitchEnabled=${RustGate36.flag(killSwitchEnabled)}\n" +
                "chainEscalated=${RustGate36.flag(chainEscalated)}\n" +
                "gephFallbackTried=${RustGate36.flag(gephFallbackTried)}\n" +
                "userStop=${RustGate36.flag(userStop)}\nproxyOnly=${RustGate36.flag(proxyOnly)}\n" +
                "connected=${RustGate36.flag(connected)}\n" +
                "reconnecting=${RustGate36.flag(reconnecting)}\n" +
                "connectAttemptActive=${RustGate36.flag(connectAttemptActive)}",
            if (!ownsEngines) mapOf(
                "action" to "ignore_newer_session_owns",
                "killSwitchEnabled" to RustGate36.flag(killSwitchEnabled).toString(),
            ) else mapOf(
                "action" to if (kotlinHold) "hold_traffic" else "teardown",
                "killSwitchEnabled" to RustGate36.flag(
                    killSwitchEnabled || chainEscalated || gephFallbackTried,
                ).toString(),
                "incrementStopRequests" to if (kotlinHold) "0" else "1",
            ),
        )
        RustGate36.fields(
            "m15o_orchestration_simulate",
            "phase=connecting\nuserStop=${RustGate36.flag(userStop)}\n" +
                "sealed=${RustGate36.flag(sealed)}\nproxyOnly=${RustGate36.flag(proxyOnly)}\n" +
                "killSwitchEnabled=${RustGate36.flag(killSwitchEnabled)}\n" +
                "killSwitchActive=${RustGate36.flag(killSwitchActive)}\n" +
                "connected=${RustGate36.flag(connected)}\n" +
                "reconnecting=${RustGate36.flag(reconnecting)}\n" +
                "connectAttemptActive=${RustGate36.flag(connectAttemptActive)}\n" +
                "swappingCore=${RustGate36.flag(swappingCore)}\n" +
                "chainEscalated=${RustGate36.flag(chainEscalated)}\n" +
                "gephFallbackTried=${RustGate36.flag(gephFallbackTried)}\n" +
                "pinRelaunched=${RustGate36.flag(pinRelaunched)}\n" +
                "directRelaunched=${RustGate36.flag(directRelaunched.get())}\n" +
                "aetherTerminalExitRejected=${RustGate36.flag(aetherTerminalExitRejected)}\n" +
                "startMark=$startMark\nstopRequests=${stopRequests.get()}\n" +
                "retryDelayMs=$retryDelayMs\nevent=stop_everything\n" +
                "ownsEngines=${RustGate36.flag(ownsEngines)}\n" +
                "rollback=1\npreviousStageOk=0\nequalityProven=0\nphoneProven=0",
        )?.let { sim ->
            // Shadow only: output is validated, never applied.
            if (sim["execution"] != "simulation_only" || sim["applyEffects"] != "0") {
                Log.w(TAG, "orchestration simulation not simulation-only; ignoring")
            }
        }
        disconnectLog("STOP_EVERYTHING")
        if (!ownsEngines) {
            LogBus.append("I/A newer session owns the tunnel; the old one is not stopping it")
            return
        }
        if (chainEscalated || gephFallbackTried) killSwitchEnabled = true
        if (!userStop && !proxyOnly && killSwitchEnabled &&
            (connected || reconnecting || connectAttemptActive)
        ) {
            if (!ensureKillSwitchTun()) {
                LogBus.append("E/Kill switch holding TUN FAILED; traffic is NOT held until retry succeeds. Enable Always-on VPN lockdown in Android settings.")
            }
            holdTraffic(null)
            return
        }
        connectAttemptActive = false
        stopRequests.incrementAndGet()
        latestStopId = lastCommandId
        stopHoldWatch()
        reconnecting = false
        localAuth = null
        dev.cluvex.zedsecure.domain.config.LocalProxyAuth.end()
        val tunToClose = tun
        tun = null
        holdingTunActive = false
        connected = false
        VpnManager.onDisconnected(keepError = !userStop)
        statsJob?.cancel()
        synchronized(notifyLock) { foregroundShown = false }
        stopForeground(Service.STOP_FOREGROUND_REMOVE)
        runCatching { getSystemService(NotificationManager::class.java)?.cancel(VpnNotifications.NOTIFICATION_ID) }
        ZedWidgetProvider.refresh(this, force = true)

        beginTeardown()
        if (Looper.myLooper() != Looper.getMainLooper()) {
            teardown(tunToClose)
            return
        }
        runTeardown { teardown(tunToClose) }
    }

    private fun dropLateStart() {
        if (!ownsEngines) {
            LogBus.append("I/A newer session owns the tunnel; ignoring a late start from the old one")
            return
        }
        LogBus.append("I/Disconnect came while connecting; closing what was still starting")
        val late = tun
        tun = null
        holdingTunActive = false
        connected = false
        VpnManager.onDisconnected(keepError = true)
        beginTeardown()
        runTeardown { teardown(late) }
    }

    private fun runTeardown(work: () -> Unit) {
        runCatching { teardownRunner.execute { work() } }
            .onFailure { Thread({ work() }, "zed-teardown").start() }
    }

    private fun beginTeardown() {
        teardownLock.lock()
        try {
            teardownsPending++
        } finally {
            teardownLock.unlock()
        }
    }

    private fun teardown(tunToClose: ParcelFileDescriptor?) {
        val began = android.os.SystemClock.elapsedRealtime()
        try {
            if (ownsEngines) {
                runCatching { stopEngines() }.onFailure { Log.w(TAG, "stopping the engines failed", it) }
            }
            runCatching { tunToClose?.close() }
        } finally {
            teardownLock.lock()
            try {
                teardownsPending = (teardownsPending - 1).coerceAtLeast(0)
                teardownDone.signalAll()
            } finally {
                teardownLock.unlock()
            }
        }
        val took = android.os.SystemClock.elapsedRealtime() - began
        if (took >= SLOW_TEARDOWN_MS) LogBus.append("W/Disconnect: closing the engines took ${took}ms")
        synchronized(notifyLock) {
            if (!foregroundShown) {
                runCatching { getSystemService(NotificationManager::class.java)?.cancel(VpnNotifications.NOTIFICATION_ID) }
            }
        }
        val stopId = latestStopId
        if (stopId == 0) stopSelf() else stopSelfResult(stopId)
    }

    private fun awaitTeardown(): Boolean {
        if (Looper.myLooper() == Looper.getMainLooper()) return teardownsPending == 0
        val deadline = android.os.SystemClock.elapsedRealtime() + TEARDOWN_WAIT_MS
        teardownLock.lock()
        try {
            while (teardownsPending > 0) {
                val left = deadline - android.os.SystemClock.elapsedRealtime()
                if (left <= 0) return false
                runCatching { teardownDone.await(left, java.util.concurrent.TimeUnit.MILLISECONDS) }
                    .onFailure { return false }
            }
        } finally {
            teardownLock.unlock()
        }
        return true
    }

    private fun armTorBootstrapDeadline(bridged: java.util.concurrent.atomic.AtomicBoolean) {
        scope.launch {
            kotlinx.coroutines.delay(TOR_BOOTSTRAP_TIMEOUT_MS)
            if (!bridged.get() && VpnManager.status.value.state.isTransitioning) {
                LogBus.append("E/Tor bootstrap timed out after ${TOR_BOOTSTRAP_TIMEOUT_MS / 1000}s")
                onTunnelFailed(getString(R.string.tor_bootstrap_timeout))
            }
        }
    }

    private fun ensureKillSwitchTun(): Boolean {
        // 3.4.52: an engine TUN (sing-box/OpenConnect) revokes the
        // holding descriptor; tun != null alone is stale evidence.
        if (holdingTunActive && tun != null) return true
        return runCatching {
            val b = Builder()
                .setSession(getString(R.string.kill_switch))
                .setMtu(1400)
                .addAddress("10.111.222.1", 32)
                // A v6 address on the holding TUN, or the ::/0
                // route may not capture IPv6 on every device.
                .addAddress("fdfe:dcba:9876::2", 126)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer("1.1.1.1")
                .addDnsServer("8.8.8.8")

            runCatching { b.addDisallowedApplication(packageName) }
            val established = b.establish()
            if (established != null) {
                val stale = tun
                tun = established
                holdingTunActive = true
                if (stale != null && stale !== established) runCatching { stale.close() }
            }
            established != null
        }.getOrElse {
            Log.w(TAG, "kill-switch tun failed", it)
            false
        }
    }

    private fun onTunnelFailed(reason: String?) {
        disconnectLog("TUNNEL_FAILED", reason)
        if (userStop || killSwitchActive || swappingCore) return
        // Whole fallback chain failed: stay blocked, never direct.
        // 3.4.2 P1: also when auto-fallback was enabled but no
        // pairing/Geph existed (GIVE_UP): a connect attempt that
        // never established must not release traffic direct just
        // because the user kill switch was off.
        // 3.4.52 Rust-first kill-switch decision; null = hold.
        val chainEnabled = (application as dev.cluvex.zedsecure.ZedSecureApp).container
            .settingsRepository.settings.value.chainFallbackEnabled
        val rustDecision = RustBrain.brainCall(
            "m15o_tunnel_failed_decision",
            listOf(
                "userStop=${if (userStop) 1 else 0}",
                "killSwitchActive=${if (killSwitchActive) 1 else 0}",
                "swappingCore=${if (swappingCore) 1 else 0}",
                "killSwitchEnabled=${if (killSwitchEnabled) 1 else 0}",
                "lastAetherExitPolicy=$lastAetherExitPolicy",
                "chainEscalated=${if (chainEscalated) 1 else 0}",
                "gephFallbackTried=${if (gephFallbackTried) 1 else 0}",
                "connected=${if (connected) 1 else 0}",
                "connectAttemptActive=${if (connectAttemptActive) 1 else 0}",
                "chainFallbackEnabled=${if (chainEnabled) 1 else 0}",
                "proxyOnly=${if (proxyOnly) 1 else 0}",
                "reconnecting=${if (reconnecting) 1 else 0}",
            ).joinToString("\n"),
        )
        val rustAction = rustDecision?.lineSequence()
            ?.firstOrNull { it.startsWith("action=") }?.substringAfter('=')
        val rustKill = rustDecision?.lineSequence()
            ?.firstOrNull { it.startsWith("killSwitchEnabled=") }?.substringAfter('=')
        if (rustKill == "1" || rustAction == null) killSwitchEnabled = true
        if (!proxyOnly && (rustAction == null || rustAction == "hold_traffic") &&
            killSwitchEnabled && (connected || reconnecting || connectAttemptActive)) {
            if (!ensureKillSwitchTun()) {
                LogBus.append("E/Kill switch could not establish holding TUN; staying in failed hold state and retrying instead of silently releasing traffic")
            }
            holdTraffic(reason)
        } else {
            if (reason != null) VpnManager.onError(reason)
            stopEverything()
        }
    }

    private fun holdTraffic(reason: String?) {
        disconnectLog("HOLD_TRAFFIC", reason)
        killSwitchActive = true
        reconnecting = false
        connected = false
        // Holding first, engines second: no direct window.
        val held = ensureKillSwitchTun()
        stopEngines()
        if (!held && !ensureKillSwitchTun()) {
            scope.launch {
                var delayMs = 500L
                while (!userStop && killSwitchActive && !holdingTunActive) {
                    delay(delayMs)
                    if (ensureKillSwitchTun()) {
                        LogBus.append("I/Kill switch: holding TUN established on retry")
                        break
                    }
                    delayMs = (delayMs * 2).coerceAtMost(30_000L)
                }
            }
        }
        VpnManager.onError(reason ?: getString(R.string.kill_switch))
        runCatching {
            notify(
                notifications.build(
                    server = remark,
                    phase = VpnNotifications.Phase.Failed(
                        reason = getString(R.string.notif_kill_switch_body),
                    ),
                    protocolLabel = protocolLabel(),
                ),
            )
        }
        ZedWidgetProvider.refresh(this, force = true)
        watchForNetwork()
        scheduleRetry(retryDelayMs)
        retryDelayMs = (retryDelayMs * 2).coerceAtMost(RETRY_MAX_MS)
    }

    private fun watchForNetwork() {
        if (holdWatch != null) return
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return
        val request = android.net.NetworkRequest.Builder()
            .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val callback = object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: android.net.Network) {
                TunnelReadiness.noteNetworkChanged()
                val fresh = holdNetworks.add(network)
                if (fresh) networkCameBack()
            }

            override fun onCapabilitiesChanged(network: android.net.Network, caps: android.net.NetworkCapabilities) {
                TunnelReadiness.noteNetworkChanged()
                if (caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED) && holdNetworks.add(network)) {
                    networkCameBack()
                }
            }

            override fun onLost(network: android.net.Network) {
                TunnelReadiness.noteNetworkChanged()
                holdNetworks.remove(network)
            }
        }
        holdNetworks.clear()
        runCatching { cm.registerNetworkCallback(request, callback) }
            .onSuccess { holdWatch = callback }
            .onFailure { Log.w(TAG, "kill-switch network watch unavailable", it) }
    }

    private fun networkCameBack() {
        // Rust-first (3.4.55, op extra12_retry_backoff, mode=stale):
        // scheduling decision only; the kill-switch hold itself is
        // never released here. Null/malformed wire or any field
        // disagreeing with the Kotlin gates below falls back to
        // that Kotlin body unchanged.
        val runningMs = if (reconnecting) {
            (android.os.SystemClock.elapsedRealtime() - attemptStartedAt).coerceAtLeast(0L)
        } else {
            0L
        }
        val rustAction = rustBrainCall(
            "extra12_retry_backoff",
            "mode=stale" +
                "\nrunningMs=$runningMs" +
                "\nreconnecting=${if (reconnecting) 1 else 0}" +
                "\nkillSwitchActive=${if (killSwitchActive) 1 else 0}" +
                "\nuserStop=${if (userStop) 1 else 0}",
        )?.let { out ->
            val f = mutableMapOf<String, String>()
            for (line in out.split('\n')) {
                val i = line.indexOf('=')
                if (i <= 0 || f.put(line.substring(0, i), line.substring(i + 1)) != null) {
                    return@let null
                }
            }
            val expected = when {
                userStop -> "ignore" to 0L
                reconnecting && runningMs < STALE_ATTEMPT_MS -> "ignore" to 0L
                reconnecting -> "restart_attempt" to 0L
                !killSwitchActive -> "ignore" to 0L
                else -> "schedule" to NETWORK_SETTLE_MS
            }
            val action = f["action"]
            val delay = f["delayMs"]?.toLongOrNull()
            val resetOk = if (expected.first == "ignore") {
                f["resetDelayMs"] == null
            } else {
                f["resetDelayMs"]?.toLongOrNull() == RETRY_FIRST_MS
            }
            if (action == expected.first && delay == expected.second && resetOk &&
                f.keys.all { it == "action" || it == "delayMs" || it == "resetDelayMs" }
            ) {
                action!! to delay!!
            } else {
                null
            }
        }
        if (rustAction != null) {
            when (rustAction.first) {
                "restart_attempt" -> {
                    LogBus.append("I/Kill switch: the network changed during a reconnect; starting it again")
                    retryDelayMs = RETRY_FIRST_MS
                    onTunnelFailed(null)
                }
                "schedule" -> {
                    retryDelayMs = RETRY_FIRST_MS
                    scheduleRetry(rustAction.second)
                }
                else -> Unit // ignore
            }
            return
        }
        if (userStop) return
        if (reconnecting) {
            val running = android.os.SystemClock.elapsedRealtime() - attemptStartedAt
            if (running < STALE_ATTEMPT_MS) return
            LogBus.append("I/Kill switch: the network changed during a reconnect; starting it again")
            retryDelayMs = RETRY_FIRST_MS
            onTunnelFailed(null)
            return
        }
        if (!killSwitchActive) return
        retryDelayMs = RETRY_FIRST_MS
        scheduleRetry(NETWORK_SETTLE_MS)
    }

    private fun stopHoldWatch() {
        retryJob?.cancel()
        retryJob = null
        attemptJob?.cancel()
        attemptJob = null
        holdWatch?.let { cb ->
            runCatching { getSystemService(android.net.ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
        }
        holdWatch = null
        holdNetworks.clear()
    }

    private fun scheduleRetry(delayMs: Long) {
        retryJob?.cancel()
        retryJob = scope.launch {
            delay(delayMs)
            retryFromHold()
        }
    }

    private fun retryFromHold() {
        // Rust-first (3.4.57, op m15o_kill_switch_retry_decision):
        // flags only. Exact equality with the Kotlin guards below;
        // mismatch/null keeps Kotlin, hold is never released here.
        val kotlinRetryAction = when {
            userStop || !killSwitchActive || reconnecting -> "ignore"
            holdWatch != null && holdNetworks.isEmpty() -> "wait_for_network"
            aetherTerminalExitRejected && tun != null -> "geph_fallback_terminal_exit"
            else -> "replan_and_start"
        }
        RustGate36.exact(
            "m15o_kill_switch_retry_decision",
            "event=retry_due\nuserStop=${RustGate36.flag(userStop)}\n" +
                "reconnecting=${RustGate36.flag(reconnecting)}\nattemptRunningMs=0\n" +
                "killSwitchActive=${RustGate36.flag(killSwitchActive)}\n" +
                "holdWatchPresent=${RustGate36.flag(holdWatch != null)}\n" +
                "networkPresent=${RustGate36.flag(holdNetworks.isNotEmpty())}\n" +
                "aetherTerminalExitRejected=${RustGate36.flag(aetherTerminalExitRejected)}\n" +
                "tunPresent=${RustGate36.flag(tun != null)}\n" +
                "gephFallbackAllowed=${RustGate36.flag(aetherTerminalExitRejected && tun != null)}\n" +
                "retryDelayMs=$retryDelayMs",
            mapOf(
                "action" to kotlinRetryAction,
                "retryDelayMs" to retryDelayMs.toString(),
                "nextRetryDelayMs" to (retryDelayMs * 2).coerceAtMost(RETRY_MAX_MS).toString(),
                "networkSettleMs" to NETWORK_SETTLE_MS.toString(),
                "reconnectAttemptMs" to RECONNECT_ATTEMPT_MS.toString(),
                "resetStageGuards" to if (kotlinRetryAction == "replan_and_start" ||
                    kotlinRetryAction == "geph_fallback_terminal_exit") "1" else "0",
            ),
        )
        if (userStop || !killSwitchActive || reconnecting) return
        if (holdWatch != null && holdNetworks.isEmpty()) {
            LogBus.append("I/Kill switch: no network yet; reconnecting once one is back")
            return
        }
        LogBus.append("I/Kill switch: reconnecting")
        chainEscalated = false
        gephFallbackTried = false
        pinRelaunched = false
        directRelaunched.set(false)
        reconnecting = true
        startMark = stopRequests.get()
        attemptStartedAt = android.os.SystemClock.elapsedRealtime()
        attemptJob?.cancel()
        attemptJob = scope.launch {
            delay(RECONNECT_ATTEMPT_MS)
            if (reconnecting && !connected && !userStop) {
                LogBus.append("W/Kill switch: the reconnect did not finish in ${RECONNECT_ATTEMPT_MS / 1000}s; trying again")
                onTunnelFailed(null)
            }
        }
        if (aetherTerminalExitRejected && tun != null &&
            tryGephFallback(tun, fallbackTunMtu, force = true)
        ) return
        stage = VpnNotifications.Stage.Preparing
        runCatching { notify(connectingNotification()) }
        when (val plan = StartPlanner(this).planActive(allowProxyOnly = false)) {
            is StartPlanner.Plan.Start -> {
                VpnManager.onStarting(plan.remark)
                remark = plan.remark
                kind = plan.kind
                engineName = plan.engine
                proxyOnly = plan.proxyOnly
                val cfg = plan.configJson; val sp = plan.socksPort; val kd = plan.kind
                // FIX: retry starts under the same lock as manual start.
                scope.launch { startLock.withLock { startTunnel(cfg, sp, kd) } }
            }
            is StartPlanner.Plan.Ikev2 -> holdTraffic(getString(R.string.engine_ikev2_needs_app))
            is StartPlanner.Plan.Failure -> holdTraffic(plan.message)
        }
    }

    override fun onRevoke() {
        userStop = true
        stopEverything()
    }

    override fun onDestroy() {
        synchronized(notifyLock) {
            foregroundShown = false
            sealed = true
        }
        if (current === this) current = null
        runCatching { getSystemService(NotificationManager::class.java)?.cancel(VpnNotifications.NOTIFICATION_ID) }
        // FIX: teardown is unconditional and idempotent, including
        // proxy-only / pre-TUN states; no engine, callback or watch
        // survives service destruction.
        val leftover = tun
        tun = null
        connected = false
        VpnManager.onDisconnected(keepError = true)
        FrontCore.onLost = null
        stopHoldWatch()
        retryJob?.cancel(); attemptJob?.cancel(); statsJob?.cancel()
        beginTeardown()
        runTeardown { teardown(leftover) }
        teardownRunner.shutdown()
        if (VpnSocketGuard.service === this) VpnSocketGuard.service = null
        unwatchScreen()
        XrayController.onCoreShutdown = null
        scope.cancel()
        super.onDestroy()
    }

    override fun dump(fd: java.io.FileDescriptor, writer: java.io.PrintWriter, args: Array<out String>?) {
        writer.println("engine=$kind tun=${tun != null} core=${XrayController.isRunning}")
        writer.println("crypto=" + XrayController.cryptoAcceleration())
        writer.println(ZepTunCore.stats())
        writer.println()
        writer.println(XrayController.runtimeReport(if (args?.contains("all") == true) 40 else 12))
    }

    private fun startInForeground(notification: android.app.Notification) {
        runCatching { notifications.createChannel() }
        synchronized(notifyLock) { foregroundShown = true }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(VpnNotifications.NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(VpnNotifications.NOTIFICATION_ID, notification)
        }
    }

    private fun crossChainHasDnsTunnel(wrapper: String): Boolean = runCatching {
        val o = JSONObject(wrapper)
        val dns = setOf(VpnManager.KIND_DNS_TUNNEL, VpnManager.KIND_MASTERDNS)
        o.optString("innerKind") in dns || o.optString("outerKind") in dns
    }.getOrDefault(false)

    private fun engineAlive(k: String?, outer: Boolean): Boolean = when (k) {
        VpnManager.KIND_PSIPHON -> (if (outer) outerPsiphon else psiphon)?.isRunning == true
        // Geph is never a carrier here, so outer Geph is never alive.
        VpnManager.KIND_GEPH -> !outer && geph?.isRunning == true
        VpnManager.KIND_AETHER -> (if (outer) outerAether else aether)?.isRunning == true
        VpnManager.KIND_DNS_TUNNEL -> (if (outer) outerDnsTunnel else dnsTunnel)?.isRunning == true
        VpnManager.KIND_MASTERDNS -> masterDns?.isRunning == true
        VpnManager.KIND_TOR -> (if (outer) outerTor else tor)?.isRunning == true
        VpnManager.KIND_SSH -> (if (outer) outerSsh else ssh)?.isRunning == true
        else -> if (outer && carrierOnFront) FrontCore.isRunning else XrayController.isRunning
    }

    private fun startCrossChain(
        wrapper: String,
        descriptor: ParcelFileDescriptor,
        tunMtu: Int,
        settings: AppSettings,
    ) {
        val parsed = runCatching { JSONObject(wrapper) }.getOrNull()
        if (parsed == null) {
            VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return
        }
        val innerKind = parsed.optString("innerKind")
        val outerKind = parsed.optString("outerKind")
        val innerConfig = parsed.optString("inner")
        val outerConfig = parsed.optString("outer")
        crossInnerKind = innerKind
        crossOuterKind = outerKind
        // 3.4.34: chain is the sole two-core exception; name the
        // carrier and the final exit explicitly, no third core.
        LogBus.append(
            "I/chain " + EngagedCores.forChain(innerKind, outerKind).logLine(),
        )
        Log.i(TAG, "cross chain: exit=$innerKind carrier=$outerKind")

        startCrossOuter(outerKind, outerConfig, settings) { carrierPort ->
            if (carrierPort <= 0) {
                if (chainEscalated && tryGephFallback(descriptor, tunMtu)) return@startCrossOuter
                VpnManager.onError(getString(R.string.crosschain_outer_failed))
                stopEverything()
            } else {
                Log.i(TAG, "cross chain: carrier up on $carrierPort")
                startCrossInner(innerKind, innerConfig, carrierPort, descriptor, tunMtu, settings)
            }
        }
    }

    private fun startCrossOuter(
        outerKind: String,
        config: String,
        settings: AppSettings,
        onReady: (Int) -> Unit,
    ) {
        when (outerKind) {
            // Geph is direct only in this app, never a carrier.
            VpnManager.KIND_GEPH -> onReady(-1)
            VpnManager.KIND_PSIPHON -> {
                val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
                val socks = java.util.concurrent.atomic.AtomicInteger(LocalPorts.PSIPHON_SOCKS)
                lateinit var c: PsiphonController
                c = PsiphonController(
                    service = this,
                    configJson = config,
                    onSocksPort = { port -> socks.set(port) },

                    onEstablished = {
                        if (bridged.compareAndSet(false, true)) onReady(socks.get())
                    },
                    onStopped = { reason ->
                        if (outerPsiphon === c &&
                            !(chainEscalated && !connected &&
                                tryGephFallback(fallbackDescriptor, fallbackTunMtu))
                        ) onTunnelFailed(reason)
                    },
                )
                outerPsiphon = c
                if (!c.start()) { onReady(-1) }
            }
            VpnManager.KIND_AETHER -> {
                val profile = runCatching {
                    kotlinx.serialization.json.Json.decodeFromString(
                        dev.cluvex.zedsecure.domain.config.AetherProfile.serializer(), config,
                    )
                }.getOrNull()
                if (profile == null) {
                    onReady(-1)
                } else {
                    val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
                    // Carrier only: the inner engine is the exit, so a
                    // US-state preference on the Aether profile must not
                    // restart-hunt colos here (that was the double start
                    // in the 2026-12-25 log: tunnel up, killed, restarted).
                    lateinit var c: AetherController
                    val outerSocks = LocalPortPicker.pickRandom()
                    c = AetherController(
                        context = this,
                        profile = profile.copy(usState = ""),
                        socksPort = outerSocks,
                        httpPort = LocalPortPicker.pickRandom(setOf(outerSocks)),
                        onEstablished = { port ->
                            if (bridged.compareAndSet(false, true)) onReady(port)
                        },
                        onStopped = { reason -> if (outerAether === c) onTunnelFailed(reason) },
                    )
                    outerAether?.stop()
                    outerAether = c
                    if (!c.start()) onReady(-1)
                }
            }
            VpnManager.KIND_TOR -> {
                val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
                val torPort = LocalPortPicker.pickRandom()
                val c = dev.cluvex.zedsecure.core.tor.TorController(
                    context = this,
                    settings = settings,
                    onBootstrapped = {
                        if (bridged.compareAndSet(false, true)) onReady(torPort)
                    },
                    onProgress = { pct -> LogBus.append("I/Tor bootstrap $pct%") },
                    onStopped = { reason -> onTunnelFailed(reason) },
                    socksPort = torPort,
                )
                outerTor = c
                if (!c.start()) onReady(-1) else armTorBootstrapDeadline(bridged)
            }
            VpnManager.KIND_SSH -> {
                val p = runCatching {
                    kotlinx.serialization.json.Json.decodeFromString(
                        dev.cluvex.zedsecure.domain.config.SshProfile.serializer(), config,
                    )
                }.getOrNull() ?: return onReady(-1)
                scope.launch {
                    val c = SshController(
                        profile = p,
                        cipher = settings.sshCipher,
                        compression = settings.sshCompression,
                        listenPort = LocalPorts.SSH,
                        maxListenPort = LocalPorts.SSH_MAX,
                    )
                    outerSsh = c
                    val port = c.start()
                    if (port > 0) {
                        onReady(port)
                    } else {
                        VpnManager.onError(engineFailed(R.string.crosschain_outer_failed, c.lastError))
                        stopEverything()
                    }
                }
            }
            VpnManager.KIND_DNS_TUNNEL -> {
                val p = runCatching {
                    kotlinx.serialization.json.Json.decodeFromString(
                        dev.cluvex.zedsecure.domain.config.DnsTunnelProfile.serializer(), config,
                    )
                }.getOrNull() ?: return onReady(-1)
                scope.launch {
                    val c = DnsTunnelController(
                        p,
                        listenPort = LocalPorts.DNS_TUNNEL,
                        maxListenPort = LocalPorts.DNS_TUNNEL_MAX,
                        pool = dnsPoolOf(settings),
                        poolFullVerification = settings.dnsPoolFullVerification,
                    )
                    outerDnsTunnel = c
                    onReady(c.start())
                }
            }

            else -> {
                val carrierPort = LocalPortPicker.pickRandom() // 3.4.22: no predictable carrier port
                // 3.4.23: carrier inbound requires the session
                // token too; inner engines present it. Fail
                // closed if the generated config cannot be secured.
                val carrier = runCatching {
                    val moved = XrayJsonBuilder.withSocksPort(config, LocalPorts.XRAY_SOCKS, carrierPort)
                    val auth = dev.cluvex.zedsecure.domain.config.LocalProxyAuth.requireCurrent()
                    dev.cluvex.zedsecure.domain.config.LocalProxyAuth.secureXray(moved, auth, carrierPort)
                }.getOrElse {
                    Log.e(TAG, "carrier config could not be secured; not starting it unauthenticated", it)
                    onReady(-1)
                    return
                }
                val onFront = crossInnerKind !in ENGINE_INNERS
                carrierOnFront = onFront
                val started = if (onFront) FrontCore.start(this, carrier) else XrayController.start(this, carrier)
                if (!started) {
                    VpnManager.onError(coreStartError(if (onFront) FrontCore.lastError else XrayController.lastError))
                    onReady(-1)
                } else {
                    onReady(carrierPort)
                }
            }
        }
    }

    private fun startCrossInner(
        innerKind: String,
        config: String,
        carrierPort: Int,
        descriptor: ParcelFileDescriptor,
        tunMtu: Int,
        settings: AppSettings,
    ) {
        when (innerKind) {
            // Geph has no upstream-proxy setting: never an inner
            // (that includes Over Aether).
            VpnManager.KIND_GEPH -> {
                VpnManager.onError(getString(R.string.crosschain_inner_failed)); stopEverything()
            }
            VpnManager.KIND_DNS_TUNNEL -> {
                val p = runCatching {
                    kotlinx.serialization.json.Json.decodeFromString(
                        dev.cluvex.zedsecure.domain.config.DnsTunnelProfile.serializer(), config,
                    )
                }.getOrNull()
                if (p == null) { VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return }
                scope.launch {
                    val c = DnsTunnelController(
                        p,
                        listenPort = LocalPorts.DNS_TUNNEL,
                        maxListenPort = LocalPorts.DNS_TUNNEL_MAX,
                        pool = dnsPoolOf(settings),
                        poolFullVerification = settings.dnsPoolFullVerification,
                        upstreamSocks = "127.0.0.1:$carrierPort",
                        upstreamSocksUser = localAuth?.user.orEmpty(),
                        upstreamSocksPass = localAuth?.pass.orEmpty(),
                    )
                    dnsTunnel = c
                    bridgeEngine(descriptor, c.start(), tunMtu)
                }
            }
            VpnManager.KIND_SSH -> {
                val p = runCatching {
                    kotlinx.serialization.json.Json.decodeFromString(
                        dev.cluvex.zedsecure.domain.config.SshProfile.serializer(), config,
                    )
                }.getOrNull()
                if (p == null) { VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return }
                scope.launch {
                    val c = SshController(
                        profile = p,
                        cipher = settings.sshCipher,
                        compression = settings.sshCompression,
                        listenPort = LocalPorts.SSH_OVER_DNS,
                        maxListenPort = LocalPorts.SSH_OVER_DNS_MAX,
                        proxySocksHost = "127.0.0.1",
                        proxySocksPort = carrierPort,
                        proxySocksUser = localAuth?.user.orEmpty(),
                        proxySocksPass = localAuth?.pass.orEmpty(),
                    )
                    ssh = c
                    val port = c.start()
                    if (port > 0) {
                        bridgeEngine(descriptor, port, tunMtu)
                    } else {
                        VpnManager.onError(engineFailed(R.string.crosschain_inner_failed, c.lastError))
                        stopEverything()
                    }
                }
            }
            VpnManager.KIND_TOR -> {
                val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
                val torPort = LocalPortPicker.pickRandom(setOf(carrierPort))
                val c = dev.cluvex.zedsecure.core.tor.TorController(
                    context = this,
                    settings = settings,
                    onBootstrapped = {
                        if (bridged.compareAndSet(false, true)) bridgeEngine(descriptor, torPort, tunMtu, onion = true)
                    },
                    onProgress = { pct -> LogBus.append("I/Tor bootstrap $pct%") },
                    onStopped = { reason -> onTunnelFailed(reason) },
                    upstreamSocksPort = carrierPort,
                    socksPort = torPort,
                )
                tor = c
                if (!c.start()) stopEverything() else armTorBootstrapDeadline(bridged)
            }
            VpnManager.KIND_PSIPHON -> {
                val patched = runCatching {
                    dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder
                        .withUpstreamProxy(config, carrierPort)
                }.getOrNull()
                if (patched == null) { VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return }
                val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
                val socks = java.util.concurrent.atomic.AtomicInteger(LocalPorts.PSIPHON_SOCKS)
                lateinit var c: PsiphonController
                c = PsiphonController(
                    service = this,
                    configJson = patched,
                    onSocksPort = { port -> socks.set(port) },
                    onEstablished = {
                        if (bridged.compareAndSet(false, true)) bridgeEngine(descriptor, socks.get(), tunMtu)
                    },
                    onStopped = { reason -> if (psiphon === c) onTunnelFailed(reason) },
                )
                psiphon?.stop()
                psiphon = c
                if (!c.start()) stopEverything()
            }
            VpnManager.KIND_AETHER -> {
                startAether(config, descriptor, tunMtu, upstreamSocksPort = carrierPort)
            }

            else -> {
                val patched = runCatching {
                    dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
                        .withCarrierProxy(config, carrierPort)
                }.getOrNull()
                if (patched == null) {
                    VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return
                }
                val port = freePairFor(localProxyPort)
                if (!XrayController.start(this, ported(patched, port))) {
                    VpnManager.onError(coreStartError()); stopEverything(); return
                }

                if (bridge(descriptor, port, tunMtu, pipeline = true)) {
                    VpnManager.activeSocksPort = port
                    finishConnected()
                } else {
                    stopEverything()
                }
            }
        }
    }

    private fun dnsPoolOf(settings: AppSettings): List<String> =
        if (settings.dnsPoolEnabled) {
            settings.dnsPoolText.split('\n', ',').map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
        } else emptyList()

    companion object {
        private const val TAG = "ZedVpnService"

        private val ENGINE_INNERS = setOf(
            VpnManager.KIND_DNS_TUNNEL, VpnManager.KIND_SSH, VpnManager.KIND_TOR, VpnManager.KIND_PSIPHON,
            VpnManager.KIND_AETHER,
        )

        private const val ZEPTUN_PROOF_MS = 6_000L

        private const val TEARDOWN_WAIT_MS = 15_000L

        @Volatile private var current: ZedVpnService? = null

        private const val SLOW_TEARDOWN_MS = 3_000L
        private const val PORT_WAIT_MS = 4_000L
        private const val PORT_RETRY_MS = 200L

        private const val NETWORK_SETTLE_MS = 1_500L
        private const val SWAP_POLL_MS = 100L
        private const val SWAP_RETRY_MS = 1_000L
        private const val RETRY_FIRST_MS = 3_000L
        private const val RECONNECT_ATTEMPT_MS = 150_000L
        private const val STALE_ATTEMPT_MS = 8_000L
        private const val RETRY_MAX_MS = 60_000L


        private const val MASTERDNS_IDLE_TIMEOUT_MS = 90_000L

        private const val MASTERDNS_MAX_WAIT_MS = 300_000L

        private const val TOR_BOOTSTRAP_TIMEOUT_MS = 120_000L

        // Steering is an optimisation, never a hard gate: if the
        // Psiphon handshake helper has not established by then (its
        // direct handshakes can all EOF/timeout on a filtered mobile
        // network), Aether launches without it instead of never.
        private const val AETHER_HANDSHAKE_TIMEOUT_MS = 40_000L

        // Same bound after a steered launch: helper established is
        // not proof the bootstrap through it works (tunnel can drop
        // seconds later). Unbridged by then = direct relaunch.
        private const val AETHER_STEERED_WATCHDOG_MS = 40_000L

        private const val SNISPOOF_PORT = LocalPorts.SNI_SPOOF
        private const val MTU = 1500

        private val LAN_BYPASS_ROUTES = listOf(
            "0.0.0.0/5", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4",
            "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/3", "160.0.0.0/5", "168.0.0.0/6",
            "172.0.0.0/12", "172.32.0.0/11", "172.64.0.0/10", "172.128.0.0/9", "173.0.0.0/8",
            "174.0.0.0/7", "176.0.0.0/4", "192.0.0.0/9", "192.128.0.0/11", "192.160.0.0/13",
            "192.169.0.0/16", "192.170.0.0/15", "192.172.0.0/14", "192.176.0.0/12",
            "192.192.0.0/10", "193.0.0.0/8", "194.0.0.0/7", "196.0.0.0/6", "200.0.0.0/5",
            "208.0.0.0/4", "240.0.0.0/4",
        )
    }
}
