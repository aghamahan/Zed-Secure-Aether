package dev.cluvex.zedsecure.core

import android.content.Context
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.domain.config.AetherProfile
import dev.cluvex.zedsecure.domain.config.LocalPorts
import dev.cluvex.zedsecure.domain.config.UsStateExitPolicy
import dev.cluvex.zedsecure.domain.config.UsStates
import dev.cluvex.zedsecure.platform.rustBrainCall
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Runs the Aether core (Aether v2.5.0, AGPL-3.0), a Rust
 * userspace WARP core, as a separate process exactly like Oblivion v8
 * does on Android: the binary ships as libaether.so in the native
 * library dir, settings go through AETHER_* environment variables,
 * logs come from stdout and the Zero Trust email code is written to
 * stdin. It exposes a local SOCKS5 proxy; ZedVpnService bridges that
 * into the TUN through FrontCore, the same contract Psiphon/Tor use.
 * The app itself is excluded from the TUN, so Aether's sockets stay
 * outside the tunnel.
 */
class AetherController(
    private val context: Context,
    private val profile: AetherProfile,
    private val socksPort: Int = LocalPorts.AETHER_SOCKS,
    private val httpPort: Int = LocalPorts.AETHER_HTTP,
    private val upstreamSocksPort: Int? = null,
    /** Local Psiphon SOCKS used only for the HTTP/3 handshake abroad. */
    private val handshakeSocksPort: Int? = null,
    /**
     * Steering helper timed out and Aether launched directly: verify
     * the exit country app-side before reporting established, so a
     * direct handshake that lands in the excluded country fails
     * closed instead of silently connecting.
     */
    private val verifyExitLoc: Boolean = false,
    /**
     * Item 3 quality report, fired once after established from a
     * background thread: learned endpoint, probe loss ratio and
     * median ping. Null (chain/carrier use) disables learning.
     */
    private val onQuality: ((endpoint: String, lossRatio: Double, medianPingMs: Long) -> Unit)? = null,
    /**
     * Steered launch only: bootstrap through the helper SOCKS was
     * refused repeatedly, so steering is dead. The service
     * relaunches directly at once instead of waiting out the
     * steered watchdog. Null elsewhere.
     */
    private val onSteeringDead: (() -> Unit)? = null,
    private val onEstablished: (Int) -> Unit,
    private val onStopped: (String?) -> Unit,
    /**
     * Core work dir name. Per-app split-tunnel cores pass a
     * per-profile name so two simultaneous Aether configs never
     * share identity/config files (3.4.17); the main tunnel
     * keeps "aether" and its saved identity.
     */
    private val workDirName: String = "aether",
    /** 3.4.48 race: per-core token; null = session token. */
    private val localAuthOverride: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.Credentials? = null,
) {
    private val effectiveProfile: AetherProfile = profile
    private val active = AtomicBoolean(false)
    private val established = AtomicBoolean(false)
    @Volatile private var process: Process? = null
    @Volatile private var lastError: String? = null
    @Volatile private var generation = 0

    // Session guard for awaitReady, separate from `generation`:
    // generation also bumps on the deliberate US-state restart
    // inside one session, while session only changes on start()
    // and stop(). Without it, an awaitReady thread from a previous
    // start() on this same instance survives on active=true and
    // can probe, restart, or fail the new session's process.
    @Volatile private var session = 0
    @Volatile private var learnedEndpoint: String? = null
    private val exitRejectedCount = AtomicInteger(0)
    private val pinMismatchCount = AtomicInteger(0)
    private val bootstrapRefusedCount = AtomicInteger(0)
    private val registrationTimeoutCount = AtomicInteger(0)
    private val steeringDeadFired = AtomicBoolean(false)

    val isRunning: Boolean get() = active.get() && process?.isAlive == true

    @Synchronized
    fun start(): Boolean {
        if (active.get()) stop()
        val mySession = ++session
        val binary = File(context.applicationInfo.nativeLibraryDir, "libaether.so")
        if (!binary.exists()) {
            onStopped("Aether core is missing from this build")
            return false
        }
        restoreQuarantinedIdentity()
        active.set(true)
        established.set(false)
        return try {
            launch(binary)
            Thread({ awaitReady(binary, mySession) }, "aether-probe").apply { isDaemon = true }.start()
            true
        } catch (e: Exception) {
            active.set(false)
            Log.e(TAG, "start failed", e)
            onStopped(e.message ?: "Aether failed to start")
            false
        }
    }

    private fun launch(binary: File) {
        learnedEndpoint = null
        exitRejectedCount.set(0)
        pinMismatchCount.set(0)
        bootstrapRefusedCount.set(0)
        registrationTimeoutCount.set(0)
        val workDir = EphemeralMode.workDir(context, workDirName)
        val pb = ProcessBuilder(binary.absolutePath)
            .directory(workDir)
            .redirectErrorStream(true)
        // Inherited AETHER_* must never steer the core: only the
        // environment built below from the profile may set them.
        pb.environment().keys.removeAll { it.startsWith("AETHER_") }
        pb.environment().putAll(
            RustBrain.aetherEnvironment(
                effectiveProfile, workDir, socksPort, httpPort, upstreamSocksPort, handshakeSocksPort,
            ) ?: environment(workDir),
        )
        // 3.4.1 overlay: fragment + GREASE sigalgs must apply even
        // if the prebuilt native brain predates the Rust change.
        pb.environment().putAll(
            environment(workDir).filterKeys {
                it.startsWith("AETHER_MASQUE_H2_FRAGMENT") ||
                    it == "AETHER_ENABLE_GREASE_SIGALGS" ||
                    it == "AETHER_ENABLE_ECH_GREASE"
            },
        )
        // 3.4.2 P1: pinning enforced unconditionally, even if a
        // prebuilt native brain omits the key. Log below is truthful.
        pb.environment()["AETHER_TLS_VERIFY"] = "1"
        // 3.4.44: profile logLevel=warn hid every scan/registration
        // line, so an 85s cellular hang had zero core output in the
        // device log. Info lines are sanitized by LogBus.clean in
        // AppLog before in-app log/logcat. Protocol untouched.
        pb.environment()["AETHER_LOG_LEVEL"] = "info"
        // 3.4.5: sanitize inherited env; enable Chrome-like TLS
        // knobs the core itself documents (brotli cert compression,
        // ALPS new codepoint, server padding 6000).
        // 3.4.6: trust anchors default to none in the core help,
        // which means OMIT the variable. Setting it to the literal
        // "none" makes the core parse it as a dotted trust-anchor
        // ID and exit at startup (device log, 3.4.5). Remove any
        // inherited value instead; never set an unverified ID.
        pb.environment().remove("AETHER_INSECURE")
        pb.environment()["AETHER_TLS_CERT_COMPRESSION"] = "brotli"
        pb.environment()["AETHER_TLS_ALPS"] = "new"
        pb.environment()["AETHER_TLS_SERVER_PADDING"] = "6000"
        pb.environment().remove("AETHER_TLS_TRUST_ANCHORS")
        // 3.4.23: local SOCKS requires the per-session token; the
        // core refuses to start without it. The HTTP proxy listener
        // has no internal consumer, so it is not opened at all.
        val localAuth = localAuthOverride ?: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.requireCurrent()
        pb.environment()["AETHER_LOCAL_PROXY_USER"] = localAuth.user
        pb.environment()["AETHER_LOCAL_PROXY_PASS"] = localAuth.pass
        pb.environment().remove("AETHER_HTTP_PROXY")
        if (pb.environment().containsKey("AETHER_HANDSHAKE_VIA") && handshakeSocksPort != null) {
            pb.environment()["AETHER_HANDSHAKE_VIA"] =
                dev.cluvex.zedsecure.domain.config.LocalProxyAuth.socksUrl(handshakeSocksPort)
        }
        if (pb.environment().containsKey("AETHER_UPSTREAM") && upstreamSocksPort != null) {
            pb.environment()["AETHER_UPSTREAM"] =
                dev.cluvex.zedsecure.domain.config.LocalProxyAuth.socksUrl(upstreamSocksPort)
        }
        // 3.4.17: explicit exit in a NAT64 country (US/NL/GB/FI)
        // uses the core's own gool+nat64 method
        // (`aether --gool --nat64 US`, core help v2.5.0) with no
        // helper tunnel. Enforced here so a prebuilt native brain
        // that predates it cannot silently drop the exit method
        // and fall back to a direct MASQUE exit in IR.
        val nat64Country = AetherProfile.goolNat64Country(effectiveProfile)
            ?.takeIf { upstreamSocksPort == null && handshakeSocksPort == null }
        if (nat64Country != null) {
            pb.environment()["AETHER_PROTOCOL"] = AetherProfile.PROTOCOL_GOOL
            pb.environment()["AETHER_NAT64"] = nat64Country
            pb.environment()["AETHER_EXIT_LOC"] = nat64Country
            pb.environment().remove("AETHER_HANDSHAKE_VIA")
            pb.environment().remove("AETHER_WIW_PEERS")
            pb.environment().remove("AETHER_WIW_OUTER_PEER")
            pb.environment().remove("AETHER_WIW_INNER_PEER")
            pb.environment().remove("AETHER_PEER")
            Log.i(TAG, "aether exit $nat64Country: gool+nat64 native, no helper")
        }
        // Safe source record: pinning is enforced here, whatever a
        // stored profile says, so a future "disabled" line in the
        // core log can only mean the core itself downgraded.
        Log.i(TAG, "AETHER_TLS_VERIFY=1 (enforced; profile tlsVerify=${profile.tlsVerify} ignored)")
        val proc = pb.start()
        process = proc
        val gen = ++generation
        Thread({ pumpLogs(proc, gen) }, "aether-log").apply { isDaemon = true }.start()
    }

    private fun environment(workDir: File): Map<String, String> {
        val profile = effectiveProfile
        val nat64Country = AetherProfile.goolNat64Country(profile)
            ?.takeIf { upstreamSocksPort == null && handshakeSocksPort == null }
        val env = mutableMapOf(
            "AETHER_CONFIG" to File(workDir, "aether.toml").absolutePath,
            "AETHER_WG_CONFIG" to File(workDir, "aether-wg.toml").absolutePath,
            "AETHER_MASQUE_CONFIG" to File(workDir, "aether-masque.toml").absolutePath,
            "AETHER_SOCKS" to "127.0.0.1:$socksPort",
            "AETHER_PROTOCOL" to if (nat64Country != null) AetherProfile.PROTOCOL_GOOL else profile.protocol,
            "AETHER_SCAN" to profile.scanMode,
            "AETHER_NOIZE" to profile.noize,
            "AETHER_IP" to profile.ipVersion,
            "AETHER_LOG_LEVEL" to profile.logLevel,
            "AETHER_QUICK_RECONNECT" to if (profile.quickReconnect) "1" else "0",
            "AETHER_PERF_PROFILE" to profile.perfProfile,
            // Same secure defaults as the Rust env builder: pin the
            // MASQUE gateway certificate, and honour the ECH switch.
            "AETHER_TLS_VERIFY" to "1", // pinning is not optional; see RustBrain
        )
        if (profile.ech) {
            env["AETHER_ECH"] = "auto"
            env["AETHER_ECH_DNS"] = "https://cloudflare-dns.com/dns-query@address=1.1.1.1"
        }
        if (profile.transport == AetherProfile.TRANSPORT_H2) {
            env["AETHER_MASQUE_HTTP2"] = "1"
        }
        // Fragment for every transport: WARP API hello always,
        // MASQUE H2 hello when H2. See RustBrain.
        if (true) {
            if (profile.fragment) {
                env["AETHER_MASQUE_H2_FRAGMENT"] = "1"
                // ClientHello fragmentation with per-connection
                // randomized size/delay (uTLS-style desync of DPI
                // state engines). Firefox profile fragments
                // smaller; random picks a profile each launch.
                val rnd = java.security.SecureRandom()
                val firefox = when (profile.utlsProfile) {
                    AetherProfile.UTLS_FIREFOX -> true
                    AetherProfile.UTLS_RANDOM -> rnd.nextBoolean()
                    else -> false
                }
                val lo = if (firefox) 4 else 8
                val hi = if (firefox) 12 else 24
                env["AETHER_MASQUE_H2_FRAGMENT_SIZE"] = "$lo-$hi"
                env["AETHER_MASQUE_H2_FRAGMENT_DELAY"] = "${2 + rnd.nextInt(9)}-${10 + rnd.nextInt(21)}"
            }
        }
        // ECH GREASE: browser-like encrypted-ClientHello noise so
        // the handshake does not stand out when ECH is off.
        env["AETHER_ENABLE_ECH_GREASE"] = "1"
        env["AETHER_ENABLE_GREASE_SIGALGS"] = "1"
        if (nat64Country != null) env["AETHER_NAT64"] = nat64Country
        if (nat64Country == null && profile.endpoint.isNotBlank()) env["AETHER_PEER"] = profile.endpoint.trim()
        if (nat64Country == null && profile.protocol == AetherProfile.PROTOCOL_GOOL) {
            if (profile.wiwOuterPeer.isNotBlank()) env["AETHER_WIW_OUTER_PEER"] = profile.wiwOuterPeer.trim()
            if (profile.wiwInnerPeer.isNotBlank()) env["AETHER_WIW_INNER_PEER"] = profile.wiwInnerPeer.trim()
            if (profile.wiwOuterPeer.isBlank() && profile.wiwInnerPeer.isBlank()) {
                env["AETHER_WIW_PEERS"] = "auto"
            }
        }
        if (profile.routeBlock.isNotBlank()) env["AETHER_ROUTE_BLOCK"] = profile.routeBlock.trim()
        if (profile.routeDirect.isNotBlank()) env["AETHER_ROUTE_DIRECT"] = profile.routeDirect.trim()
        if (profile.team.isNotBlank()) {
            env["AETHER_TEAM"] = profile.team.trim()
            if (profile.accessToken.isNotBlank()) env["AETHER_ACCESS_TOKEN"] = profile.accessToken.trim()
            if (profile.accessClientId.isNotBlank()) env["AETHER_ACCESS_CLIENT_ID"] = profile.accessClientId.trim()
            if (profile.accessClientSecret.isNotBlank()) {
                env["AETHER_ACCESS_CLIENT_SECRET"] = profile.accessClientSecret.trim()
            }
            if (profile.gatewayProxy) env["AETHER_GATEWAY"] = "1"
        }
        val exitCountry = profile.exitCountry.trim().uppercase()
            .takeIf { it == AetherProfile.EXIT_ANY_NOT_IR || (it.length == 2 && it.all { c -> c.isLetter() }) }
        exitCountry?.let { env["AETHER_EXIT_LOC"] = it }
        val handshake = handshakeSocksPort?.takeIf {
            nat64Country == null && exitCountry != null &&
                AetherProfile.handshakeSteerable(profile.protocol, profile.transport)
        }
        if (handshake != null) {
            // The core rejects handshake-via combined with an upstream.
            env["AETHER_HANDSHAKE_VIA"] =
                dev.cluvex.zedsecure.domain.config.LocalProxyAuth.socksUrl(handshake)
        } else {
            upstreamSocksPort?.let {
                env["AETHER_UPSTREAM"] =
                    dev.cluvex.zedsecure.domain.config.LocalProxyAuth.socksUrl(it)
            }
        }
        return env
    }

    private fun pumpLogs(proc: Process, gen: Int) {
        runCatching {
            proc.inputStream.bufferedReader().forEachLine { line ->
                Log.i(TAG, line)
                if (line.contains("error", ignoreCase = true)) lastError = line
                // 3.4.8/3.4.9: terminal signals (exit rejected by
                // policy / gateway key matching no TLS pin /
                // bootstrap refused by the steering helper) mean
                // the core will reconnect forever inside a
                // minutes-long probe budget. Fail fast so the
                // fail-closed auto-fallback runs; pinning and exit
                // policy are never weakened to make this connect.
                // A direct relaunch (verifyExitLoc) cannot change
                // its exit country between retries, so its first
                // rejection is already terminal (3.4.8 device log:
                // one rejection, then the session sat there).
                if (gen == generation && !established.get()) {
                    val kind = AetherFailureSignal.classify(line)
                    // Counts before this line, for the Rust
                    // fail-fast decision below (counts only; the
                    // raw log line never crosses the wire).
                    val exitRejectedBefore = exitRejectedCount.get()
                    val pinMismatchBefore = pinMismatchCount.get()
                    val bootstrapRefusedBefore = bootstrapRefusedCount.get()
                    val count = when (kind) {
                        AetherFailureSignal.Kind.EXIT_REJECTED ->
                            exitRejectedCount.incrementAndGet()
                        AetherFailureSignal.Kind.PIN_MISMATCH ->
                            pinMismatchCount.incrementAndGet()
                        AetherFailureSignal.Kind.BOOTSTRAP_REFUSED ->
                            bootstrapRefusedCount.incrementAndGet()
                        AetherFailureSignal.Kind.REGISTRATION_TIMEOUT ->
                            registrationTimeoutCount.incrementAndGet()
                        null -> 0
                    }
                    // 3.4.49: only a single explicit NAT64
                    // country (US/NL/GB/FI, no race token, no
                    // helper/upstream) gets the core's full
                    // registration retries; "!IR" race cores
                    // keep the fast two-timeout exit.
                    val singleNat64Country = localAuthOverride == null &&
                        upstreamSocksPort == null && handshakeSocksPort == null &&
                        AetherProfile.goolNat64Country(profile) != null
                    val kotlinThreshold = kind?.let {
                        AetherFailureSignal.threshold(
                            it, verifyExitLoc, singleNat64Country,
                        )
                    }
                    val kotlinTerminal = kind != null &&
                        kotlinThreshold != null && count >= kotlinThreshold
                    // Rust-first (ops extra12b_aether_failure and
                    // m15o_fail_fast): only the canonical phrase
                    // for a Rust-known kind crosses, never the
                    // raw log line; REGISTRATION_TIMEOUT is
                    // absent from both Rust ops and neither is
                    // called for it (Kotlin threshold alone,
                    // incl. the single-NAT64 99). Each Rust
                    // decision is consumed only on exact
                    // equality with Kotlin; null/malformed/
                    // mismatched wire falls back to Kotlin.
                    // Terminal is AND of the Kotlin decision and
                    // any validated Rust decision, so Rust can
                    // never fail this core earlier than Kotlin.
                    val phrase = kind?.let {
                        AetherFailureSignal.canonicalPhrase(it)
                    }
                    val extraTerminal = if (kind != null && phrase != null) {
                        AetherFailureSignal.rustExtraTerminal(
                            kind, count, verifyExitLoc,
                        )
                    } else {
                        null
                    }
                    val kotlinAction = when {
                        kind == null -> "ignore"
                        !kotlinTerminal -> "count_and_wait"
                        kind == AetherFailureSignal.Kind.BOOTSTRAP_REFUSED &&
                            handshakeSocksPort != null &&
                            onSteeringDead != null ->
                            if (steeringDeadFired.get()) {
                                "ignore_already_fired"
                            } else {
                                "steering_dead"
                            }
                        else -> "fail"
                    }
                    val rustAction = if (kind != null && phrase != null) {
                        rustFields(
                            "m15o_fail_fast",
                            buildString {
                                appendLine("line=$phrase")
                                appendLine("generationCurrent=1")
                                appendLine("established=0")
                                appendLine(
                                    "verifyExitLoc=" +
                                        if (verifyExitLoc) 1 else 0,
                                )
                                appendLine(
                                    "exitRejectedCount=$exitRejectedBefore",
                                )
                                appendLine(
                                    "pinMismatchCount=$pinMismatchBefore",
                                )
                                appendLine(
                                    "bootstrapRefusedCount=" +
                                        bootstrapRefusedBefore,
                                )
                                appendLine(
                                    "handshakePresent=" +
                                        if (handshakeSocksPort != null) {
                                            1
                                        } else {
                                            0
                                        },
                                )
                                appendLine(
                                    "steeringDeadCallbackPresent=" +
                                        if (onSteeringDead != null) 1 else 0,
                                )
                                appendLine(
                                    "steeringDeadAlreadyFired=" +
                                        if (steeringDeadFired.get()) {
                                            1
                                        } else {
                                            0
                                        },
                                )
                            },
                        )?.takeIf { fields ->
                            fields.keys == setOf(
                                "kind", "count", "threshold",
                                "action", "message",
                            ) &&
                                fields["kind"] == kind.name &&
                                fields["count"]?.toIntOrNull() == count &&
                                fields["threshold"]?.toIntOrNull() ==
                                kotlinThreshold &&
                                fields["action"] == kotlinAction &&
                                fields["message"] == if (kotlinTerminal) {
                                    AetherFailureSignal.message(kind)
                                } else {
                                    ""
                                }
                        }?.get("action")
                    } else {
                        null
                    }
                    val terminal = kotlinTerminal &&
                        (extraTerminal ?: true) &&
                        (rustAction == null || rustAction == kotlinAction)
                    if (kind != null && terminal) {
                        when (rustAction ?: kotlinAction) {
                            "steering_dead" -> {
                                if (steeringDeadFired.compareAndSet(
                                        false, true,
                                    )
                                ) {
                                    Log.w(
                                        TAG,
                                        AetherFailureSignal.message(kind),
                                    )
                                    onSteeringDead?.invoke()
                                }
                            }
                            "ignore_already_fired" -> Unit
                            else -> fail(AetherFailureSignal.message(kind))
                        }
                        return@forEachLine
                    }
                }
                if (onQuality != null && learnedEndpoint == null) {
                    learnedEndpoint = parseEndpoint(line)
                }
            }
        }
        // A deliberate restart for the US-state preference bumps the
        // generation first, so the old process exits silently.
        if (gen == generation && active.compareAndSet(true, false)) {
            if (!established.get()) onStopped(lastError ?: "Aether exited before connecting")
            else onStopped(lastError)
        }
    }

    /**
     * Endpoint scanning can take minutes; only report established after
     * a real request passes through the SOCKS proxy, like Oblivion.
     * With a US-state preference the Cloudflare colo of the finished
     * tunnel is checked as well. 3.4.18: a state is a preference,
     * never a reason to kill a proven US exit (device log: ORD
     * twice, killed both times hunting Atlanta, ended offline).
     * One bounded retry for the wanted state, then a healthy US
     * exit in another state is accepted and reported as-is; a
     * non-US exit is always rejected fail-closed. See
     * UsStateExitPolicy.
     */
    private fun awaitReady(binary: File, mySession: Int) {
        val budget = AetherProfile.probeBudgetMs(profile.scanMode)
        val kotlinState = profile.usState.trim().uppercase()
            .takeIf { profile.exitCountry.trim().uppercase() == "US" && UsStates.byCode(it) != null }
        // Rust-first (3.4.56, op aether_readiness_plan): exit
        // country and US-state code (policy, not secrets) plus
        // trace-probe flags/counts only. State, maxAttempts and
        // the verify timeout below are used only on exact
        // equality with Kotlin; the trace re-probe decision in
        // the loop is AND (Rust can only stop re-probing, which
        // fails closed, never extend it); null/malformed wire
        // falls back to the Kotlin plan unchanged.
        val readinessPlan = aetherReadinessPlan(
            traceLocUnreadable = false,
            traceProbeTries = 1,
            traceElapsedMs = 0L,
            mySession = mySession,
            processAlive = process?.isAlive == true,
        )
        val state = readinessPlan?.state
            ?.takeIf { it == kotlinState }
            ?: kotlinState
        // 3.4.20: single attempt like 3.4.17; a healthy US exit in
        // another state is accepted at once, never restarted hunting
        // the wanted state (restart loop rebuilt the bridge).
        val maxAttempts = readinessPlan?.maxAttempts
            ?.takeIf { it == 1 } ?: 1
        val verifyTimeoutMs = readinessPlan?.verifyTimeoutMs
            ?.takeIf { it == 8_000 } ?: 8_000
        var attempt = 1
        var otherUsSeen = 0
        var dataRetries = 0
        // 3.4.42: protocol/profile untouched; empty config gets
        // the honest data-plane gate below (rollback green-dead
        // proven on device). Exit policy (!IR/country) still
        // verifies loc fail-closed.
        while (active.get() && mySession == session && attempt <= maxAttempts) {
            val proc = process ?: return
            val deadline = System.currentTimeMillis() + budget
            var restartForState = false
            var restartForData = false
            val scanStart = System.currentTimeMillis()
            var lastProgressLog = 0L
            while (active.get() && mySession == session && proc.isAlive &&
                System.currentTimeMillis() < deadline
            ) {
                // 3.4.50: empty/any-country log proved MASQUE
                // validated + IR exit + SOCKS listening, yet
                // verify() (HEAD+DNS+UID bytes) never passed.
                // TLS trace with bytes>0 is stronger data proof
                // for the empty profile only; country paths
                // keep verify()+loc fail-closed unchanged.
                val emptyPolicy = profile.exitCountry.isBlank() && !verifyExitLoc
                val ready = TunnelReadiness.verify(socksPort, timeoutMs = verifyTimeoutMs, quiet = true, credentials = localAuthOverride) ||
                    (emptyPolicy && TunnelReadiness.exitTrace(socksPort, timeoutMs = verifyTimeoutMs, credentials = localAuthOverride)
                        ?.let { it.bytes > 0 } == true)
                if (ready) {
                    // A newer start() owns the tunnel now; this
                    // thread must not establish or fail it.
                    if (mySession != session) return
                    if (state == null) {
                        val policy = profile.exitCountry.trim()
                        // 3.4.42: rollback proved green-dead (HEAD ok,
                        // trace socks-connect bytes=0, no user data).
                        // Protocol/profile untouched (ماهان's order);
                        // honest gate for the empty unlocked profile
                        // only, before bridge/Connected, holding TUN
                        // up: TLS trace + bytes>0, with split-stage
                        // diagnostics (listener/token/process vs
                        // CONNECT target/IP vs name/DNS).
                        val emptyUnlocked = policy.isEmpty() && !verifyExitLoc &&
                            upstreamSocksPort == null && handshakeSocksPort == null &&
                            profile.protocol == AetherProfile.PROTOCOL_MASQUE &&
                            profile.transport == AetherProfile.TRANSPORT_H3 &&
                            !profile.protocolExplicit && profile.endpoint.isBlank() &&
                            profile.team.isBlank() && workDirName == "aether"
                        if (emptyUnlocked && !dataPlaneProven(proc, mySession)) {
                            if (mySession != session || !active.get()) return
                            // 3.4.43: diff vs working 3.4.27 proved
                            // core binary/env/profile identical; the
                            // remaining variables are stored identity/
                            // endpoint state and network. Quarantine
                            // the MASQUE identity and relaunch with a
                            // fresh scan, bounded, TUN held by service.
                            if (dataRetries < MAX_DATA_RETRIES) {
                                dataRetries++
                                Log.w(TAG, "data-plane dead; same-identity fresh-scan relaunch $dataRetries/$MAX_DATA_RETRIES")
                                generation++
                                stopProcess()
                                if (!active.get() || mySession != session) return
                                runCatching { launch(binary) }.onFailure {
                                    if (mySession == session) fail(it.message ?: "Aether failed to restart")
                                    return
                                }
                                restartForData = true
                                break
                            }
                            fail(
                                "Aether tunnel up but data does not pass " +
                                    "(TLS trace unreadable); holding fail-closed, " +
                                    "not connecting green-dead",
                            )
                            return
                        }
                        if ((verifyExitLoc || policy.isNotEmpty()) && !exitLocOk()) {
                            fail(
                                "Aether exit country check failed; " +
                                    "not connecting with an unverified exit",
                            )
                            return
                        }
                        markEstablished()
                        return
                    }
                    // loc+colo together: a closed probe is not a
                    // state miss and a non-US exit is not a probe
                    // failure (3.4.18). Re-probe the same tunnel a
                    // bounded number of times before deciding;
                    // the first device attempt died on exactly
                    // this closed probe.
                    // Traffic stays held (holding TUN/kill switch)
                    // and Connected is not announced until this
                    // loc decision passes; probe retries never
                    // pass user traffic on an unverified exit.
                    val traceStart = System.currentTimeMillis()
                    val traceDeadline = traceStart + TRACE_PROBE_CAP_MS
                    var trace = TunnelReadiness.exitTrace(socksPort, credentials = localAuthOverride)
                    var probeTries = 1
                    // Rust-first (3.4.56, op aether_readiness_plan):
                    // re-probe is AND of the Kotlin bounds below
                    // and the Rust decision; null/malformed Rust
                    // wire falls back to the Kotlin bounds alone.
                    // Rust can therefore only shorten re-probing
                    // (then the state decision fails closed),
                    // never extend it past MAX_TRACE_PROBES/cap.
                    while (trace?.loc == null && probeTries < MAX_TRACE_PROBES &&
                        System.currentTimeMillis() < traceDeadline &&
                        active.get() && mySession == session && proc.isAlive &&
                        (aetherReadinessPlan(
                            traceLocUnreadable = true,
                            traceProbeTries = probeTries,
                            traceElapsedMs =
                                System.currentTimeMillis() - traceStart,
                            mySession = mySession,
                            processAlive = proc.isAlive,
                        )?.traceReprobe ?: true)
                    ) {
                        Log.i(
                            TAG,
                            "exit trace probe closed (try $probeTries/$MAX_TRACE_PROBES); " +
                                "re-probing same tunnel, not restarting",
                        )
                        Thread.sleep(2_000)
                        trace = TunnelReadiness.exitTrace(socksPort, credentials = localAuthOverride)
                        probeTries++
                    }
                    if (mySession != session) return
                    val wanted = UsStates.byCode(state)
                    Log.i(
                        TAG,
                        "exit loc ${trace?.loc ?: "?"} colo ${trace?.colo ?: "?"} " +
                            "(want ${wanted?.name} ($state), try $attempt/$maxAttempts)",
                    )
                    val kotlinDecision = UsStateExitPolicy.decide(
                        state, trace?.loc, trace?.colo, attempt, otherUsSeen,
                        maxAttempts = maxAttempts,
                        strict = profile.usStateStrict,
                    )
                    // Rust-first (op m15o_us_state_preference):
                    // exit country/state policy and the proven
                    // loc/colo only. exitLocOk rides as 0, not
                    // an observation: the real exitLocOk() gate
                    // below still runs on ACCEPT exactly as
                    // before, so Rust can never accept past an
                    // unverified exit. The Rust decision drives
                    // the branch only on exact equality with
                    // Kotlin (decision, action for that neutral
                    // gate input, labels, constants); null/
                    // malformed/mismatched wire falls back to
                    // the Kotlin decision unchanged.
                    val rustDecision = rustFields(
                        "m15o_us_state_preference",
                        buildString {
                            appendLine(
                                "exitCountry=" +
                                    profile.exitCountry.trim().uppercase(),
                            )
                            appendLine("usState=$state")
                            appendLine(
                                "usStateStrict=" +
                                    if (profile.usStateStrict) 1 else 0,
                            )
                            appendLine("loc=${trace?.loc.orEmpty()}")
                            appendLine("colo=${trace?.colo.orEmpty()}")
                            appendLine("attempt=$attempt")
                            appendLine("otherUsSeen=$otherUsSeen")
                            appendLine("traceProbes=$probeTries")
                            appendLine(
                                "traceElapsedMs=" +
                                    (System.currentTimeMillis() - traceStart),
                            )
                            appendLine(
                                "verifyExitLoc=" +
                                    if (verifyExitLoc) 1 else 0,
                            )
                            appendLine("exitLocOk=0")
                        },
                    )?.takeIf { fields ->
                        val expectedAction = when (kotlinDecision) {
                            UsStateExitPolicy.Decision.ACCEPT_MATCH,
                            UsStateExitPolicy.Decision.ACCEPT_OTHER_US ->
                                if (verifyExitLoc) {
                                    "FAIL_UNVERIFIED_EXIT"
                                } else {
                                    "ACCEPT"
                                }
                            UsStateExitPolicy.Decision.RETRY_STATE ->
                                "RESTART_FOR_STATE"
                            UsStateExitPolicy.Decision.PROBE_AGAIN ->
                                if (attempt < maxAttempts) {
                                    "RESTART_FOR_STATE"
                                } else {
                                    "FAIL_UNVERIFIED_EXIT"
                                }
                            UsStateExitPolicy.Decision.REJECT_NON_US ->
                                "REJECT_NON_US"
                            UsStateExitPolicy.Decision.REJECT_STATE_STRICT ->
                                "REJECT_STATE_STRICT"
                        }
                        val expectedReprobe =
                            trace?.loc.isNullOrEmpty() &&
                                probeTries < MAX_TRACE_PROBES &&
                                System.currentTimeMillis() - traceStart <
                                TRACE_PROBE_CAP_MS
                        fields.keys == setOf(
                            "state", "wantedLabel", "decision",
                            "action", "maxAttempts", "maxTraceProbes",
                            "traceProbeCapMs", "reprobeSameTunnel",
                            "actualLabel", "wantedReached",
                        ) &&
                            fields["state"] == state &&
                            fields["wantedLabel"] == (wanted?.name ?: "") &&
                            fields["decision"] == kotlinDecision.name &&
                            fields["action"] == expectedAction &&
                            fields["maxAttempts"] == maxAttempts.toString() &&
                            fields["maxTraceProbes"] ==
                            MAX_TRACE_PROBES.toString() &&
                            fields["traceProbeCapMs"] ==
                            TRACE_PROBE_CAP_MS.toString() &&
                            fields["reprobeSameTunnel"] ==
                            (if (expectedReprobe) "1" else "0") &&
                            fields["actualLabel"] ==
                            UsStates.coloLabel(trace?.colo) &&
                            fields["wantedReached"] == if (
                                UsStates.coloInState(state, trace?.colo)
                            ) {
                                "1"
                            } else {
                                "0"
                            }
                    }?.get("decision")?.let { name ->
                        UsStateExitPolicy.Decision.entries
                            .firstOrNull { it.name == name }
                    }
                    when (rustDecision ?: kotlinDecision) {
                        UsStateExitPolicy.Decision.ACCEPT_MATCH,
                        UsStateExitPolicy.Decision.ACCEPT_OTHER_US -> {
                            // Connected stays tied to the proven US
                            // exit; another US state is reported
                            // as-is, never dressed as the wanted one.
                            if (verifyExitLoc && !exitLocOk()) {
                                fail(
                                    "Aether exit country check failed; " +
                                        "not connecting with an unverified exit",
                                )
                                return
                            }
                            val actual = UsStates.coloLabel(trace?.colo)
                            if (UsStates.coloInState(state, trace?.colo)) {
                                Log.i(TAG, "exit US accepted: $actual (wanted state reached)")
                            } else {
                                Log.i(
                                    TAG,
                                    "exit US accepted: $actual; wanted " +
                                        "${wanted?.name} ($state) not reached, " +
                                        "state is best-effort, keeping healthy US connection",
                                )
                            }
                            markEstablished()
                            return
                        }
                        UsStateExitPolicy.Decision.REJECT_NON_US -> {
                            fail(
                                "Aether exit is ${trace?.loc}, not US; " +
                                    "not connecting with a non-US exit",
                            )
                            return
                        }
                        UsStateExitPolicy.Decision.REJECT_STATE_STRICT -> {
                            fail(
                                "US state ${wanted?.name} ($state) not reached; " +
                                    "actual exit ${UsStates.coloLabel(trace?.colo)}; " +
                                    "strict state is on, not connecting to another state",
                            )
                            return
                        }
                        UsStateExitPolicy.Decision.RETRY_STATE -> {
                            otherUsSeen++
                            restartForState = true
                        }
                        UsStateExitPolicy.Decision.PROBE_AGAIN -> {
                            // Trace still unreadable after bounded
                            // re-probes: never establish unverified,
                            // never kill a maybe-healthy tunnel for
                            // a state preference either. One bounded
                            // restart, then fail closed.
                            if (attempt < maxAttempts) {
                                restartForState = true
                            } else {
                                fail(
                                    "Aether exit could not be verified; " +
                                        "not connecting with an unverified exit",
                                )
                                return
                            }
                        }
                    }
                    break
                }
                val elapsed = System.currentTimeMillis() - scanStart
                if (elapsed - lastProgressLog >= 10_000) {
                    lastProgressLog = elapsed
                    Log.i(TAG, "scan/registration waiting elapsedSec=${elapsed / 1000} budgetSec=${budget / 1000} processAlive=${proc.isAlive} generation=$generation")
                }
                Thread.sleep(1_000)
            }
            if (restartForData) continue
            if (!restartForState) break
            if (mySession != session) return
            if (restartForState) attempt++
            Log.i(TAG, "restarting Aether for US state $state (try $attempt/$maxAttempts)")
            Thread.sleep(1_000) // bounded backoff between state retries
            generation++
            stopProcess()
            if (!active.get() || mySession != session) return
            runCatching { launch(binary) }.onFailure {
                if (mySession == session) fail(it.message ?: "Aether failed to restart")
                return
            }
        }
        if (active.get() && mySession == session && !established.get()) {
            // Rust-first (3.4.56, op aether_readiness_plan): the
            // budget-exhausted message is used only on exact
            // equality with Kotlin; otherwise Kotlin's stands.
            val rustMessage = readinessPlan?.budgetExhaustedMessage
                ?.takeIf { it == "Aether could not find a working WARP endpoint" }
            fail(lastError ?: rustMessage
                ?: "Aether could not find a working WARP endpoint")
        }
    }

    private data class ReadinessPlan(
        val state: String?,
        val maxAttempts: Int,
        val verifyTimeoutMs: Int,
        val traceReprobe: Boolean,
        val budgetExhaustedMessage: String,
    )

    /**
     * Rust-first (3.4.56, op aether_readiness_plan) wire.
     * Strict parse: duplicate/missing/extra fields, a state
     * that is not a known US code when it applies, or any
     * constant disagreeing with the Kotlin plan (poll 1s,
     * 3 trace probes, 25s cap, 2s re-probe delay, 1s state
     * restart backoff) is malformed and returns null, so the
     * caller falls back to Kotlin unchanged.
     */
    private fun aetherReadinessPlan(
        traceLocUnreadable: Boolean,
        traceProbeTries: Int,
        traceElapsedMs: Long,
        mySession: Int,
        processAlive: Boolean,
    ): ReadinessPlan? {
        val exitCountry = profile.exitCountry.trim().uppercase()
        val usState = profile.usState.trim().uppercase()
        if (listOf(exitCountry, usState).any { value ->
                value.any { it == '\n' || it == '\r' }
            }
        ) {
            return null
        }
        val out = rustBrainCall(
            "aether_readiness_plan",
            buildString {
                appendLine("exitCountry=$exitCountry")
                appendLine("usState=$usState")
                appendLine(
                    "traceLocUnreadable=${if (traceLocUnreadable) 1 else 0}",
                )
                appendLine("traceProbeTries=$traceProbeTries")
                appendLine("traceElapsedMs=$traceElapsedMs")
                appendLine("active=${if (active.get()) 1 else 0}")
                appendLine(
                    "sessionCurrent=${if (mySession == session) 1 else 0}",
                )
                appendLine("processAlive=${if (processAlive) 1 else 0}")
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
        val stateApplies = fields["stateApplies"]
        val rustState = fields["state"]?.ifEmpty { null }
        val kotlinState = usState.takeIf {
            exitCountry == "US" && UsStates.byCode(it) != null
        }
        if (fields.keys != setOf(
                "stateApplies", "state", "maxAttempts",
                "verifyTimeoutMs", "pollDelayMs", "maxTraceProbes",
                "traceProbeCapMs", "traceReprobe",
                "traceReprobeDelayMs", "stateRestartBackoffMs",
                "budgetExhaustedMessage",
            ) ||
            (stateApplies != "0" && stateApplies != "1") ||
            (stateApplies == "1") != (kotlinState != null) ||
            rustState != kotlinState ||
            fields["pollDelayMs"] != "1000" ||
            fields["maxTraceProbes"] != MAX_TRACE_PROBES.toString() ||
            fields["traceProbeCapMs"] != TRACE_PROBE_CAP_MS.toString() ||
            fields["traceReprobeDelayMs"] != "2000" ||
            fields["stateRestartBackoffMs"] != "1000" ||
            fields["traceReprobe"] !in setOf("0", "1")
        ) {
            return null
        }
        return ReadinessPlan(
            state = rustState,
            maxAttempts = fields["maxAttempts"]?.toIntOrNull() ?: return null,
            verifyTimeoutMs = fields["verifyTimeoutMs"]?.toIntOrNull()
                ?: return null,
            traceReprobe = fields["traceReprobe"] == "1",
            budgetExhaustedMessage = fields["budgetExhaustedMessage"]
                ?: return null,
        )
    }

    private fun dataPlaneProven(proc: Process, mySession: Int): Boolean {
        repeat(2) { i ->
            if (!active.get() || mySession != session) return false
            Log.i(
                TAG,
                "data-plane probe ${i + 1}/2 processAlive=${proc.isAlive} " +
                    "generation=$generation socksPort=$socksPort",
            )
            val trace = TunnelReadiness.exitTrace(socksPort, timeoutMs = 8_000, credentials = localAuthOverride)
            if (trace != null && trace.bytes > 0) {
                Log.i(TAG, "data-plane proven bytes=${trace.bytes} loc=${trace.loc}")
                trace.loc?.let { VpnManager.onExitCountry(it) }
                return true
            }
            // Split the death: IP CONNECT skips core DNS; name
            // CONNECT to the HEAD host retests listener/token/
            // process at this exact moment.
            val ipOk = TunnelReadiness.connectOnly(socksPort, "1.1.1.1", 443, credentials = localAuthOverride)
            val nameOk = TunnelReadiness.connectOnly(socksPort, "cp.cloudflare.com", 80, credentials = localAuthOverride)
            Log.w(
                TAG,
                "data-plane dead: traceBytes=${trace?.bytes ?: 0} " +
                    "connectIp443=$ipOk connectName80=$nameOk " +
                    "processAlive=${proc.isAlive}",
            )
            if (i == 0 && active.get() && mySession == session) Thread.sleep(2_000)
        }
        return false
    }

    /**
     * 3.4.44: 3.4.43 quarantine forced fresh MASQUE registration
     * on cellular and established never came (85s hang, device
     * log). Healthy builds never touched identity. Restore the
     * newest quarantined identity over any partial fresh one.
     */
    private fun restoreQuarantinedIdentity() {
        val dir = EphemeralMode.workDir(context, workDirName)
        for (name in listOf("aether-masque.toml", "aether.toml")) {
            val dead = dir.listFiles { f -> f.name.startsWith("$name.dead-") }
                ?.maxByOrNull { it.lastModified() } ?: continue
            val cur = File(dir, name)
            if (cur.exists()) cur.delete()
            Log.w(TAG, "restore quarantined identity ${dead.name} -> $name renamed=${dead.renameTo(cur)}")
        }
    }

    /**
     * Strict key=value wire parse for the Rust-first decisions
     * below: duplicate/missing/extra fields are malformed
     * (null) and the caller falls back to Kotlin unchanged.
     */
    private fun rustFields(
        op: String,
        input: String,
    ): Map<String, String>? {
        val out = rustBrainCall(op, input) ?: return null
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
        return fields
    }

    private fun exitLocOk(): Boolean {
        val policy = profile.exitCountry.trim().uppercase()
        repeat(3) { i ->
            val loc = TunnelReadiness.exitLoc(socksPort, credentials = localAuthOverride)
            Log.i(TAG, "exit loc ${loc ?: "?"} (policy $policy, unsteered fallback)")
            val kotlinOk = when {
                loc == null -> false
                policy == AetherProfile.EXIT_ANY_NOT_IR -> loc != "IR"
                policy.length == 2 -> loc == policy
                else -> true
            }
            val kotlinAction = when {
                kotlinOk -> "accept"
                loc != null -> "reject"
                i < 2 -> "probe_again"
                else -> "reject"
            }
            // Rust-first (op aether_exit_verify): exit policy
            // and proven loc only (no endpoint/credentials).
            // Accept is AND: a validated Rust non-accept blocks
            // a Kotlin accept fail-closed, and a Rust accept
            // can never override a Kotlin reject/probe-again;
            // null/malformed wire (or a policy the key=value
            // wire cannot carry) falls back to Kotlin.
            val rustAction = if (policy.any { it == '\n' || it == '\r' }) {
                null
            } else {
                rustFields(
                    "aether_exit_verify",
                    "policy=$policy\nloc=${loc.orEmpty()}\nattempt=${i + 1}",
                )?.takeIf { fields ->
                    fields.keys == setOf(
                        "ok", "action", "probeDelayMs", "failMessage",
                    ) &&
                        fields["ok"] in setOf("0", "1") &&
                        fields["action"] in setOf(
                            "accept", "reject", "probe_again",
                        ) &&
                        (fields["action"] == "accept") ==
                        (fields["ok"] == "1") &&
                        fields["probeDelayMs"] == "1000" &&
                        fields["failMessage"] ==
                        "Aether exit country check failed; " +
                        "not connecting with an unverified exit"
                }?.get("action")
            }
            if (kotlinOk) return rustAction == null || rustAction == "accept"
            if (loc != null) return false
            // Re-probe delay is Kotlin's 1s; the Rust
            // probeDelayMs above is validated equal to it
            // before its action is consumed at all.
            if (kotlinAction == "probe_again") Thread.sleep(1_000)
        }
        return false
    }

    private fun markEstablished() {
        if (established.compareAndSet(false, true)) {
            Log.i(TAG, "tunnel established session=$session generation=$generation")
            onEstablished(socksPort)
            learnedEndpoint?.let { ep -> runCatching { onQuality?.invoke(ep, 0.0, 0L) } }
            startQualityProbe()
            reportExitCountry()
        }
    }

    /**
     * 3.4.38 (device screenshots): Iran Aether established but no
     * flag/IP/location -- the geo probe through the front DNS
     * failed and nothing ever told VpnManager the exit country
     * (only Psiphon onRegion did). Read loc from the core tunnel
     * trace (in-tunnel TLS, same probe exitLocOk trusts) with
     * bounded retries and report it; unknown stays unknown, no
     * guessed flag, never a direct query.
     */
    private fun reportExitCountry() {
        val gen = generation
        val mySession = session
        Thread({
            repeat(3) { i ->
                if (!active.get() || gen != generation || mySession != session) return@Thread
                val loc = TunnelReadiness.exitLoc(socksPort, credentials = localAuthOverride)
                if (loc != null) {
                    Log.i(TAG, "exit loc $loc reported from tunnel trace")
                    VpnManager.onExitCountry(loc)
                    return@Thread
                }
                if (i < 2) Thread.sleep(2_000)
            }
        }, "aether-exit-loc").apply { isDaemon = true }.start()
    }

    /**
     * Item 3: after the established report (never delaying it),
     * measure loss/ping through the tunnel in the background:
     * 10 probes, 2s timeout, 200ms spacing, hard overall cap.
     * Failure here never touches connection state. Loss is the
     * failed-probe ratio, not raw packet loss.
     */
    private fun startQualityProbe() {
        val callback = onQuality ?: return
        val endpoint = learnedEndpoint ?: return
        val gen = generation
        val mySession = session
        Thread({
            val rtts = mutableListOf<Long>()
            var failures = 0
            val deadline = System.currentTimeMillis() + QUALITY_CAP_MS
            repeat(QUALITY_PROBES) { i ->
                if (!active.get() || gen != generation || mySession != session) return@Thread
                if (System.currentTimeMillis() > deadline) return@Thread
                val t0 = System.currentTimeMillis()
                val ok = TunnelReadiness.verify(socksPort, timeoutMs = 2_000, quiet = true, credentials = localAuthOverride)
                if (ok) rtts += System.currentTimeMillis() - t0 else failures++
                if (i < QUALITY_PROBES - 1) Thread.sleep(200)
            }
            // Rust-first (3.4.56, op aether_quality_summary):
            // RTT numbers and the failure count only; the
            // endpoint and credentials never cross the wire.
            // Report/loss/median are used only on exact
            // equality with Kotlin (including no report when
            // every probe failed); null/malformed/disagreeing
            // wire falls back to the Kotlin summary unchanged.
            val kotlinMedian = rtts.sorted().getOrNull(rtts.size / 2)
            val kotlinLoss = failures.toDouble() / QUALITY_PROBES
            val rustQuality = rustBrainCall(
                "aether_quality_summary",
                "rttsMs=${rtts.joinToString(",")}\nfailures=$failures",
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
                if (rtts.isEmpty()) {
                    if (fields.keys == setOf("report", "lossRatio", "medianPingMs") &&
                        fields["report"] == "0" &&
                        fields["lossRatio"].isNullOrEmpty() &&
                        fields["medianPingMs"].isNullOrEmpty()
                    ) {
                        false to (kotlinLoss to (kotlinMedian ?: 0L))
                    } else {
                        null
                    }
                } else if (fields.keys == setOf(
                        "report", "lossRatio", "medianPingMs", "probes",
                        "probeTimeoutMs", "probeSpacingMs", "capMs",
                    ) &&
                    fields["report"] == "1" &&
                    fields["lossRatio"]?.toDoubleOrNull() == kotlinLoss &&
                    fields["medianPingMs"]?.toLongOrNull() == kotlinMedian &&
                    fields["probes"] == QUALITY_PROBES.toString() &&
                    fields["probeTimeoutMs"] == "2000" &&
                    fields["probeSpacingMs"] == "200" &&
                    fields["capMs"] == QUALITY_CAP_MS.toString()
                ) {
                    true to (fields.getValue("lossRatio").toDouble() to
                        fields.getValue("medianPingMs").toLong())
                } else {
                    null
                }
            }
            if (rustQuality != null && !rustQuality.first) return@Thread
            if (rtts.isEmpty()) return@Thread
            if (!active.get() || gen != generation || mySession != session) return@Thread
            val median = rustQuality?.second?.second ?: kotlinMedian ?: return@Thread
            val loss = rustQuality?.second?.first ?: kotlinLoss
            runCatching { callback(endpoint, loss, median) }
        }, "aether-quality").apply { isDaemon = true }.start()
    }

    private fun parseEndpoint(line: String): String? {
        val m = ENDPOINT_PATTERNS.firstNotNullOfOrNull { it.find(line) } ?: return null
        val raw = m.groupValues[1].trim().trimEnd('.', ',', ')', ']')
        // Only a validated ip:port (or [ipv6]:port) may be pinned.
        val hostPort = HOST_PORT.matchEntire(raw)
        val kotlin = when {
            hostPort == null -> null
            hostPort.groupValues[3].toInt() !in 1..65535 -> null
            hostPort.groupValues[2].isNotEmpty() &&
                hostPort.groupValues[2].split('.').any { it.toInt() > 255 } -> null
            else -> raw
        }
        // Rust-first (3.4.56, op aether_parse_endpoint): only a
        // core log line already matching an endpoint pattern is
        // sent (other log lines never cross). The Rust endpoint
        // is used only on exact equality with the Kotlin
        // validated endpoint, including both rejecting; null/
        // malformed/disagreeing wire falls back to Kotlin, so
        // only a validated ip:port / [ipv6]:port may be pinned.
        val rust = rustBrainCall("aether_parse_endpoint", "\n\n$line")
            ?.let { out ->
                val fields = mutableMapOf<String, String>()
                for (replyLine in out.split('\n')) {
                    if (replyLine.isEmpty()) continue
                    val i = replyLine.indexOf('=')
                    if (i <= 0 ||
                        fields.put(
                            replyLine.substring(0, i),
                            replyLine.substring(i + 1),
                        ) != null
                    ) {
                        return@let null
                    }
                }
                if (fields.keys != setOf("endpoint")) {
                    null
                } else {
                    fields.getValue("endpoint").ifEmpty { null }
                }
            }
        return if (rust == kotlin && rust != null) rust else kotlin
    }

    /** Zero Trust email code, delivered to the core on stdin. */
    fun submitLine(line: String) {
        runCatching {
            process?.outputStream?.let {
                it.write((line.trim() + "\n").toByteArray())
                it.flush()
            }
        }
    }

    private fun fail(message: String) {
        Log.e(TAG, "disconnect code=AETHER_FAIL session=$session generation=$generation established=${established.get()}")
        if (active.compareAndSet(true, false)) {
            Log.e(TAG, message)
            stopProcess()
            onStopped(message)
        }
    }

    @Synchronized
    fun stop() {
        Log.i(TAG, "disconnect code=AETHER_STOP session=$session generation=$generation established=${established.get()}")
        active.set(false)
        session++
        generation++
        stopProcess()
    }

    private fun stopProcess() {
        val proc = process ?: return
        Log.w(TAG, "stopProcess SIGTERM generation=$generation session=$session established=${established.get()}")
        process = null
        runCatching {
            proc.destroy()
            if (!proc.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) proc.destroyForcibly()
        }
    }

    private companion object {
        const val TAG = "Aether"
        const val MAX_TRACE_PROBES = 3
        const val MAX_DATA_RETRIES = 2
        const val TRACE_PROBE_CAP_MS = 25_000L
        const val QUALITY_PROBES = 10
        const val QUALITY_CAP_MS = 30_000L
        val ENDPOINT_PATTERNS = listOf(
            Regex("selected MASQUE gateway (\\S+)"),
            Regex("using cloudflare edge (\\S+)"),
        )
        val HOST_PORT = Regex("^(?:\\[([0-9a-fA-F:]+)]|(\\d{1,3}(?:\\.\\d{1,3}){3})):(\\d{1,5})$")
    }
}
