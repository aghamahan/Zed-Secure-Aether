package dev.cluvex.zedsecure.core

import android.content.Context
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.domain.config.AetherProfile
import dev.cluvex.zedsecure.domain.config.LocalPorts
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Runs the Aether core (CluvexStudio/Aether v2.5.0, AGPL-3.0), a Rust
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
    private val onEstablished: (Int) -> Unit,
    private val onStopped: (String?) -> Unit,
) {
    private val active = AtomicBoolean(false)
    private val established = AtomicBoolean(false)
    @Volatile private var process: Process? = null
    @Volatile private var lastError: String? = null

    val isRunning: Boolean get() = active.get() && process?.isAlive == true

    @Synchronized
    fun start(): Boolean {
        if (active.get()) stop()
        val binary = File(context.applicationInfo.nativeLibraryDir, "libaether.so")
        if (!binary.exists()) {
            onStopped("Aether core is missing from this build")
            return false
        }
        val workDir = File(context.filesDir, "aether").apply { mkdirs() }
        return try {
            val pb = ProcessBuilder(binary.absolutePath)
                .directory(workDir)
                .redirectErrorStream(true)
            pb.environment().putAll(
                RustBrain.aetherEnvironment(profile, workDir, socksPort, httpPort, upstreamSocksPort)
                    ?: environment(workDir),
            )
            val proc = pb.start()
            process = proc
            active.set(true)
            established.set(false)
            Thread({ pumpLogs(proc) }, "aether-log").apply { isDaemon = true }.start()
            Thread({ awaitReady(proc) }, "aether-probe").apply { isDaemon = true }.start()
            true
        } catch (e: Exception) {
            active.set(false)
            Log.e(TAG, "start failed", e)
            onStopped(e.message ?: "Aether failed to start")
            false
        }
    }

    private fun environment(workDir: File): Map<String, String> {
        val env = mutableMapOf(
            "AETHER_CONFIG" to File(workDir, "aether.toml").absolutePath,
            "AETHER_WG_CONFIG" to File(workDir, "aether-wg.toml").absolutePath,
            "AETHER_MASQUE_CONFIG" to File(workDir, "aether-masque.toml").absolutePath,
            "AETHER_SOCKS" to "127.0.0.1:$socksPort",
            "AETHER_HTTP_PROXY" to "127.0.0.1:$httpPort",
            "AETHER_PROTOCOL" to profile.protocol,
            "AETHER_SCAN" to profile.scanMode,
            "AETHER_NOIZE" to profile.noize,
            "AETHER_IP" to profile.ipVersion,
            "AETHER_LOG_LEVEL" to profile.logLevel,
            "AETHER_QUICK_RECONNECT" to if (profile.quickReconnect) "1" else "0",
            "AETHER_PERF_PROFILE" to profile.perfProfile,
        )
        if (profile.transport == AetherProfile.TRANSPORT_H2) {
            env["AETHER_MASQUE_HTTP2"] = "1"
            if (profile.fragment) env["AETHER_MASQUE_H2_FRAGMENT"] = "1"
        }
        if (profile.endpoint.isNotBlank()) env["AETHER_PEER"] = profile.endpoint.trim()
        if (profile.protocol == AetherProfile.PROTOCOL_GOOL) {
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
        upstreamSocksPort?.let { env["AETHER_UPSTREAM"] = "socks5://127.0.0.1:$it" }
        return env
    }

    private fun pumpLogs(proc: Process) {
        runCatching {
            proc.inputStream.bufferedReader().forEachLine { line ->
                Log.i(TAG, line)
                if (line.contains("error", ignoreCase = true)) lastError = line
            }
        }
        if (active.compareAndSet(true, false)) {
            if (!established.get()) onStopped(lastError ?: "Aether exited before connecting")
            else onStopped(lastError)
        }
    }

    /**
     * Endpoint scanning can take minutes; only report established after
     * a real request passes through the SOCKS proxy, like Oblivion.
     */
    private fun awaitReady(proc: Process) {
        val budget = AetherProfile.probeBudgetMs(profile.scanMode)
        val deadline = System.currentTimeMillis() + budget
        while (active.get() && proc.isAlive && System.currentTimeMillis() < deadline) {
            if (TunnelReadiness.verify(socksPort, timeoutMs = 8_000)) {
                if (established.compareAndSet(false, true)) {
                    Log.i(TAG, "tunnel established on socks $socksPort")
                    onEstablished(socksPort)
                }
                return
            }
            Thread.sleep(1_000)
        }
        if (active.get() && !established.get()) {
            fail(lastError ?: "Aether could not find a working WARP endpoint")
        }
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
        if (active.compareAndSet(true, false)) {
            Log.e(TAG, message)
            stopProcess()
            onStopped(message)
        }
    }

    @Synchronized
    fun stop() {
        active.set(false)
        stopProcess()
    }

    private fun stopProcess() {
        val proc = process ?: return
        process = null
        runCatching {
            proc.destroy()
            if (!proc.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) proc.destroyForcibly()
        }
    }

    private companion object {
        const val TAG = "Aether"
    }
}
