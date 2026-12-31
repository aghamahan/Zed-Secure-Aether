package dev.cluvex.zedsecure.core

import android.content.Context
import android.net.VpnService
import dev.cluvex.zedsecure.core.AppLog as Log
import ca.psiphon.PsiphonTunnel
import java.util.concurrent.atomic.AtomicBoolean

class PsiphonController(
    private val service: VpnService,
    private val configJson: String,
    private val onSocksPort: (Int) -> Unit,
    private val onEstablished: () -> Unit,
    private val onStopped: (String?) -> Unit,
    private val onRegion: (String) -> Unit = {},
) {
    private val active = AtomicBoolean(false)
    // FIX: generation guard so callbacks from a previous tunnel
    // instance cannot kill or impersonate a fresh session.
    @Volatile private var generation = 0
    private var tunnel: PsiphonTunnel? = null

    val isRunning: Boolean get() = active.get()

    // 3.4.23: every Psiphon start (main, helper, per-app, chain)
    // gets the per-session token injected here, and the unused
    // HTTP proxy listener is disabled. No token = no start.
    private val securedConfigJson: String by lazy {
        val auth = dev.cluvex.zedsecure.domain.config.LocalProxyAuth.requireCurrent()
        val root = org.json.JSONObject(configJson)
        root.put("LocalProxyUsername", auth.user)
        root.put("LocalProxyPassword", auth.pass)
        root.put("DisableLocalHTTPProxy", true)
        root.remove("LocalHttpProxyPort")
        root.toString()
    }

    private fun hostFor(gen: Int) = object : PsiphonTunnel.HostService {
        override fun getContext(): Context = service
        override fun getPsiphonConfig(): String = securedConfigJson

        override fun bindToDevice(fileDescriptor: Long) {
            if (!service.protect(fileDescriptor.toInt())) {
                throw IllegalStateException("VpnService.protect failed for fd $fileDescriptor")
            }
        }

        override fun onDiagnosticMessage(message: String) {
            Log.i(TAG, message)
        }

        // Rust-first (3.4.56, op psiphon_callback): generation /
        // active flags and the callback name only; the config and
        // its per-session token never cross. A validated Rust
        // action is ANDed with the exact Kotlin generation guard
        // and active CAS below, so a stale callback still cannot
        // impersonate a session. Null/malformed/mismatched wire
        // falls back to those Kotlin guards alone.
        private fun rustAction(callback: String, port: Int = 0, message: String = ""): String? {
            // Only a presence marker crosses for the error text.
            val wireMessage = if (message.isEmpty()) "" else "x"
            val genCurrent = gen == generation
            val wasActive = active.get()
            val expectedAction = when (callback) {
                "listeningSocksProxyPort" -> if (genCurrent) "report_port" else "ignore"
                "connected" -> if (genCurrent) "established" else "ignore"
                "connectedServerRegion" -> if (genCurrent) "report_region" else "ignore"
                "exiting" -> if (genCurrent && wasActive) "stopped_clean" else "ignore"
                else -> if (genCurrent && wasActive) "fail" else "ignore"
            }
            val expectedMessage = when (callback) {
                "socksProxyPortInUse" -> "socks port $port already in use"
                "upstreamProxyError" -> "upstream proxy error: $wireMessage"
                "inproxyMustUpgrade" -> "this build cannot run the selected mode"
                else -> ""
            }
            val expectedNextActive =
                if (expectedAction == "fail" || expectedAction == "stopped_clean") "0"
                else if (wasActive) "1" else "0"
            val out = RustBrain.brainCall(
                "psiphon_callback",
                "callback=$callback\ngeneration=$gen" +
                    "\ncurrentGeneration=$generation" +
                    "\nactive=${if (wasActive) 1 else 0}\nport=$port\nmessage=$wireMessage",
            ) ?: return null
            val fields = mutableMapOf<String, String>()
            for (line in out.split('\n')) {
                val i = line.indexOf('=')
                if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                    return null
                }
            }
            val expected = mapOf(
                "action" to expectedAction,
                "message" to expectedMessage,
                "nextActive" to expectedNextActive,
            )
            return if (fields == expected) fields.getValue("action") else null
        }

        override fun onListeningSocksProxyPort(port: Int) {
            val action = rustAction("listeningSocksProxyPort", port)
            if ((action != null && action != "report_port") || gen != generation) return
            Log.i(TAG, "socks proxy on $port")
            onSocksPort(port)
        }

        override fun onSocksProxyPortInUse(port: Int) {
            val action = rustAction("socksProxyPortInUse", port)
            if (action == null || action == "fail") {
                fail(gen, "socks port $port already in use")
            }
        }
        override fun onConnecting() { Log.i(TAG, "connecting") }
        override fun onConnected() {
            val action = rustAction("connected")
            if ((action != null && action != "established") || gen != generation) return
            Log.i(TAG, "tunnel established")
            onEstablished()
        }
        override fun onConnectedServerRegion(region: String) {
            val action = rustAction("connectedServerRegion")
            if ((action != null && action != "report_region") || gen != generation) return
            Log.i(TAG, "region $region"); onRegion(region)
        }
        override fun onUpstreamProxyError(message: String) {
            val action = rustAction("upstreamProxyError", message = message)
            if (action == null || action == "fail") {
                fail(gen, "upstream proxy error: $message")
            }
        }
        override fun onInproxyMustUpgrade() {
            val action = rustAction("inproxyMustUpgrade")
            if (action == null || action == "fail") {
                fail(gen, "this build cannot run the selected mode")
            }
        }
        override fun onExiting() {
            val action = rustAction("exiting")
            if ((action == null || action == "stopped_clean") &&
                gen == generation && active.compareAndSet(true, false)
            ) onStopped(null)
        }
    }

    @Synchronized
    fun start(): Boolean {
        if (active.get()) stop()
        return try {
            securedConfigJson // fail closed before any listener opens
            val gen = ++generation
            val instance = PsiphonTunnel.newPsiphonTunnel(hostFor(gen))
            tunnel = instance
            instance.setVpnMode(true)
            active.set(true)
            instance.startTunneling("")
            true
        } catch (e: Exception) {
            active.set(false)
            tunnel = null
            Log.e(TAG, "start failed", e)
            onStopped(e.message ?: "psiphon failed to start")
            false
        }
    }

    @Synchronized
    fun stop() {
        generation++
        val instance = tunnel ?: return
        active.set(false)
        tunnel = null
        runCatching { instance.stop() }
    }

    private fun fail(gen: Int, message: String) {
        if (gen == generation && active.compareAndSet(true, false)) {
            Log.e(TAG, message)
            onStopped(message)
        }
    }

    private companion object {
        const val TAG = "Psiphon"
    }
}
