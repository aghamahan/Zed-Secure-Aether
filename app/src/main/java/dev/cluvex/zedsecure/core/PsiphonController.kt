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

        override fun onListeningSocksProxyPort(port: Int) {
            if (gen != generation) return
            Log.i(TAG, "socks proxy on $port")
            onSocksPort(port)
        }

        override fun onSocksProxyPortInUse(port: Int) = fail(gen, "socks port $port already in use")
        override fun onConnecting() { Log.i(TAG, "connecting") }
        override fun onConnected() {
            if (gen != generation) return
            Log.i(TAG, "tunnel established")
            onEstablished()
        }
        override fun onConnectedServerRegion(region: String) { if (gen != generation) return; Log.i(TAG, "region $region"); onRegion(region) }
        override fun onUpstreamProxyError(message: String) = fail(gen, "upstream proxy error: $message")
        override fun onInproxyMustUpgrade() = fail(gen, "this build cannot run the selected mode")
        override fun onExiting() {
            if (gen == generation && active.compareAndSet(true, false)) onStopped(null)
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
