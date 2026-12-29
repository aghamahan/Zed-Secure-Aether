package dev.cluvex.zedsecure.core

import android.content.Context
import dev.cluvex.zedsecure.core.AppLog as Log
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import java.io.File

object XrayController {
    private val startGeneration = java.util.concurrent.atomic.AtomicInteger(0)
    private const val TAG = "XrayController"

    private var controller: CoreController? = null

    @Volatile
    private var initialized = false

    @Volatile
    private var appContext: Context? = null

    var onCoreShutdown: (() -> Unit)? = null

    @Volatile
    private var stoppingOnPurpose = false

    @Volatile
    var lastError: String? = null
        private set

    /** True once the gojni core has actually been loaded (lazy). */
    val isInitialized: Boolean get() = initialized

    fun runtimeReport(limit: Int = 12): String =
        if (!initialized) "unavailable: core not loaded"
        else runCatching { Libv2ray.runtimeReport(limit.toLong()) }.getOrElse { "unavailable: ${it.message}" }

    fun cryptoAcceleration(): String =
        if (!initialized) ""
        else runCatching { Libv2ray.cryptoAcceleration() }.getOrElse { "" }

    @Synchronized
    fun init(context: Context) {
        appContext = context.applicationContext
        if (initialized) return

        CoreCrashLog.install(context)
        val assets = File(context.filesDir, "assets").apply { mkdirs() }.absolutePath
        Libv2ray.initCoreEnv(assets, "")
        controller = Libv2ray.newCoreController(object : CoreCallbackHandler {
            override fun onEmitStatus(status: Long, message: String?): Long = 0
            override fun startup(): Long = 0
            override fun shutdown(): Long {
                if (!stoppingOnPurpose) onCoreShutdown?.invoke()
                return 0
            }
        })
        initialized = true
    }

    // 3.4.34: no warmUp. The gojni core loads only when an Xray
    // path (or the SOCKS-engine routing front) is actually
    // selected; opening the app or connecting Aether/Geph/Tor
    // alone must not pull Xray into RAM first. init() is called
    // from start(context, ...) / FrontCore.start at that point.
    private fun ready(): CoreController? {
        if (!initialized) appContext?.let { runCatching { init(it) } }
        return controller
    }

    val isRunning: Boolean
        get() = controller?.isRunning ?: false

    /** Lazy entry: loads the core on first real Xray use only. */
    fun start(context: Context, configJson: String): Boolean {
        runCatching { init(context) }
        return start(configJson)
    }

    fun start(configJson: String): Boolean {
        val c = ready() ?: return false
        if (c.isRunning) stopQuietly(c)
        lastError = null
        return try {
            Log.i(TAG, "core start generation=${startGeneration.incrementAndGet()}")
            c.startLoop(configJson, 0)
            c.isRunning
        } catch (e: Exception) {
            Log.e(TAG, "startLoop failed", e)
            lastError = e.message?.takeIf { it.isNotBlank() } ?: e.toString()
            false
        }
    }

    fun stop() {
        controller?.takeIf { runCatching { it.isRunning }.getOrDefault(false) }?.let { stopQuietly(it) }
    }

    @Synchronized
    private fun stopQuietly(c: CoreController) {
        stoppingOnPurpose = true
        try {
            runCatching { c.stopLoop() }.onFailure { Log.e(TAG, "stopLoop failed", it) }
        } finally {
            stoppingOnPurpose = false
        }
    }

    fun readTrafficDelta(): Pair<Long, Long> =
        trafficDeltaOf(runCatching { controller?.queryAllOutboundTrafficStats() }.getOrNull())

    fun trafficDeltaOf(stats: String?): Pair<Long, Long> {
        val byTag = HashMap<String, LongArray>()
        for (entry in stats.orEmpty().split(';')) {
            val parts = entry.split(',')
            if (parts.size != 3) continue
            val value = parts[2].toLongOrNull() ?: continue
            val slot = byTag.getOrPut(parts[0]) { LongArray(2) }
            when (parts[1]) {
                "downlink" -> slot[0] += value
                "uplink" -> slot[1] += value
            }
        }
        return TrafficTags.pick(byTag)
    }

    fun measureDelay(url: String): Long =
        runCatching { ready()?.measureDelay(url) ?: -1L }.getOrDefault(-1L)

    fun measureDelayDetailed(url: String): dev.cluvex.zedsecure.core.CoreProbe.DelayOutcome {
        val c = ready()
            ?: return dev.cluvex.zedsecure.core.CoreProbe.DelayOutcome(-1L, null)
        if (!runCatching { c.isRunning }.getOrDefault(false)) {
            // Probing a core that never started must not look like a
            // dead tunnel; name it so the fault is diagnosable.
            return dev.cluvex.zedsecure.core.CoreProbe.DelayOutcome(
                -1L, "xray core is not running in this session",
            )
        }
        return try {
            dev.cluvex.zedsecure.core.CoreProbe.DelayOutcome(c.measureDelay(url), null)
        } catch (e: Exception) {
            dev.cluvex.zedsecure.core.CoreProbe.DelayOutcome(-1L, e.message)
        }
    }
}
