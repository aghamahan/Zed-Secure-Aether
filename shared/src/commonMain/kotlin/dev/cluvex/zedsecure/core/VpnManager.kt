package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.domain.model.ConnectionState
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlin.concurrent.Volatile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

object VpnManager {
    data class Status(
        val state: ConnectionState = ConnectionState.Idle,
        val durationSeconds: Int = 0,
        val downloadBps: Long = 0,
        val uploadBps: Long = 0,
        val totalDownload: Long = 0,
        val totalUpload: Long = 0,
        val serverName: String? = null,
        val error: String? = null,
        // Non-null while auto-fallback is switching engines:
        // traffic is held by the kill-switch TUN, never direct.
        val fallbackStage: String? = null,

        val sessionId: Int = 0,
        // Exit country reported by the core itself (Psiphon
        // ConnectedServerRegion); flag must not depend on a geo
        // lookup through a weak tunnel. Cleared per session.
        val exitCountry: String? = null,
    )

    private val _status = MutableStateFlow(Status())
    val status: StateFlow<Status> = _status.asStateFlow()

    @Volatile
    var activeSocksPort: Int? = null

    @Volatile
    var deviceVpnProbe: () -> Boolean = { false }

    fun deviceVpnActive(): Boolean = runCatching { deviceVpnProbe() }.getOrDefault(false)

    private val _openPerAppRequests = MutableStateFlow(0)
    val openPerAppRequests: StateFlow<Int> = _openPerAppRequests.asStateFlow()

    fun requestOpenPerApp() {
        _openPerAppRequests.value += 1
    }

    private val _activeKind = MutableStateFlow<String?>(null)
    val activeKind: StateFlow<String?> = _activeKind.asStateFlow()

    fun setActiveKind(kind: String?) {
        _activeKind.value = kind
    }

    const val EXTRA_COMMAND = "zed.command"
    const val EXTRA_CONFIG = "zed.config"

    const val EXTRA_CONFIG_PATH = "zed.config.path"
    const val EXTRA_REMARK = "zed.remark"
    const val EXTRA_SOCKS_PORT = "zed.socksPort"
    const val EXTRA_KIND = "zed.kind"
    const val EXTRA_ENGINE = "zed.engine"

    const val EXTRA_PROXY_ONLY = "zed.proxyOnly"
    const val CMD_START = "start"
    const val CMD_STOP = "stop"

    const val CMD_START_ACTIVE = "start_active"

    const val KIND_XRAY = "xray"
    const val KIND_PSIPHON = "psiphon"
    const val KIND_AETHER = "aether"

    const val KIND_DNS_TUNNEL = "dns_tunnel"

    const val KIND_MASTERDNS = "master_dns"

    const val KIND_TOR = "tor"

    const val KIND_SSH = "ssh"

    const val KIND_SNISPOOF = "sni_spoof"

    const val KIND_OPENCONNECT = "openconnect"

    const val KIND_IKEV2 = "ikev2"

    const val KIND_CROSS_CHAIN = "cross_chain"

    const val KIND_SINGBOX = "sing_box"

    const val KIND_GEPH = "geph"

    // Rust-first (3.4.55, op x20_session_id): the session counter
    // only — no server name or config crosses the wire. Rust
    // increments on starting (wrapping Int.MAX_VALUE back to 1,
    // where Kotlin would overflow) and keeps the id on error/
    // disconnect. Null/malformed wire or an inconsistent reply
    // falls back to the previous Kotlin arithmetic.
    private fun sessionIdFor(event: String, current: Int): Int {
        val kotlinNext = when {
            event != "starting" -> current
            current == Int.MAX_VALUE -> 1
            else -> current + 1
        }
        val rustNext = rustBrainCall(
            "x20_session_id",
            "current=$current\nevent=$event",
        )?.let { out ->
            val fields = out.lineSequence().mapNotNull { line ->
                val i = line.indexOf('=')
                if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
            }.toMap()
            fields["session_id"]?.toIntOrNull()?.takeIf {
                fields["accept_callback"] == "1" && it == kotlinNext
            }
        }
        return rustNext ?: if (event == "starting") current + 1 else current
    }

    // Rust-first (3.4.55, op vpn_status_transition): Rust decides
    // the next Status plus the clear-activeSocksPort/activeKind
    // side effects; Kotlin only applies them, in the original
    // order (clears first, as onStarting/onDisconnected did).
    // Null or malformed wire, and any string the key=value wire
    // cannot carry exactly (newline, surrounding whitespace the
    // Rust parser would trim, or an empty string the wire cannot
    // tell from null), falls back to the Kotlin bodies below,
    // unchanged. Only status fields cross; no config or secret.
    private fun transition(
        event: String,
        extra: List<Pair<String, String>>,
        guardStrings: List<String?>,
        preClear: Boolean,
        fallback: () -> Boolean,
    ): Boolean {
        val current = _status.value
        val wireSafe = (guardStrings + listOf(
            current.serverName, current.error,
            current.fallbackStage, current.exitCountry,
        )).none { it != null && (it.isEmpty() || '\n' in it || '\r' in it || it != it.trim()) } &&
            !(event == "starting" && current.sessionId == Int.MAX_VALUE)
        if (!wireSafe) return fallback()
        if (preClear) {
            activeSocksPort = null
            _activeKind.value = null
        }
        val input = buildString {
            appendLine("event=$event")
            appendLine("state=${current.state.name}")
            appendLine("durationSeconds=${current.durationSeconds}")
            appendLine("downloadBps=${current.downloadBps}")
            appendLine("uploadBps=${current.uploadBps}")
            appendLine("totalDownload=${current.totalDownload}")
            appendLine("totalUpload=${current.totalUpload}")
            appendLine("serverName=${current.serverName.orEmpty()}")
            appendLine("error=${current.error.orEmpty()}")
            appendLine("fallbackStage=${current.fallbackStage.orEmpty()}")
            appendLine("sessionId=${current.sessionId}")
            appendLine("exitCountry=${current.exitCountry.orEmpty()}")
            for ((key, value) in extra) appendLine("$key=$value")
        }
        val out = rustBrainCall("vpn_status_transition", input) ?: return fallback()
        val fields = mutableMapOf<String, String>()
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                return fallback()
            }
        }
        val boolFields = listOf("applied", "clearActiveSocksPort", "clearActiveKind")
        val nextState = ConnectionState.entries
            .firstOrNull { it.name == fields["state"] }
        val duration = fields["durationSeconds"]?.toIntOrNull()
        val downBps = fields["downloadBps"]?.toLongOrNull()
        val upBps = fields["uploadBps"]?.toLongOrNull()
        val totalDown = fields["totalDownload"]?.toLongOrNull()
        val totalUp = fields["totalUpload"]?.toLongOrNull()
        val sessionId = fields["sessionId"]?.toIntOrNull()
        if (fields.keys != setOf(
                "state", "durationSeconds", "downloadBps", "uploadBps",
                "totalDownload", "totalUpload", "serverName", "error",
                "fallbackStage", "sessionId", "exitCountry",
            ) + boolFields ||
            boolFields.any { fields[it] !in setOf("0", "1") } ||
            (fields["clearActiveSocksPort"] == "1") != preClear ||
            (fields["clearActiveKind"] == "1") != preClear ||
            nextState == null || duration == null || downBps == null ||
            upBps == null || totalDown == null || totalUp == null ||
            sessionId == null
        ) {
            return fallback()
        }
        if (fields["applied"] == "1") {
            _status.value = Status(
                state = nextState,
                durationSeconds = duration,
                downloadBps = downBps,
                uploadBps = upBps,
                totalDownload = totalDown,
                totalUpload = totalUp,
                serverName = fields.getValue("serverName").ifEmpty { null },
                error = fields.getValue("error").ifEmpty { null },
                fallbackStage = fields.getValue("fallbackStage").ifEmpty { null },
                sessionId = sessionId,
                exitCountry = fields.getValue("exitCountry").ifEmpty { null },
            )
        }
        return fields["applied"] == "1"
    }

    fun onStarting(remark: String) {
        transition(
            event = "starting",
            extra = listOf("remark" to remark),
            guardStrings = listOf(remark),
            preClear = true,
        ) { onStartingFallback(remark); true }
    }

    private fun onStartingFallback(remark: String) {
        activeSocksPort = null
        // Never let a previous session's kind leak into this one:
        // the health probe routes on it, and a stale kind probes
        // the wrong core. The starter sets the real kind before
        // Connected (desktop leaves it null = unknown).
        _activeKind.value = null
        _status.value = Status(
            state = ConnectionState.Connecting,
            serverName = remark,
            sessionId = sessionIdFor("starting", _status.value.sessionId),
        )
    }

    fun onStopping(): Boolean = transition(
        event = "stopping",
        extra = emptyList(),
        guardStrings = emptyList(),
        preClear = false,
    ) { onStoppingFallback() }

    private fun onStoppingFallback(): Boolean {
        if (_status.value.state == ConnectionState.Idle) return false
        _status.value = _status.value.copy(state = ConnectionState.Disconnecting)
        return true
    }

    fun onExitCountry(country: String?) {
        // Kotlin uppercase() is Unicode (e.g. a ligature can grow
        // into two ASCII letters); the Rust op uppercases ASCII
        // only, so a non-ASCII code keeps the Kotlin body.
        if (country != null && country.any { it.code > 127 }) {
            onExitCountryFallback(country)
            return
        }
        transition(
            event = "exitCountry",
            extra = listOf("country" to country.orEmpty()),
            guardStrings = listOf(country),
            preClear = false,
        ) { onExitCountryFallback(country); true }
    }

    private fun onExitCountryFallback(country: String?) {
        val code = country?.trim()?.uppercase()?.takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } }
        if (code != null && _status.value.exitCountry != code) {
            _status.value = _status.value.copy(exitCountry = code)
        }
    }

    fun onConnected(remark: String?) {
        transition(
            event = "connected",
            extra = listOf(
                "remarkPresent" to if (remark != null) "1" else "0",
                "remark" to remark.orEmpty(),
            ),
            guardStrings = listOf(remark),
            preClear = false,
        ) { onConnectedFallback(remark); true }
    }

    private fun onConnectedFallback(remark: String?) {
        _status.value = _status.value.copy(
            state = ConnectionState.Connected,
            serverName = remark ?: _status.value.serverName,
            error = null,
            fallbackStage = null,
        )
    }

    /** Visual fail-closed indicator during engine switch. */
    fun onFallback(stage: String) {
        transition(
            event = "fallback",
            extra = listOf("stage" to stage),
            guardStrings = listOf(stage),
            preClear = false,
        ) { onFallbackFallback(stage); true }
    }

    private fun onFallbackFallback(stage: String) {
        _status.value = _status.value.copy(
            state = ConnectionState.Reconnecting,
            error = null,
            fallbackStage = stage,
        )
    }

    fun onMetrics(durationSeconds: Int, downBps: Long, upBps: Long, totalDown: Long, totalUp: Long) {
        transition(
            event = "metrics",
            extra = listOf(
                "durationSecondsIn" to durationSeconds.toString(),
                "downloadBpsIn" to downBps.toString(),
                "uploadBpsIn" to upBps.toString(),
                "totalDownloadIn" to totalDown.toString(),
                "totalUploadIn" to totalUp.toString(),
            ),
            guardStrings = emptyList(),
            preClear = false,
        ) { onMetricsFallback(durationSeconds, downBps, upBps, totalDown, totalUp); true }
    }

    private fun onMetricsFallback(durationSeconds: Int, downBps: Long, upBps: Long, totalDown: Long, totalUp: Long) {
        val s = _status.value
        if (s.state != ConnectionState.Connected) return
        _status.value = s.copy(
            durationSeconds = durationSeconds,
            downloadBps = downBps,
            uploadBps = upBps,
            totalDownload = totalDown,
            totalUpload = totalUp,
        )
    }

    fun onError(reason: String) {
        transition(
            event = "error",
            extra = listOf("reason" to reason),
            guardStrings = listOf(reason),
            preClear = false,
        ) { onErrorFallback(reason); true }
    }

    private fun onErrorFallback(reason: String) {
        _status.value = Status(
            state = ConnectionState.Error,
            error = reason,
            sessionId = sessionIdFor("error", _status.value.sessionId),
        )
    }

    fun onDisconnected(keepError: Boolean = false) {
        transition(
            event = "disconnected",
            extra = listOf("keepError" to if (keepError) "1" else "0"),
            guardStrings = emptyList(),
            preClear = true,
        ) { onDisconnectedFallback(keepError); true }
    }

    private fun onDisconnectedFallback(keepError: Boolean = false) {
        activeSocksPort = null
        _activeKind.value = null
        val previous = _status.value
        if (keepError && previous.state == ConnectionState.Error) return
        _status.value = Status(
            state = ConnectionState.Idle,
            serverName = previous.serverName,
            sessionId = sessionIdFor("disconnected", previous.sessionId),
        )
    }
}
