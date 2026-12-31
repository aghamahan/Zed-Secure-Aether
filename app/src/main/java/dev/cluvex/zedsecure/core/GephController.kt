package dev.cluvex.zedsecure.core

import android.content.Context
import android.net.LocalSocket
import android.net.LocalSocketAddress
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.domain.config.GephAccount
import dev.cluvex.zedsecure.domain.config.GephConfigBuilder
import dev.cluvex.zedsecure.domain.config.GephExit
import dev.cluvex.zedsecure.domain.config.GephProfile
import dev.cluvex.zedsecure.platform.rustBrainCall
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import org.json.JSONArray
import org.json.JSONObject

/**
 * Geph's client backend (libgeph.so, the upstream geph5-client binary)
 * as a local SOCKS5/HTTP proxy. The TUN bridges onto the SOCKS port
 * exactly like Psiphon once [awaitReady] proves traffic.
 *
 * Core specifics:
 * - Configuration is a JSON file (the account secret lives in it), so
 *   the file is owner-only in noBackupFilesDir and deleted on stop.
 *   The secret is scrubbed from every log line the core prints.
 * - Control is newline JSON-RPC 2.0 over a unix socket
 *   (conn_info / net_status / start_registration / poll_registration /
 *   broker_rpc / stop), not stdout markers or stdin EOF: closing
 *   stdin does not stop this core, the `stop` RPC (then SIGTERM) does.
 * - There is no upstream-proxy setting in the core's config, so Geph
 *   only ever dials direct: no Over Aether, never a chain inner or
 *   carrier in this app.
 */
class GephController(context: Context, private val stem: String = "tunnel") {
    private val appContext = context.applicationContext

    enum class Failure { Missing, InvalidSecret, Exited, Timeout }

    @Volatile
    var failure: Failure? = null
        private set

    @Volatile
    var failureText: String = ""
        private set

    @Volatile private var process: Process? = null
    @Volatile private var stopping = false
    @Volatile private var socksPort: Int = 0
    @Volatile private var secret: String = ""
    @Volatile private var configFile: File? = null
    @Volatile private var controlSocket: File? = null

    private val rpcLock = Any()
    private val rpcIds = AtomicLong(0)

    val isRunning: Boolean
        get() = process?.let { p -> runCatching { p.exitValue(); false }.getOrDefault(true) } ?: false

    /**
     * Starts the tunnel engine for [profile] on loopback
     * [socksPort]/[httpPort] (picked by the caller near
     * LocalPorts.GEPH). False means it never started;
     * [failure] says why. Readiness is [awaitReady]'s job.
     */
    fun start(profile: GephProfile, socksPort: Int, httpPort: Int): Boolean {
        if (!profile.isValid) {
            failure = Failure.InvalidSecret
            failureText = "no Geph account secret in the profile"
            return false
        }
        Log.i(
            TAG,
            "starting (exit ${profile.exitLabel}); Geph has no upstream-proxy " +
                "setting, so it dials DIRECT -- Over Aether is not possible",
        )
        return startInternal(profile, socksPort, httpPort, dryRun = false)
    }

    /**
     * Starts the secret-less dry-run query engine: control/broker RPC
     * only (registration, exit list, secret validation), no tunnel
     * and no proxy listeners. Used by the companion helpers; the
     * tunnel engine and a query engine use different config/socket
     * files, so they can coexist.
     */
    private fun startQuery(): Boolean =
        startInternal(GephProfile(), socksPort = 0, httpPort = 0, dryRun = true)

    private fun startInternal(
        profile: GephProfile,
        socksPort: Int,
        httpPort: Int,
        dryRun: Boolean,
    ): Boolean {
        stop()
        stopping = false
        failure = null
        failureText = ""
        this.socksPort = socksPort
        secret = if (dryRun) "" else profile.secret.trim()
        val bin = binary(appContext)
        // Rust-first (op geph_start_decision): secretPresent
        // flag, binary presence/executability, stem and ports
        // only; the secret itself never crosses. Start is AND:
        // a validated Rust refuse blocks a Kotlin start, and a
        // Rust start can never override a Kotlin refuse
        // (invalid secret / missing core); null/malformed wire
        // falls back to Kotlin. The local-proxy auth env below
        // stays Kotlin-gated exactly as before.
        val secretPresent = profile.secret.isNotBlank()
        val kotlinFailure = when {
            !dryRun && !secretPresent -> Failure.InvalidSecret
            !bin.isFile || !bin.canExecute() -> Failure.Missing
            else -> null
        }
        val kotlinFailureText = if (
            kotlinFailure == Failure.InvalidSecret
        ) {
            "no Geph account secret in the profile"
        } else {
            ""
        }
        val kotlinStem = if (dryRun) "query" else this.stem
        val rustDecision = if (
            this.stem.any { it == '\n' || it == '\r' }
        ) {
            null
        } else {
            rustFields(
                "geph_start_decision",
                buildString {
                    appendLine("dryRun=${if (dryRun) 1 else 0}")
                    appendLine(
                        "secretPresent=${if (secretPresent) 1 else 0}",
                    )
                    appendLine(
                        "binaryPresent=${if (bin.isFile) 1 else 0}",
                    )
                    appendLine(
                        "binaryExecutable=" +
                            if (bin.canExecute()) 1 else 0,
                    )
                    appendLine("stem=${this@GephController.stem}")
                    appendLine("socksPort=$socksPort")
                },
            )?.takeIf { fields ->
                fields.keys == setOf(
                    "action", "failure", "failureText", "stem",
                    "needsLocalProxyAuth", "dialMode",
                ) &&
                    fields["action"] in setOf("start", "refuse") &&
                    fields["failure"] in setOf(
                        "", "InvalidSecret", "Missing",
                    ) &&
                    (fields["action"] == "start") ==
                    fields["failure"].isNullOrEmpty() &&
                    fields["failureText"] == if (
                        fields["failure"] == "InvalidSecret"
                    ) {
                        "no Geph account secret in the profile"
                    } else {
                        ""
                    } &&
                    fields["stem"] == kotlinStem &&
                    fields["needsLocalProxyAuth"] == if (
                        !dryRun && socksPort > 0
                    ) {
                        "1"
                    } else {
                        "0"
                    } &&
                    fields["dialMode"] == "direct_only"
            }
        }
        if (kotlinFailure != null) {
            failure = kotlinFailure
            failureText = kotlinFailureText
            return false
        }
        if (rustDecision != null && rustDecision["action"] != "start") {
            failure = when (rustDecision["failure"]) {
                "InvalidSecret" -> Failure.InvalidSecret
                else -> Failure.Missing
            }
            failureText = rustDecision["failureText"].orEmpty()
            return false
        }
        // noBackupFilesDir: the cache holds auth tokens and the config
        // holds the secret; neither belongs in a backup.
        val dir = File(appContext.noBackupFilesDir, "geph").apply { mkdirs() }
        // Validated equal to the Kotlin stem above when present.
        val stem = rustDecision?.get("stem") ?: kotlinStem
        val config = File(dir, "$stem-config.json")
        val socket = File(dir, "$stem.sock")
        // The cache is keyed by credential hash so two accounts never
        // share an auth token (the core stores it under a fixed key).
        val cache = if (dryRun) {
            File(dir, "query-cache.db")
        } else {
            File(dir, "$stem-cache-${credentialTag(secret)}.db")
        }
        socket.delete()
        val json = GephConfigBuilder.build(
            profile = profile,
            socksPort = socksPort,
            httpPort = httpPort,
            controlUnixPath = socket.absolutePath,
            cachePath = cache.absolutePath,
            dryRun = dryRun,
        )
        val written = runCatching {
            // Owner-only before any secret bytes land: the runtime
            // config holds the account secret.
            config.delete()
            config.createNewFile()
            config.setReadable(false, false); config.setReadable(true, true)
            config.setWritable(false, false); config.setWritable(true, true)
            config.writeText(json, Charsets.UTF_8)
        }
        if (written.isFailure) {
            failure = Failure.Exited
            failureText = "config could not be written"
            Log.e(TAG, "config write failed", written.exceptionOrNull())
            config.delete()
            return false
        }
        configFile = config
        controlSocket = socket
        val tmp = File(appContext.cacheDir, "geph-tmp").apply { mkdirs() }
        return runCatching {
            val pb = ProcessBuilder(bin.absolutePath, "--config", config.absolutePath)
                .directory(dir)
                .redirectErrorStream(true)
            pb.environment()["TMPDIR"] = tmp.absolutePath
            pb.environment()["HOME"] = dir.absolutePath
            pb.environment()["LD_LIBRARY_PATH"] = appContext.applicationInfo.nativeLibraryDir
            // 3.4.23: SOCKS listener requires the per-session
            // token; the core refuses to start without it. The
            // dry-run query engine opens no proxy listener.
            if (!dryRun && socksPort > 0) {
                val auth = dev.cluvex.zedsecure.domain.config.LocalProxyAuth.requireCurrent()
                pb.environment()["GEPH_LOCAL_PROXY_USER"] = auth.user
                pb.environment()["GEPH_LOCAL_PROXY_PASS"] = auth.pass
            }
            val started = pb.start()
            process = started
            Thread({ read(started, secret) }, "geph-reader").apply { isDaemon = true }.start()
            true
        }.getOrElse {
            failure = Failure.Exited
            failureText = scrub(it.message.orEmpty())
            Log.e(TAG, "start failed", it)
            config.delete()
            socket.delete()
            false
        }
    }

    /**
     * Waits until the tunnel provably carries traffic: the control
     * socket reports Connected and a real probe through the SOCKS
     * port succeeds (conn_info alone only means a session exists).
     * First runs fetch routes from the broker, hence the budget.
     */
    /**
     * Strict key=value wire parse for the Rust-first decisions
     * in this controller: duplicate/missing/extra fields are
     * malformed (null) and the caller falls back to Kotlin.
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

    fun awaitReady(budgetMs: Long = READY_BUDGET_MS): Boolean {
        val end = System.currentTimeMillis() + budgetMs
        var announced = false
        var tries = 0
        // Rust-first (op geph_readiness_step): one step per
        // existing loop iteration, fed only with observations
        // this loop already made (stopping/running flags, the
        // canonical Connected state, the one traffic probe's
        // result, probe count, budget/failure flags) -- no
        // extra conn_info RPC and no extra traffic probe, and
        // the secret never crosses. Ready is AND of the Kotlin
        // probe and any validated Rust step; tries/log/poll
        // values are consumed only on exact equality with
        // Kotlin; null/malformed wire falls back to Kotlin.
        // The budget check stays the loop condition, so
        // in-loop steps ride budgetExpired=0 and the expiry
        // step runs once after the loop, exactly where Kotlin
        // sets Failure.Timeout.
        fun rustStep(
            connected: Boolean,
            probeOk: Boolean,
            budgetExpired: Boolean,
        ): Map<String, String>? = rustFields(
            "geph_readiness_step",
            buildString {
                appendLine("stopping=${if (stopping) 1 else 0}")
                appendLine("running=${if (isRunning) 1 else 0}")
                appendLine(
                    "connState=" +
                        if (connected) STATE_CONNECTED else "",
                )
                appendLine("probeOk=${if (probeOk) 1 else 0}")
                appendLine("probeTries=$tries")
                appendLine(
                    "budgetExpired=${if (budgetExpired) 1 else 0}",
                )
                appendLine(
                    "hasFailure=${if (failure != null) 1 else 0}",
                )
            },
        )?.takeIf { fields ->
            fields.keys == setOf(
                "action", "probeTries", "logProbeFailure",
                "setFailure", "readyBudgetMs", "probeTimeoutMs",
                "pollMs", "controlBudgetMs", "rpcTimeoutMs",
                "stopRpcTimeoutMs",
            ) &&
                fields["action"] in setOf(
                    "ready", "probe_again", "poll", "fail",
                ) &&
                fields["logProbeFailure"] in setOf("0", "1") &&
                fields["setFailure"] in setOf("", "Timeout") &&
                fields["readyBudgetMs"] == READY_BUDGET_MS.toString() &&
                fields["probeTimeoutMs"] == PROBE_TIMEOUT_MS.toString() &&
                fields["pollMs"] == POLL_MS.toString() &&
                fields["controlBudgetMs"] ==
                CONTROL_BUDGET_MS.toString() &&
                fields["rpcTimeoutMs"] == RPC_TIMEOUT_MS.toString() &&
                fields["stopRpcTimeoutMs"] ==
                STOP_RPC_TIMEOUT_MS.toString()
        }
        while (System.currentTimeMillis() < end) {
            if (stopping || !isRunning) {
                // Validated Rust fail step or Kotlin fallback;
                // either way this loop fails at once, as before.
                rustStep(
                    connected = false,
                    probeOk = false,
                    budgetExpired = false,
                )?.takeIf { fields ->
                    fields["action"] == "fail" &&
                        fields["probeTries"]?.toIntOrNull() == tries &&
                        fields["logProbeFailure"] == "0" &&
                        fields["setFailure"].isNullOrEmpty()
                }
                return false
            }
            var sleepMs = POLL_MS
            if (connState() == STATE_CONNECTED) {
                if (!announced) {
                    announced = true
                    Log.i(TAG, "session connected; proving traffic through the tunnel")
                }
                val probeOk = TunnelReadiness.verify(
                    socksPort, timeoutMs = PROBE_TIMEOUT_MS,
                )
                val step = rustStep(
                    connected = true,
                    probeOk = probeOk,
                    budgetExpired = false,
                )
                if (probeOk) {
                    // Ready only AND: a validated Rust step
                    // that does not say ready blocks ready
                    // fail-closed (counted as a failed probe
                    // below); Rust ready alone, without the
                    // Kotlin traffic probe, never readies.
                    val rustReady = step?.takeIf { fields ->
                        fields["probeTries"]?.toIntOrNull() == tries &&
                            fields["logProbeFailure"] == "0" &&
                            fields["setFailure"].isNullOrEmpty()
                    }?.get("action")
                    if (rustReady == null || rustReady == "ready") {
                        return true
                    }
                }
                val rustTries = step?.takeIf { fields ->
                    fields["action"] == "probe_again" &&
                        fields["probeTries"]?.toIntOrNull() == tries + 1 &&
                        fields["logProbeFailure"] == if (
                            (tries + 1) % 3 == 0
                        ) {
                            "1"
                        } else {
                            "0"
                        } &&
                        fields["setFailure"].isNullOrEmpty()
                }
                tries = rustTries?.get("probeTries")?.toIntOrNull()
                    ?: (tries + 1)
                val logProbeFailure = rustTries
                    ?.get("logProbeFailure")?.let { it == "1" }
                    ?: (tries % 3 == 0)
                if (logProbeFailure) {
                    Log.i(TAG, "tunnel carries nothing yet (probe $tries)")
                }
            } else {
                // Poll step only; connState already read above,
                // its raw value never crosses (canonical only).
                // Its pollMs is consumed only on exact equality
                // with Kotlin's POLL_MS (validated in rustStep).
                sleepMs = rustStep(
                    connected = false,
                    probeOk = false,
                    budgetExpired = false,
                )?.takeIf { fields ->
                    fields["action"] == "poll" &&
                        fields["probeTries"]?.toIntOrNull() == tries &&
                        fields["logProbeFailure"] == "0" &&
                        fields["setFailure"].isNullOrEmpty()
                }?.get("pollMs")?.toLongOrNull() ?: POLL_MS
            }
            runCatching { Thread.sleep(sleepMs) }
        }
        val kotlinSetTimeout = failure == null && !stopping
        val rustSetTimeout = rustStep(
            connected = false,
            probeOk = false,
            budgetExpired = true,
        )?.takeIf { fields ->
            fields["action"] == "fail" &&
                fields["probeTries"]?.toIntOrNull() == tries &&
                fields["logProbeFailure"] == "0" &&
                fields["setFailure"] == if (kotlinSetTimeout) {
                    "Timeout"
                } else {
                    ""
                }
        }?.get("setFailure")
        if (rustSetTimeout == "Timeout" || kotlinSetTimeout) {
            if (failure == null && !stopping) failure = Failure.Timeout
        }
        return false
    }

    fun stop() {
        val running = process
        stopping = true
        process = null
        if (running != null) {
            // Graceful first: the core's own stop RPC. stdin EOF does
            // nothing to this core.
            runCatching { controlRpc("stop", "[]", timeoutMs = STOP_RPC_TIMEOUT_MS) }
            runCatching {
                if (android.os.Build.VERSION.SDK_INT >= 26) {
                    if (!running.waitFor(1_500, TimeUnit.MILLISECONDS)) {
                        running.destroy()
                        if (!running.waitFor(1_000, TimeUnit.MILLISECONDS)) {
                            running.destroyForcibly()
                        }
                    }
                } else {
                    // waitFor(timeout)/destroyForcibly need API 26; on
                    // older Android destroy directly so stop never crashes.
                    running.destroy()
                }
            }
        }
        // The config holds the secret; it does not outlive the run.
        configFile?.delete()
        controlSocket?.delete()
        configFile = null
        controlSocket = null
        secret = ""
    }

    /**
     * Plain-English failure text. The parent wiring owns the string
     * resources; this stays usable before they exist.
     */
    fun failureMessage(): String {
        val kotlin = when (failure) {
            Failure.Missing -> "Geph core is not available on this device (arm64 only)"
            Failure.InvalidSecret -> "Geph profile has no account secret"
            Failure.Timeout -> "Geph did not connect in time"
            Failure.Exited, null ->
                if (failureText.isNotBlank()) "Geph stopped: ${failureText.take(200)}"
                else "Geph stopped"
        }
        // Rust-first (3.4.56, op geph_failure_message): failure
        // kind, secretPresent flag and the already-scrubbed
        // failure text only; the secret itself never crosses
        // (scrub() runs again here before anything is sent).
        // The Rust message is used only on exact equality with
        // Kotlin, including scrubApplies; null/malformed/
        // disagreeing wire, or text the key=value wire cannot
        // carry, falls back to the Kotlin message unchanged.
        val cleanText = scrub(failureText)
        if (cleanText.any { it == '\n' || it == '\r' }) return kotlin
        val rust = rustBrainCall(
            "geph_failure_message",
            "failure=${failure?.name.orEmpty()}\n" +
                "failureText=$cleanText\n" +
                "secretPresent=${if (secret.isNotEmpty()) 1 else 0}",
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
            if (fields.keys != setOf("message", "scrubApplies") ||
                fields["scrubApplies"] != if (secret.isNotEmpty()) "1" else "0"
            ) {
                null
            } else {
                fields["message"]
            }
        }
        return if (rust != null && rust == kotlin) rust else kotlin
    }

    /** "Connected" / "Connecting" / "Disconnected", null if unreachable. */
    fun connState(): String? {
        val result = runCatching { controlRpc("conn_info", "[]") }.getOrNull() ?: return null
        return runCatching { JSONObject(result).optString("state").ifBlank { null } }
            .getOrNull()
    }

    /** Exit list from the running engine's broker connection. */
    fun netStatusExits(): List<GephExit> {
        val result = runCatching { controlRpc("net_status", "[]", RPC_TIMEOUT_MS) }
            .getOrNull() ?: return emptyList()
        return GephConfigBuilder.parseNetStatus(result)
    }

    /**
     * Raw broker RPC through the running engine, e.g.
     * brokerRpc("get_user_info_by_cred", params) with params built by
     * [GephConfigBuilder.paramsArray]. Returns the result JSON.
     * Throws [GephRpcException] with the core/broker error message;
     * messages are secret-scrubbed.
     */
    fun brokerRpc(method: String, paramsJson: String): String =
        controlRpc("broker_rpc", JSONArray().put(method).put(JSONArray(paramsJson)).toString())

    /**
     * One newline JSON-RPC 2.0 call over the control unix socket.
     * Returns the result as JSON text. The core's Result-returning
     * methods wrap it as {"Ok": …} / {"Err": "…"}; both are unwrapped
     * here, Err becoming [GephRpcException].
     */
    fun controlRpc(method: String, paramsJson: String, timeoutMs: Int = RPC_TIMEOUT_MS): String {
        val path = controlSocket?.absolutePath
            ?: throw GephRpcException("Geph control socket is not configured")
        val request = JSONObject()
            .put("jsonrpc", "2.0")
            .put("method", method)
            .put("params", JSONArray(paramsJson))
            .put("id", rpcIds.incrementAndGet())
            .toString()
        val line = synchronized(rpcLock) {
            LocalSocket().use { socket ->
                socket.connect(
                    LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM),
                )
                socket.soTimeout = timeoutMs
                socket.outputStream.write((request + "\n").toByteArray(Charsets.UTF_8))
                socket.outputStream.flush()
                BufferedReader(InputStreamReader(socket.inputStream, Charsets.UTF_8))
                    .readLine()
            }
        } ?: throw GephRpcException("Geph control socket closed without a reply")
        val response = JSONObject(line)
        val error = response.optJSONObject("error")
        val result = response.opt("result")
        val resultObject = result as? JSONObject
        // Kotlin decision first, exactly as before: error object
        // wins, then missing result, then single-key Ok/Err
        // unwrap, else the raw result. Messages are scrubbed
        // before they can cross any wire or reach a log/UI.
        val kotlinAction = when {
            error != null -> "throw"
            result == null -> "throw"
            resultObject != null && resultObject.length() == 1 &&
                resultObject.has("Ok") -> "return_ok"
            resultObject != null && resultObject.length() == 1 &&
                resultObject.has("Err") -> "throw"
            else -> "return_result"
        }
        val kotlinMessage = when {
            error != null ->
                scrub(error.optString("message", "Geph RPC error"))
            result == null -> "Geph RPC reply had no result"
            resultObject != null && resultObject.length() == 1 &&
                resultObject.has("Err") ->
                scrub(resultObject.optString("Err", "Geph RPC error"))
            else -> ""
        }
        // Rust-first (3.4.56, op geph_rpc_unwrap): reply shape
        // flags and the already-scrubbed error message only;
        // the result payload and the secret never cross. The
        // Rust action selects the branch below only on exact
        // equality with the Kotlin action and message;
        // null/malformed/disagreeing wire, or a message the
        // key=value wire cannot carry, falls back to Kotlin.
        val wireMessage = if (error != null) kotlinMessage else
            if (resultObject != null && resultObject.length() == 1 &&
                resultObject.has("Err")
            ) {
                kotlinMessage
            } else {
                ""
            }
        val rustAction = if (wireMessage.any { it == '\n' || it == '\r' }) {
            null
        } else {
            rustBrainCall(
                "geph_rpc_unwrap",
                buildString {
                    appendLine("hasError=${if (error != null) 1 else 0}")
                    appendLine(
                        "errorMessage=${if (error != null) wireMessage else ""}",
                    )
                    appendLine("hasResult=${if (result != null) 1 else 0}")
                    appendLine("resultKeyCount=${resultObject?.length() ?: 0}")
                    appendLine(
                        "resultHasOk=${if (resultObject?.has("Ok") == true) 1 else 0}",
                    )
                    appendLine(
                        "resultHasErr=${if (resultObject?.has("Err") == true) 1 else 0}",
                    )
                    appendLine(
                        "errMessage=" + if (error == null &&
                            resultObject != null &&
                            resultObject.length() == 1 &&
                            resultObject.has("Err")
                        ) {
                            wireMessage
                        } else {
                            ""
                        },
                    )
                },
            )?.let { out ->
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
                if (fields.keys != setOf("action", "message") ||
                    fields["action"] != kotlinAction ||
                    fields["message"] != kotlinMessage
                ) {
                    null
                } else {
                    fields["action"]
                }
            }
        }
        return when (rustAction ?: kotlinAction) {
            "return_ok" -> resultObject!!.get("Ok").toString()
            "return_result" -> result!!.toString()
            else -> throw GephRpcException(kotlinMessage)
        }
    }

    /** Waits until the control socket answers conn_info. */
    private fun awaitControl(budgetMs: Long): Boolean {
        val end = System.currentTimeMillis() + budgetMs
        while (System.currentTimeMillis() < end) {
            if (!isRunning) return false
            if (connState() != null) return true
            runCatching { Thread.sleep(POLL_MS) }
        }
        return false
    }

    private fun read(p: Process, scrubSecret: String) {
        // scrubSecret is a snapshot: stop() clears [secret], and a
        // late core line must still never carry it into the log.
        runCatching {
            BufferedReader(InputStreamReader(p.inputStream, Charsets.UTF_8)).use { reader ->
                while (true) {
                    val line = reader.readLine()?.trim() ?: break
                    if (line.isEmpty()) continue
                    val clean = if (scrubSecret.isEmpty()) line
                        else line.replace(scrubSecret, "<redacted>")
                    Log.i(TAG, clean.take(400))
                }
            }
        }
        val code = runCatching { p.waitFor() }.getOrDefault(-1)
        if (!stopping && failure == null) {
            failure = Failure.Exited
            if (failureText.isEmpty()) failureText = "exit $code"
        }
        Log.i(TAG, "the core stopped (exit $code)")
    }

    /** The secret never reaches a log, even if the core prints it. */
    private fun scrub(text: String): String =
        if (secret.isEmpty()) text else text.replace(secret, "<redacted>")

    companion object {
        private const val TAG = "Geph"
        private const val STATE_CONNECTED = "Connected"

        /** First run fetches routes/auth from the broker; give it room. */
        const val READY_BUDGET_MS = 90_000L

        private const val PROBE_TIMEOUT_MS = 6_000
        private const val POLL_MS = 1_500L
        private const val RPC_TIMEOUT_MS = 30_000
        private const val STOP_RPC_TIMEOUT_MS = 2_000
        private const val CONTROL_BUDGET_MS = 30_000L

        fun binary(context: Context): File =
            File(context.applicationInfo.nativeLibraryDir, "libgeph.so")

        fun isSupported(context: Context): Boolean =
            binary(context).let { it.isFile && it.canExecute() }

        /** Cache-file tag for a credential: SHA-256 hex, truncated. */
        fun credentialTag(secret: String): String =
            MessageDigest.getInstance("SHA-256")
                .digest(secret.trim().toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
                .take(32)

        /**
         * Registers a fresh free account through a temporary dry-run
         * query engine (proof-of-work puzzle solved by the core) and
         * returns its secret, or null on failure/timeout. Blocking,
         * potentially minutes -- call off the main thread;
         * [onProgress] receives 0.0..1.0. The returned secret is the
         * account: hand it to the profile store, never to a log.
         */
        fun registerFreeAccount(
            context: Context,
            budgetMs: Long = 15 * 60_000L,
            onProgress: (Double) -> Unit = {},
        ): String? {
            val controller = GephController(context)
            try {
                if (!controller.startQuery() || !controller.awaitControl(CONTROL_BUDGET_MS)) {
                    return null
                }
                val idx = runCatching {
                    controller.controlRpc("start_registration", "[]", RPC_TIMEOUT_MS).toInt()
                }.getOrElse {
                    Log.w(TAG, "registration could not start: ${it.message}")
                    return null
                }
                val end = System.currentTimeMillis() + budgetMs
                while (System.currentTimeMillis() < end) {
                    if (!controller.isRunning) return null
                    val progress = runCatching {
                        JSONObject(
                            controller.controlRpc(
                                "poll_registration",
                                JSONArray().put(idx).toString(),
                            ),
                        )
                    }.getOrNull()
                    var pollMs = 2_000L
                    if (progress != null) {
                        onProgress(progress.optDouble("progress", 0.0))
                        val registered = progress.optString("secret")
                        val kotlinRegistered =
                            registered.isNotBlank() && registered != "null"
                        val kotlinAction = when {
                            kotlinRegistered -> "registered"
                            !controller.isRunning ||
                                System.currentTimeMillis() >= end -> "fail"
                            else -> "poll_again"
                        }
                        // Rust-first (3.4.56, op geph_secret_check):
                        // registration poll flags only; the
                        // registered secret itself never crosses
                        // (only present / null-literal kind). The
                        // Rust action selects the branch only on
                        // exact equality with Kotlin, including
                        // poll/budget constants; null/malformed/
                        // disagreeing wire falls back to Kotlin.
                        val rustAction = rustBrainCall(
                            "geph_secret_check",
                            buildString {
                                appendLine("secretPresent=1")
                                appendLine("queryEngineReady=1")
                                appendLine("brokerError=0")
                                appendLine("accountParsed=0")
                                appendLine(
                                    "registeredSecretPresent=" +
                                        if (registered.isNotBlank()) 1 else 0,
                                )
                                appendLine(
                                    "registeredSecretKind=" +
                                        if (registered == "null") {
                                            "null_literal"
                                        } else {
                                            ""
                                        },
                                )
                                appendLine(
                                    "running=" +
                                        if (controller.isRunning) 1 else 0,
                                )
                                appendLine(
                                    "budgetExpired=" +
                                        if (System.currentTimeMillis() >= end) {
                                            1
                                        } else {
                                            0
                                        },
                                )
                            },
                        )?.let { out ->
                            val fields = mutableMapOf<String, String>()
                            for (line in out.split('\n')) {
                                if (line.isEmpty()) continue
                                val i = line.indexOf('=')
                                if (i <= 0 ||
                                    fields.put(
                                        line.substring(0, i),
                                        line.substring(i + 1),
                                    ) != null
                                ) {
                                    return@let null
                                }
                            }
                            if (fields.keys != setOf(
                                    "result", "unreachableReason",
                                    "registrationAction",
                                    "registrationPollMs",
                                    "registrationBudgetMs",
                                ) ||
                                fields["registrationAction"] != kotlinAction ||
                                fields["registrationPollMs"] != "2000" ||
                                fields["registrationBudgetMs"] != "900000"
                            ) {
                                null
                            } else {
                                pollMs = fields.getValue("registrationPollMs")
                                    .toLong()
                                fields["registrationAction"]
                            }
                        }
                        when (rustAction ?: kotlinAction) {
                            "registered" -> {
                                Log.i(TAG, "free account registered")
                                return registered
                            }
                            "fail" -> return null
                            else -> Unit // poll_again
                        }
                    }
                    runCatching { Thread.sleep(pollMs) }
                }
                Log.w(TAG, "registration timed out")
                return null
            } finally {
                controller.stop()
            }
        }

        /**
         * Exit list for the picker, via a temporary dry-run query
         * engine; no saved profile or connection needed. Blocking --
         * call off the main thread. Empty on any failure.
         */
        fun fetchExits(context: Context): List<GephExit> {
            val controller = GephController(context)
            try {
                if (!controller.startQuery() || !controller.awaitControl(CONTROL_BUDGET_MS)) {
                    return emptyList()
                }
                return controller.netStatusExits()
            } finally {
                controller.stop()
            }
        }

        /**
         * Checks a pasted secret against the broker via a temporary
         * dry-run query engine, distinguishing a wrong secret from an
         * unreachable broker. Blocking -- call off the main thread.
         */
        fun validateSecret(context: Context, secret: String): SecretCheck {
            // Rust-first (3.4.56, op geph_secret_check): only
            // blank-ness and broker-outcome flags cross the
            // wire; the pasted secret itself never does. The
            // Rust result selects the branch at the end only on
            // exact equality with the Kotlin outcome below;
            // null/malformed/disagreeing wire falls back to
            // Kotlin unchanged. A blank secret is WrongSecret
            // without starting the core, exactly as before.
            fun rustResult(
                secretPresent: Boolean,
                queryEngineReady: Boolean,
                brokerError: Boolean,
                accountParsed: Boolean,
            ): String? = rustBrainCall(
                "geph_secret_check",
                buildString {
                    appendLine("secretPresent=${if (secretPresent) 1 else 0}")
                    appendLine(
                        "queryEngineReady=${if (queryEngineReady) 1 else 0}",
                    )
                    appendLine("brokerError=${if (brokerError) 1 else 0}")
                    appendLine("accountParsed=${if (accountParsed) 1 else 0}")
                    // Registration poll facts are not part of a
                    // secret check; neutral values, output unused.
                    appendLine("registeredSecretPresent=0")
                    appendLine("registeredSecretKind=")
                    appendLine("running=1")
                    appendLine("budgetExpired=0")
                },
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
                val result = fields["result"]
                val expectedReason =
                    if (result == "unreachable_core_did_not_start") {
                        "Geph core did not start"
                    } else {
                        ""
                    }
                if (fields.keys != setOf(
                        "result", "unreachableReason",
                        "registrationAction", "registrationPollMs",
                        "registrationBudgetMs",
                    ) ||
                    result !in setOf(
                        "wrong_secret", "unreachable_core_did_not_start",
                        "unreachable_broker", "valid",
                    ) ||
                    fields["unreachableReason"] != expectedReason ||
                    fields["registrationAction"] != "poll_again" ||
                    fields["registrationPollMs"] != "2000" ||
                    fields["registrationBudgetMs"] != "900000"
                ) {
                    null
                } else {
                    result
                }
            }
            if (secret.isBlank()) {
                val rust = rustResult(
                    secretPresent = false,
                    queryEngineReady = false,
                    brokerError = false,
                    accountParsed = false,
                )
                return when (rust?.takeIf { it == "wrong_secret" }
                    ?: "wrong_secret") {
                    else -> SecretCheck.WrongSecret
                }
            }
            val controller = GephController(context)
            try {
                if (!controller.startQuery() || !controller.awaitControl(CONTROL_BUDGET_MS)) {
                    val rust = rustResult(
                        secretPresent = true,
                        queryEngineReady = false,
                        brokerError = false,
                        accountParsed = false,
                    )
                    return when (rust?.takeIf {
                        it == "unreachable_core_did_not_start"
                    } ?: "unreachable_core_did_not_start") {
                        else -> SecretCheck.Unreachable(
                            "Geph core did not start",
                        )
                    }
                }
                val params = GephConfigBuilder.paramsArray(
                    GephConfigBuilder.credentialParam(secret),
                )
                val result = try {
                    controller.brokerRpc("get_user_info_by_cred", params)
                } catch (e: Exception) {
                    // The query engine's scrub does not know the pasted
                    // secret; scrub it here before it can reach a log/UI.
                    val reason = (e.message ?: "broker unreachable")
                        .replace(secret.trim(), "<redacted>")
                    val rust = rustResult(
                        secretPresent = true,
                        queryEngineReady = true,
                        brokerError = true,
                        accountParsed = false,
                    )
                    return when (rust?.takeIf { it == "unreachable_broker" }
                        ?: "unreachable_broker") {
                        else -> SecretCheck.Unreachable(reason)
                    }
                }
                val account = GephConfigBuilder.parseAccount(result)
                val kotlinResult = if (account == null) "wrong_secret" else "valid"
                val rust = rustResult(
                    secretPresent = true,
                    queryEngineReady = true,
                    brokerError = false,
                    accountParsed = account != null,
                )
                return when (if (rust == kotlinResult) rust else kotlinResult) {
                    "valid" -> SecretCheck.Valid(account!!)
                    else -> SecretCheck.WrongSecret
                }
            } finally {
                controller.stop()
            }
        }

    }

    sealed interface SecretCheck {
        data class Valid(val account: GephAccount) : SecretCheck
        data object WrongSecret : SecretCheck
        data class Unreachable(val reason: String) : SecretCheck
    }
}

class GephRpcException(message: String) : Exception(message)
