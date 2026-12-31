package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.platform.InAppLog

object AppLog {
    const val VERBOSE = android.util.Log.VERBOSE
    const val DEBUG = android.util.Log.DEBUG
    const val INFO = android.util.Log.INFO
    const val WARN = android.util.Log.WARN
    const val ERROR = android.util.Log.ERROR

    private val pid = android.os.Process.myPid()

    fun d(tag: String, msg: String, tr: Throwable? = null): Int = emit(DEBUG, tag, msg, tr)
    fun i(tag: String, msg: String, tr: Throwable? = null): Int = emit(INFO, tag, msg, tr)
    fun w(tag: String, msg: String, tr: Throwable? = null): Int = emit(WARN, tag, msg, tr)
    fun w(tag: String, tr: Throwable?): Int = emit(WARN, tag, tr?.toString().orEmpty(), tr)
    fun e(tag: String, msg: String, tr: Throwable? = null): Int = emit(ERROR, tag, msg, tr)
    fun println(priority: Int, tag: String, msg: String): Int = emit(priority, tag, msg, null)

    private fun emit(priority: Int, tag: String, msg: String, tr: Throwable?): Int {
        // Core output is raw: redact secrets/IPs/URLs before logcat as
        // well as the in-app log, so a shared logcat is already clean.
        // The throwable is folded in as cleaned text so its message
        // cannot bypass the redaction either.
        val safe = buildString {
            append(LogBus.clean(msg))
            if (tr != null) {
                append('\n')
                append(LogBus.clean(android.util.Log.getStackTraceString(tr)))
            }
        }
        // Rust-first (3.4.54, op extra12_diagnostics_missing):
        // app_log metadata only (level/logcat/inApp); the cleaned
        // line itself never crosses. Null or malformed wire falls
        // back to the Kotlin gate below.
        val rustLogcat = RustBrain.brainCall(
            "extra12_diagnostics_missing",
            "mode=app_log\npriority=$priority\ndebug=${if (dev.cluvex.zedsecure.BuildConfig.DEBUG) 1 else 0}",
        )?.let { out ->
            val map = out.lineSequence().mapNotNull { line ->
                val i = line.indexOf('=')
                if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
            }.toMap()
            val expectedLevel = when (priority) {
                VERBOSE -> "V"; DEBUG -> "D"; INFO -> "I"; WARN -> "W"; else -> "E"
            }
            if (map["level"] == expectedLevel && map["inApp"] == "1") {
                when (map["logcat"]) { "1" -> true; "0" -> false; else -> null }
            } else {
                null
            }
        }
        // Diagnostic logs are off in release logcat; only warnings
        // and errors (already redacted) reach the system log. The
        // in-app log remains memory-only and user-exported.
        val toLogcat = rustLogcat
            ?: (dev.cluvex.zedsecure.BuildConfig.DEBUG || priority >= WARN)
        val written = if (!toLogcat) {
            0
        } else when (priority) {
            VERBOSE -> android.util.Log.v(tag, safe)
            DEBUG -> android.util.Log.d(tag, safe)
            INFO -> android.util.Log.i(tag, safe)
            WARN -> android.util.Log.w(tag, safe)
            else -> android.util.Log.e(tag, safe)
        }
        val level = when (priority) {
            VERBOSE -> 'V'; DEBUG -> 'D'; INFO -> 'I'; WARN -> 'W'; else -> 'E'
        }
        InAppLog.write(level, tag, safe, null, pid)
        return written
    }
}
