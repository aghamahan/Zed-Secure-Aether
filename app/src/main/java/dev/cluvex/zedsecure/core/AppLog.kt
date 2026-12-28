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
        // Diagnostic logs are off in release logcat; only warnings
        // and errors (already redacted) reach the system log. The
        // in-app log remains memory-only and user-exported.
        val written = if (!dev.cluvex.zedsecure.BuildConfig.DEBUG && priority < WARN) {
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
