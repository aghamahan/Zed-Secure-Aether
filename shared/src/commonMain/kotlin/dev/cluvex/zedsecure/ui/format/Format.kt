package dev.cluvex.zedsecure.ui.format

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import dev.cluvex.zedsecure.platform.rustBrainCall

// 3.4.37: single-entry caches. Formatting is called from composition on
// every recomposition; an unchanged input must not cross JNI or rebuild
// the parse map again. Synchronized because callers are not all on main.
private val formatLock = Any()
private var rateCacheIn = Long.MIN_VALUE
private var rateCacheOut: Pair<String, String>? = null
private var bytesCacheIn = Long.MIN_VALUE
private var bytesCacheOut: String? = null
private var elapsedCacheIn = Int.MIN_VALUE
private var elapsedCacheOut: String? = null

fun formatRate(bytesPerSecond: Long): Pair<String, String> {
    synchronized(formatLock) {
        if (bytesPerSecond == rateCacheIn) rateCacheOut?.let { return it }
    }
    val out = formatRateUncached(bytesPerSecond)
    synchronized(formatLock) { rateCacheIn = bytesPerSecond; rateCacheOut = out }
    return out
}

private fun formatRateUncached(bytesPerSecond: Long): Pair<String, String> {
    rustBrainCall("format_rate", "bytesPerSecond=$bytesPerSecond")?.let { out ->
        val map = out.lineSequence().mapNotNull { line ->
            val i = line.indexOf('='); if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
        }.toMap()
        val value = map["value"]; val unit = map["unit"]
        if (value != null && unit != null) return value to unit
    }
    // Rust logic only (3.4.35): no Kotlin duplicate body remains.
    // A missing native library shows a neutral placeholder, never
    // a second implementation.
    return "0" to "B/s"
}

fun formatBytes(bytes: Long): String {
    synchronized(formatLock) {
        if (bytes == bytesCacheIn) bytesCacheOut?.let { return it }
    }
    val out = rustBrainCall("format_bytes_ui", "bytes=$bytes")?.takeIf { it.isNotBlank() }
        ?: "0 B"
    synchronized(formatLock) { bytesCacheIn = bytes; bytesCacheOut = out }
    return out
}

fun formatElapsed(totalSeconds: Int): String {
    synchronized(formatLock) {
        if (totalSeconds == elapsedCacheIn) elapsedCacheOut?.let { return it }
    }
    val out = rustBrainCall("format_elapsed", "totalSeconds=$totalSeconds")
        ?.takeIf { it.isNotBlank() } ?: "00:00"
    synchronized(formatLock) { elapsedCacheIn = totalSeconds; elapsedCacheOut = out }
    return out
}

private var rightToLeft by mutableStateOf(false)

fun isolateForRightToLeft(rtl: Boolean) {
    rightToLeft = rtl
}

private const val LRI = '⁦'
private const val PDI = '⁩'

// Display glue only: one-line Bidi wrap in Compose; a JNI call
// here would cost more than the function (audit 3.4.35).
fun ltrIsolate(text: String): String = if (text.isEmpty() || !rightToLeft) text else "$LRI$text$PDI"
