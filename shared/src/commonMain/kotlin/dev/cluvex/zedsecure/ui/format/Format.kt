package dev.cluvex.zedsecure.ui.format

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import dev.cluvex.zedsecure.platform.rustBrainCall

// 3.4.37: small caches. Formatting is called from composition on
// every recomposition; an unchanged input must not cross JNI or rebuild
// the parse map again. Synchronized because callers are not all on main.
// 3.4.60: multi-entry (was single-entry): down/up and total/session
// values alternate every stats tick and kept evicting each other, so
// nearly every call crossed JNI twice. Bounded; cleared when full.
private val formatLock = Any()
private const val FORMAT_CACHE_MAX = 24
private val rateCache = HashMap<Long, Pair<String, String>>()
private val bytesCache = HashMap<Long, String>()
private val elapsedCache = HashMap<Int, String>()

fun formatRate(bytesPerSecond: Long): Pair<String, String> {
    synchronized(formatLock) { rateCache[bytesPerSecond]?.let { return it } }
    val out = formatRateUncached(bytesPerSecond)
    synchronized(formatLock) {
        if (rateCache.size >= FORMAT_CACHE_MAX) rateCache.clear()
        rateCache[bytesPerSecond] = out
    }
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
    synchronized(formatLock) { bytesCache[bytes]?.let { return it } }
    val kotlin = rustBrainCall("format_bytes_ui", "bytes=$bytes")?.takeIf { it.isNotBlank() }
        ?: "0 B"
    // Rust-first (3.4.56, op format_bytes): the stats variant
    // (TB, one decimal) differs from the UI variant (GB cap, two
    // decimals) at and above 1 GB, so it is used only on exact
    // equality with the current UI result; null or any mismatch
    // keeps the UI result.
    val rust = rustBrainCall("format_bytes", bytes.toString())
    val out = if (rust != null && rust == kotlin) rust else kotlin
    synchronized(formatLock) {
        if (bytesCache.size >= FORMAT_CACHE_MAX) bytesCache.clear()
        bytesCache[bytes] = out
    }
    return out
}

// Rust-first (3.4.54, op extra12_format_missing): volume_pair and
// speed_pair in one crossing. Null or malformed wire falls back to
// the current Kotlin pair (formatBytes/formatRate) unchanged.
fun formatVolumePair(up: Long, down: Long): Pair<String, String> {
    rustBrainCall("extra12_format_missing", "mode=volume_pair\nup=$up\ndown=$down")?.let { out ->
        val map = out.lineSequence().mapNotNull { line ->
            val i = line.indexOf('=')
            if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
        }.toMap()
        val u = map["up"]; val d = map["down"]
        if (!u.isNullOrBlank() && !d.isNullOrBlank() && map["total"] != null) return u to d
    }
    return formatBytes(up) to formatBytes(down)
}

fun formatSpeedPair(
    up: Long,
    down: Long,
): Pair<Pair<String, String>, Pair<String, String>> {
    rustBrainCall("extra12_format_missing", "mode=speed_pair\nup=$up\ndown=$down")?.let { out ->
        val map = out.lineSequence().mapNotNull { line ->
            val i = line.indexOf('=')
            if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
        }.toMap()
        fun split(v: String?): Pair<String, String>? {
            val i = v?.lastIndexOf(' ') ?: -1
            if (v == null || i <= 0 || i == v.length - 1) return null
            return v.substring(0, i) to v.substring(i + 1)
        }
        val u = split(map["up"]); val d = split(map["down"])
        if (u != null && d != null) return u to d
    }
    return formatRate(up) to formatRate(down)
}

fun formatElapsed(totalSeconds: Int): String {
    synchronized(formatLock) { elapsedCache[totalSeconds]?.let { return it } }
    val kotlin = rustBrainCall("format_elapsed", "totalSeconds=$totalSeconds")
        ?.takeIf { it.isNotBlank() } ?: "00:00"
    // Rust-first (3.4.56, op format_duration): the stats variant
    // clamps at zero and zero-pads hours where formatElapsed does
    // not, so it is used only on exact equality with the current
    // result; null or any mismatch keeps that result.
    val rust = rustBrainCall("format_duration", totalSeconds.toString())
    val out = if (rust != null && rust == kotlin) rust else kotlin
    synchronized(formatLock) {
        if (elapsedCache.size >= FORMAT_CACHE_MAX) elapsedCache.clear()
        elapsedCache[totalSeconds] = out
    }
    return out
}

private var rightToLeft by mutableStateOf(false)

fun isolateForRightToLeft(rtl: Boolean) {
    rightToLeft = rtl
}

private const val LRI = '⁦'
private const val PDI = '⁩'

// Rust-first (3.4.53, op ltr_isolate); neutral fallback is the
// unwrapped text, never a second Bidi implementation.
fun ltrIsolate(text: String): String =
    rustBrainCall("ltr_isolate", "rtl=${if (rightToLeft) 1 else 0}\n$text") ?: text
