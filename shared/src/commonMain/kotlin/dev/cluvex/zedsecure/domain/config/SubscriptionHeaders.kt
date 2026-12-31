@file:OptIn(kotlin.io.encoding.ExperimentalEncodingApi::class)

package dev.cluvex.zedsecure.domain.config

import kotlin.io.encoding.Base64
import dev.cluvex.zedsecure.platform.rustBrainCall

data class SubscriptionMeta(
    val upload: Long? = null,
    val download: Long? = null,

    val total: Long? = null,

    val expireAt: Long? = null,
    val title: String? = null,
    val updateIntervalHours: Int? = null,
    val supportUrl: String? = null,
    val webPageUrl: String? = null,
) {
    val isEmpty: Boolean
        get() = upload == null && download == null && total == null && expireAt == null &&
            title == null && updateIntervalHours == null && supportUrl == null && webPageUrl == null
}

object SubscriptionHeaders {
    // Rust-first (3.4.36, op m15_subscription_headers): one coarse
    // crossing for the whole header map; values ride base64 so
    // framing cannot break. Null brain leaves the coarse fields
    // empty; title/userinfo below still resolve via their own ops
    // or the Kotlin fallback. Header values are never logged.
    fun parse(headers: Map<String, String>): SubscriptionMeta {
        val input = headers.entries.joinToString("\n") { (k, v) ->
            "header=${k.trim().lowercase()}\tb64:${Base64.encode(v.encodeToByteArray())}"
        }
        val out = rustBrainCall("m15_subscription_headers", input)
        val m = HashMap<String, String>()
        if (out != null) {
            for (line in out.split('\n')) {
                val i = line.indexOf('=')
                if (i > 0) m[line.substring(0, i)] = line.substring(i + 1)
            }
        }
        fun long(key: String): Long? = m[key]?.takeIf { it.isNotEmpty() }?.toLongOrNull()
        fun str(key: String): String? = m[key]?.takeIf { it.isNotEmpty() }
        var meta = SubscriptionMeta(
            upload = long("upload"),
            download = long("download"),
            total = long("total"),
            expireAt = long("expireAt"),
            title = str("title"),
            updateIntervalHours = m["updateIntervalHours"]?.takeIf { it.isNotEmpty() }?.toIntOrNull(),
            supportUrl = str("supportUrl"),
            webPageUrl = str("webPageUrl"),
        )
        // Last matching header wins, as in the coarse Rust parse.
        fun rawHeader(name: String): String? =
            headers.entries.lastOrNull { it.key.trim().lowercase() == name }?.value
        rawHeader("profile-title")?.let { raw ->
            meta = meta.copy(title = titleOf(raw))
        }
        rawHeader("subscription-userinfo")?.let { raw ->
            val info = userInfoOf(raw)
            meta = meta.copy(
                upload = info.upload,
                download = info.download,
                total = info.total,
                expireAt = info.expireAt,
            )
        }
        return meta
    }

    // Rust-first (3.4.55, op m15_subscription_title): base64:
    // prefix, latin-1 mojibake repair, whitespace collapsed,
    // capped at 60 chars; empty reply means no title. Null brain
    // or a reply disagreeing with the Kotlin decode falls back
    // to that decode. The title is display text, not a secret.
    private fun titleOf(raw: String): String? {
        val kotlin = decodeTitle(raw)
        val rust = rustBrainCall("m15_subscription_title", raw) ?: return kotlin
        return if (rust == kotlin.orEmpty()) rust.takeIf { it.isNotEmpty() } else kotlin
    }

    private fun decodeTitle(value: String): String? {
        val raw = value.trim()
        if (raw.isEmpty()) return null
        val decoded = if (raw.startsWith("base64:", ignoreCase = true)) {
            val payload = raw.substring("base64:".length).trim()
                .replace('-', '+').replace('_', '/').trimEnd('=')
            val padded = payload + "=".repeat((4 - payload.length % 4) % 4)
            val kotlin = runCatching { Base64.decode(padded).decodeToString() }.getOrNull()
                ?: return null
            // Rust-first (3.4.56, op base64_decode_utf8): the
            // payload is a display title, not a secret. The plain
            // Rust decoder is more lenient than Kotlin (it skips
            // whitespace/padding), so its reply is used only on
            // exact equality with the Kotlin decode; null or any
            // mismatch keeps Kotlin.
            val rust = rustBrainCall("base64_decode_utf8", padded)
            if (rust != null && rust == kotlin) rust else kotlin
        } else if (raw.all { it.code < 256 } && raw.any { it.code >= 128 }) {
            val bytes = ByteArray(raw.length) { raw[it].code.toByte() }
            runCatching { bytes.decodeToString() }.getOrNull()
                ?.takeIf { '\uFFFD' !in it } ?: raw
        } else {
            raw
        }
        val collapsed = decoded.split(Regex("\\s+")).filter { it.isNotEmpty() }.joinToString(" ")
        return collapsed.take(60).takeIf { it.isNotEmpty() }
    }

    private data class UserInfo(
        val upload: Long?,
        val download: Long?,
        val total: Long?,
        val expireAt: Long?,
    )

    // Rust-first (3.4.55, op m15_subscription_userinfo): numeric
    // usage fields only (no secret crosses). Null brain, a
    // malformed reply, or values disagreeing with the Kotlin
    // parse fall back to that parse.
    private fun userInfoOf(raw: String): UserInfo {
        val kotlin = parseUserInfo(raw)
        val out = rustBrainCall("m15_subscription_userinfo", raw) ?: return kotlin
        val m = HashMap<String, String>()
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i <= 0 || m.put(line.substring(0, i), line.substring(i + 1)) != null) return kotlin
        }
        if (m.keys != setOf("upload", "download", "total", "expireAt")) return kotlin
        fun field(key: String, expected: Long?): Long? =
            m.getValue(key).takeIf { it == expected?.toString().orEmpty() }
                ?.takeIf { it.isNotEmpty() }?.toLongOrNull()
        val rust = UserInfo(
            upload = field("upload", kotlin.upload),
            download = field("download", kotlin.download),
            total = field("total", kotlin.total),
            expireAt = field("expireAt", kotlin.expireAt),
        )
        // A field that failed validation reads as null here; only
        // accept the Rust reply when every field matched exactly.
        val exact = listOf(
            "upload" to kotlin.upload, "download" to kotlin.download,
            "total" to kotlin.total, "expireAt" to kotlin.expireAt,
        ).all { (key, expected) -> m.getValue(key) == expected?.toString().orEmpty() }
        return if (exact) rust else kotlin
    }

    private fun parseUserInfo(value: String): UserInfo {
        val fields = HashMap<String, Long>()
        for (part in value.split(';', ',')) {
            val eq = part.indexOf('=')
            if (eq <= 0) continue
            val key = part.substring(0, eq).trim().lowercase()
            val number = part.substring(eq + 1).trim().toDoubleOrNull() ?: continue
            if (number.isNaN() || number < 0 || number >= Long.MAX_VALUE.toDouble()) continue
            fields[key] = number.toLong()
        }
        val expire = fields["expire"]?.takeIf { it > 0 }?.let {
            if (it >= 100_000_000_000L) it else it * 1000L
        }
        return UserInfo(
            upload = fields["upload"],
            download = fields["download"],
            total = fields["total"]?.takeIf { it > 0 },
            expireAt = expire,
        )
    }
}

object SubscriptionSchedule {
    private const val EARLY_SLACK_MS = 10 * 60 * 1000L

    fun intervalHours(sub: Subscription, globalHours: Int): Int =
        minOf(sub.updateIntervalHours ?: globalHours, globalHours).coerceIn(1, 168)

    fun isDue(sub: Subscription, globalHours: Int, nowMs: Long): Boolean {
        if (!sub.enabled || sub.url.isBlank()) return false
        if (sub.lastUpdated <= 0L) return true
        return nowMs - sub.lastUpdated >= intervalHours(sub, globalHours) * 3_600_000L - EARLY_SLACK_MS
    }

    fun periodHours(subscriptions: List<Subscription>, globalHours: Int): Int =
        subscriptions.filter { it.enabled }
            .minOfOrNull { intervalHours(it, globalHours) }
            ?: globalHours.coerceIn(1, 168)
}
