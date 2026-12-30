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
    // framing cannot break. Null brain yields empty meta.
    fun parse(headers: Map<String, String>): SubscriptionMeta {
        val input = headers.entries.joinToString("\n") { (k, v) ->
            "header=${k.trim().lowercase()}\tb64:${Base64.encode(v.encodeToByteArray())}"
        }
        val out = rustBrainCall("m15_subscription_headers", input) ?: return SubscriptionMeta()
        val m = HashMap<String, String>()
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i > 0) m[line.substring(0, i)] = line.substring(i + 1)
        }
        fun long(key: String): Long? = m[key]?.takeIf { it.isNotEmpty() }?.toLongOrNull()
        fun str(key: String): String? = m[key]?.takeIf { it.isNotEmpty() }
        return SubscriptionMeta(
            upload = long("upload"),
            download = long("download"),
            total = long("total"),
            expireAt = long("expireAt"),
            title = str("title"),
            updateIntervalHours = m["updateIntervalHours"]?.takeIf { it.isNotEmpty() }?.toIntOrNull(),
            supportUrl = str("supportUrl"),
            webPageUrl = str("webPageUrl"),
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
