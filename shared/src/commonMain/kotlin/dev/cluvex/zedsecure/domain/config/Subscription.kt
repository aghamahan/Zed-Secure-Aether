package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.serialization.Serializable

@Serializable
data class Subscription(
    val id: String,
    val name: String,
    val url: String,
    val enabled: Boolean = true,
    val lastUpdated: Long = 0,
    val serverCount: Int = 0,

    val userAgent: String? = null,

    val upload: Long? = null,

    val download: Long? = null,

    val total: Long? = null,

    val expireAt: Long? = null,

    val title: String? = null,

    val updateIntervalHours: Int? = null,

    val preset: SubscriptionPreset = SubscriptionPreset(),

    val supportUrl: String? = null,

    val webPageUrl: String? = null,

    /** Account-engine kind (e.g. [KIND_GEPH]); "" = plain feed/group. */
    val kind: String = "",
) {
    val used: Long?
        get() {
            // Rust brain first (brain.rs subscription_used); an empty
            // result is null, anything malformed keeps the fallback.
            rustBrainCall("subscription_used", "upload=${upload ?: ""}\ndownload=${download ?: ""}")
                ?.let { out ->
                    if (out.isEmpty()) return null
                    out.toLongOrNull()?.let { return it }
                }
            return if (upload == null && download == null) null else (upload ?: 0L) + (download ?: 0L)
        }

    /** Geph: one geph5 account (secret sealed in the repository). */
    val isGeph: Boolean
        get() = when (rustBrainCall("subscription_is_geph", kind)) {
            "1" -> true
            "0" -> false
            else -> kind == KIND_GEPH
        }

    companion object {
        const val KIND_GEPH = "geph"
    }
}

/** Expiry/remaining decision for the subscription cards. */
data class SubscriptionExpiry(
    val used: Long?,
    val daysLeft: Int?,
    val expired: Boolean,
    val exhausted: Boolean,
)

/**
 * Rust-first (3.4.55, op x20_subscription_expiry): upload/
 * download/total/expire numbers only — the subscription URL and
 * any secret never cross the wire. Only the fields whose Rust
 * semantics match Kotlin are taken (used sum, days left, expired,
 * exhausted via remaining=0); the cards keep their Kotlin
 * fraction/warning threshold (Rust `low` starts at 90%, the cards
 * warn at 80%). Null/malformed wire or a reply inconsistent with
 * the Kotlin values falls back to the previous Kotlin math.
 */
fun Subscription.expiryDecision(nowMs: Long): SubscriptionExpiry {
    val kotlinUsed = if (upload == null && download == null) {
        null
    } else {
        (upload ?: 0L) + (download ?: 0L)
    }
    val kotlinDays = expireAt?.let { ((it - nowMs) / 86_400_000L).toInt() }
    val kotlinExpired = expireAt != null && expireAt <= nowMs
    val kotlinExhausted = kotlinUsed != null && total != null &&
        total > 0 && kotlinUsed >= total
    val fallback = SubscriptionExpiry(kotlinUsed, kotlinDays, kotlinExpired, kotlinExhausted)
    val out = rustBrainCall(
        "x20_subscription_expiry",
        "upload=${upload ?: ""}\ndownload=${download ?: ""}\n" +
            "total=${total ?: ""}\nexpire_at=${expireAt ?: ""}\nnow_ms=$nowMs",
    ) ?: return fallback
    val fields = out.lineSequence().mapNotNull { line ->
        val i = line.indexOf('=')
        if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
    }.toMap()
    if (fields.keys != setOf("used", "remaining", "pct_used_x100", "days_left", "state")) {
        return fallback
    }
    val rustUsed = fields.getValue("used").takeIf { it.isNotEmpty() }?.toLongOrNull()
    if ((fields.getValue("used").isEmpty()) != (kotlinUsed == null) ||
        (kotlinUsed != null && rustUsed != kotlinUsed)
    ) {
        return fallback
    }
    val rustDays = fields.getValue("days_left").takeIf { it.isNotEmpty() }?.toLongOrNull()
    if ((fields.getValue("days_left").isEmpty()) != (expireAt == null) ||
        (expireAt != null && expireAt > nowMs && rustDays != kotlinDays?.toLong()) ||
        (kotlinExpired && (rustDays == null || rustDays > 0))
    ) {
        return fallback
    }
    val state = fields.getValue("state")
    if (state !in setOf("expired", "exhausted", "low", "unknown", "ok") ||
        (state == "expired") != kotlinExpired
    ) {
        return fallback
    }
    val remaining = fields.getValue("remaining").takeIf { it.isNotEmpty() }?.toLongOrNull()
    if (fields.getValue("remaining").isNotEmpty() && remaining == null) return fallback
    val rustExhausted = remaining == 0L && total != null && total > 0
    if (rustExhausted != kotlinExhausted) return fallback
    return SubscriptionExpiry(
        used = rustUsed ?: kotlinUsed,
        daysLeft = rustDays?.toInt() ?: kotlinDays,
        expired = state == "expired",
        exhausted = rustExhausted,
    )
}

object SubscriptionParser {
    fun extractLinks(body: String): List<String> {
        rustBrainCall("subscription_links", body)?.let { out ->
            return if (out.isEmpty()) emptyList() else out.split('\n')
        }
        val direct = splitLines(body)
        if (direct.isNotEmpty()) return direct

        val decoded = runCatching { ConfigParser.decodeBase64Utf8(body) }.getOrNull() ?: return emptyList()
        return splitLines(decoded)
    }

    private fun splitLines(text: String): List<String> =
        text.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && ConfigParser.isSupportedLink(it) }
            .toList()
}
