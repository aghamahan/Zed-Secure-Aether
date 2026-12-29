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
