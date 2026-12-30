package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.json.JsonObject

/** Imported-config gate: listeners are pinned local by ImportedListeners;
 * weak crypto and insecure TLS are rejected unless the user explicitly
 * confirmed that exact profile (allowInsecureConfirmed). */
object ConfigSanitizer {
    private val weak = listOf("bf-cbc", "des-cbc", "rc4", "md5", "none-cipher")
    fun validateText(text: String, allowInsecureConfirmed: Boolean = false) {
        val lower = text.lowercase()
        for (w in weak) {
            if (lower.contains(w)) throw IllegalArgumentException("weak crypto in imported config: $w")
        }
        val dh = Regex("""(?i)\bdh\s*[:=]?\s*(\d{3,4})\b""").find(lower)?.groupValues?.get(1)?.toIntOrNull()
        if (dh != null && dh < 2048) throw IllegalArgumentException("weak DH group in imported config")
        if (!allowInsecureConfirmed &&
            (lower.contains("\"allowinsecure\":true") || lower.contains("\"allowinsecure\": true") ||
                lower.contains("\"insecure\":true") || lower.contains("\"insecure\": true"))
        ) {
            throw IllegalArgumentException("allowInsecure needs explicit user confirmation")
        }
    }

    fun xray(root: JsonObject, allowInsecureConfirmed: Boolean = false): JsonObject {
        validateText(root.toString(), allowInsecureConfirmed)
        return ImportedListeners.xray(root)
    }

    fun singBox(root: JsonObject, allowInsecureConfirmed: Boolean = false): JsonObject {
        validateText(root.toString(), allowInsecureConfirmed)
        return ImportedListeners.singBox(root)
    }

    fun directOutboundTags(text: String): List<String> =
        if (text.lowercase().contains("\"protocol\":\"freedom\"") || text.lowercase().contains("\"type\":\"direct\""))
            listOf("direct") else emptyList()
}
