package dev.cluvex.zedsecure.core

/**
 * 3.4.57: strict wire parsing for the last 36 shadow operations.
 * Rust output is used only on exact equality with the Kotlin
 * expected map, or as an AND/OR fail-closed gate at the call site.
 * Null, malformed, duplicate-key or mismatched output always falls
 * back to the unchanged Kotlin decision. No secret, token, package
 * name, endpoint or raw log line is ever sent through here; call
 * sites pass flags, counts, policy strings and synthetic values.
 */
internal object RustGate36 {
    fun fields(op: String, input: String): Map<String, String>? {
        val out = RustBrain.brainCall(op, input) ?: return null
        val map = mutableMapOf<String, String>()
        for (line in out.split('\n')) {
            if (line.isEmpty()) continue
            val i = line.indexOf('=')
            if (i <= 0) return null
            if (map.put(line.substring(0, i), line.substring(i + 1)) != null) return null
        }
        return map.ifEmpty { null }
    }

    /** True only when Rust output is exactly the expected map. */
    fun exact(op: String, input: String, expected: Map<String, String>): Boolean =
        fields(op, input) == expected

    fun flag(v: Boolean): Int = if (v) 1 else 0
}
