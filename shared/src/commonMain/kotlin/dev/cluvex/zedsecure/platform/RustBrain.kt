package dev.cluvex.zedsecure.platform

/**
 * Bridge to the Rust app brain (rust/zedbrain, libzedbrain.so).
 * Returns null when the native library is unavailable (desktop),
 * in which case callers use the equivalent Kotlin implementation.
 */
expect fun rustBrainCall(op: String, input: String): String?

fun rustBrainBool(op: String, input: String): Boolean? =
    rustBrainCall(op, input)?.let { it == "1" }

/**
 * One JNI crossing, one field out of a `key=value` wire reply.
 * Coexistence (3.4.35): callers that need a single field of a
 * batched Rust op use this instead of re-parsing the whole wire
 * with lineSequence/map allocations at every site.
 */
fun rustBrainField(op: String, input: String, field: String): String? {
    val out = rustBrainCall(op, input) ?: return null
    val prefix = "$field="
    var start = 0
    while (start < out.length) {
        var end = out.indexOf('\n', start)
        if (end < 0) end = out.length
        if (out.startsWith(prefix, start)) {
            return out.substring(start + prefix.length, end)
        }
        start = end + 1
    }
    return null
}
