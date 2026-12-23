package dev.cluvex.zedsecure.platform

/**
 * Bridge to the Rust app brain (rust/zedbrain, libzedbrain.so).
 * Returns null when the native library is unavailable (desktop),
 * in which case callers use the equivalent Kotlin implementation.
 */
expect fun rustBrainCall(op: String, input: String): String?

fun rustBrainBool(op: String, input: String): Boolean? =
    rustBrainCall(op, input)?.let { it == "1" }
