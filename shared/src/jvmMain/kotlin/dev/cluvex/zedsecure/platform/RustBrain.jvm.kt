package dev.cluvex.zedsecure.platform

internal object RustBrainBridge {
    val loaded: Boolean = runCatching {
        System.loadLibrary("zedbrain")
        true
    }.getOrDefault(false)

    @JvmStatic
    external fun brainCall(op: String, input: String): String?
}

actual fun rustBrainCall(op: String, input: String): String? {
    if (!RustBrainBridge.loaded) return null
    return runCatching { RustBrainBridge.brainCall(op, input) }.getOrNull()
}
