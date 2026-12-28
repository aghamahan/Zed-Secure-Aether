package dev.cluvex.zedsecure.core

/**
 * Terminal Aether core log signals (device logs, 3.4.7-3.4.8).
 *
 * Direct fallback from an Iranian network lands on an IR exit,
 * which the core rejects under the !IR policy and then reconnects
 * forever; that outcome is deterministic for a direct handshake,
 * so one rejection is terminal there. A gateway whose key matches
 * none of the core's TLS pins may still be followed by a matching
 * gateway during the scan, so pin mismatch keeps a small repeat
 * threshold. A steered launch whose bootstrap through the Psiphon
 * handshake SOCKS is refused means the helper tunnel cannot carry
 * data (device log: tunnel established, zero bytes, channel dial
 * timeout); two refusals end steering early instead of waiting
 * out the watchdog. Pinning is never weakened and the exit policy
 * is never silently dropped.
 */
object AetherFailureSignal {
    enum class Kind { EXIT_REJECTED, PIN_MISMATCH, BOOTSTRAP_REFUSED }

    /**
     * Repetitions before the attempt is declared terminal.
     * [directRelaunch] is the unsteered fallback after steering
     * failed: its exit country cannot change between retries.
     */
    fun threshold(kind: Kind, directRelaunch: Boolean): Int = when (kind) {
        Kind.EXIT_REJECTED -> if (directRelaunch) 1 else 2
        Kind.PIN_MISMATCH -> 3
        Kind.BOOTSTRAP_REFUSED -> 2
    }

    fun classify(line: String): Kind? = when {
        // Only the exitloc line counts: the core also emits a
        // paired "MASQUE tunnel ended: exit location ... does not
        // satisfy" line per attempt, and counting both made the
        // 3.4.8 threshold arithmetic opaque on device.
        line.contains("exit location", ignoreCase = true) &&
            line.contains("rejected", ignoreCase = true) ->
            Kind.EXIT_REJECTED
        line.contains("tls pin", ignoreCase = true) &&
            line.contains("none of the keys", ignoreCase = true) ->
            Kind.PIN_MISMATCH
        line.contains("bootstrap tunnel", ignoreCase = true) &&
            line.contains("upstream proxy refused", ignoreCase = true) ->
            Kind.BOOTSTRAP_REFUSED
        else -> null
    }

    fun message(kind: Kind): String = when (kind) {
        Kind.EXIT_REJECTED ->
            "Aether exit landed in the excluded country and was " +
                "rejected by the exit policy; failing fast to " +
                "auto-fallback instead of reconnecting forever"
        Kind.PIN_MISMATCH ->
            "Aether gateway key matched none of the core TLS pins " +
                "repeatedly; pinning stays enforced, failing fast to " +
                "auto-fallback instead of reconnecting forever"
        Kind.BOOTSTRAP_REFUSED ->
            "Aether bootstrap through the steering helper was " +
                "refused repeatedly; ending steering early"
    }
}
