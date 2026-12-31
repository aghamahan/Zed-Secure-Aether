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
    enum class Kind { EXIT_REJECTED, PIN_MISMATCH, BOOTSTRAP_REFUSED, REGISTRATION_TIMEOUT }

    /**
     * Repetitions before the attempt is declared terminal.
     * [directRelaunch] is the unsteered fallback after steering
     * failed: its exit country cannot change between retries.
     */
    fun threshold(
        kind: Kind,
        directRelaunch: Boolean,
        singleNat64Country: Boolean = false,
    ): Int {
        // Rust-first (3.4.56, op aether_failure_signal): only the
        // canonical signal phrases cross, never the raw log line.
        // The Rust op predates REGISTRATION_TIMEOUT, so that kind
        // (and any null/malformed/mismatched wire) falls back to
        // the exact Kotlin table below.
        val phrase = canonicalPhrase(kind)
        if (phrase != null) {
            val fields = rustFields(
                "directRelaunch=${if (directRelaunch) 1 else 0}" +
                    "\ngenerationCurrent=1\nestablished=0\ncountBefore=0" +
                    "\nhasHandshakeHelper=0\nhasSteeringDeadCallback=0" +
                    "\nsteeringDeadAlreadyFired=0\n\n$phrase",
            )
            val kotlinThreshold = kotlinThreshold(kind, directRelaunch, singleNat64Country)
            if (fields != null &&
                fields["kind"] == kind.name &&
                fields["threshold"]?.toIntOrNull() == kotlinThreshold &&
                fields["message"] == message(kind)
            ) {
                return fields.getValue("threshold").toInt()
            }
        }
        return kotlinThreshold(kind, directRelaunch, singleNat64Country)
    }

    private fun kotlinThreshold(
        kind: Kind,
        directRelaunch: Boolean,
        singleNat64Country: Boolean = false,
    ): Int = when (kind) {
        Kind.EXIT_REJECTED -> if (directRelaunch) 1 else 2
        Kind.PIN_MISMATCH -> 3
        Kind.BOOTSTRAP_REFUSED -> 2
        // 3.4.38 (device log): gool identity registration to
        // api.devices.cloudflare.com timed out retry after retry
        // (20s each, upstream proxy silent); two timeouts are
        // terminal for this NAT64 country, rotate instead of
        // waiting out all core retries. Never fall back to IR.
        // 3.4.49 (device log, explicit US): rotation exists only
        // for "!IR"; killing a single explicit NAT64 country at
        // two timeouts left it fail-closed with no next attempt
        // even though MASQUE was validated and the core still
        // had registration retries and probe budget. A single
        // explicit country therefore lets the core's own
        // retries/budget govern; race cores keep threshold 2.
        Kind.REGISTRATION_TIMEOUT -> if (singleNat64Country) 99 else 2
    }

    fun classify(line: String): Kind? {
        // Rust-first (3.4.56, op aether_failure_signal): presence
        // flags only -- the synthetic line carries just the matched
        // canonical phrases, in Kotlin order, so Rust re-derives
        // the priority. REGISTRATION_TIMEOUT is absent from the
        // Rust op; a line matching only it (or null/malformed/
        // mismatched wire) falls back to the exact Kotlin order.
        val kotlin = kotlinClassify(line)
        val phrases = buildList {
            if (line.contains("exit location", ignoreCase = true) &&
                line.contains("rejected", ignoreCase = true)
            ) add("exit location rejected")
            if (line.contains("tls pin", ignoreCase = true) &&
                line.contains("none of the keys", ignoreCase = true)
            ) add("tls pin none of the keys")
            if (line.contains("bootstrap tunnel", ignoreCase = true) &&
                line.contains("upstream proxy refused", ignoreCase = true)
            ) add("bootstrap tunnel upstream proxy refused")
        }
        if (phrases.isNotEmpty() && kotlin != Kind.REGISTRATION_TIMEOUT) {
            val fields = rustFields(
                "directRelaunch=0\ngenerationCurrent=1\nestablished=0" +
                    "\ncountBefore=0\nhasHandshakeHelper=0" +
                    "\nhasSteeringDeadCallback=0\nsteeringDeadAlreadyFired=0" +
                    "\n\n" + phrases.joinToString(" "),
            )
            if (fields != null && fields["kind"] == kotlin?.name &&
                fields["threshold"]?.toIntOrNull() ==
                kotlin?.let { kotlinThreshold(it, directRelaunch = false) } &&
                fields["message"] == kotlin?.let { message(it) }
            ) {
                return Kind.valueOf(fields.getValue("kind"))
            }
        }
        return kotlin
    }

    private fun kotlinClassify(line: String): Kind? = when {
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
        line.contains("registration retry", ignoreCase = true) &&
            line.contains("did not answer", ignoreCase = true) ->
            Kind.REGISTRATION_TIMEOUT
        else -> null
    }

    /**
     * Canonical phrase for a Rust-known kind; the raw core log
     * line never crosses the wire. REGISTRATION_TIMEOUT is
     * absent from the Rust ops, so it has no phrase and no Rust
     * op is ever called for it.
     */
    fun canonicalPhrase(kind: Kind): String? = when (kind) {
        Kind.EXIT_REJECTED -> "exit location rejected"
        Kind.PIN_MISMATCH -> "tls pin none of the keys"
        Kind.BOOTSTRAP_REFUSED -> "bootstrap tunnel upstream proxy refused"
        Kind.REGISTRATION_TIMEOUT -> null
    }

    /**
     * Rust-first (op extra12b_aether_failure): terminal decision
     * for [count] repetitions of [kind], from the canonical
     * phrase only. Returns the Rust terminal flag only on exact
     * equality with Kotlin (kind, threshold, terminal, action,
     * pinning/exit-policy never weakened); null for
     * REGISTRATION_TIMEOUT (op not called), a null brain, or
     * malformed/mismatched wire, so the caller falls back to
     * the Kotlin threshold unchanged.
     */
    fun rustExtraTerminal(
        kind: Kind,
        count: Int,
        directRelaunch: Boolean,
    ): Boolean? {
        val phrase = canonicalPhrase(kind) ?: return null
        val fields = rustFields(
            "extra12b_aether_failure",
            "line=$phrase\ncount=$count" +
                "\ndirectRelaunch=${if (directRelaunch) 1 else 0}",
        ) ?: return null
        val kotlinThreshold = kotlinThreshold(kind, directRelaunch)
        val kotlinTerminal = count >= kotlinThreshold
        val kotlinAction = if (kotlinTerminal) {
            "fail_fast_to_auto_fallback"
        } else {
            "keep_counting"
        }
        if (fields.keys != setOf(
                "kind", "threshold", "terminal", "action",
                "pinningWeakened", "exitPolicyDropped",
            ) ||
            fields["kind"] != kind.name ||
            fields["threshold"]?.toIntOrNull() != kotlinThreshold ||
            fields["terminal"] != (if (kotlinTerminal) "1" else "0") ||
            fields["action"] != kotlinAction ||
            fields["pinningWeakened"] != "0" ||
            fields["exitPolicyDropped"] != "0"
        ) {
            return null
        }
        return fields["terminal"] == "1"
    }

    private fun rustFields(
        input: String,
    ): Map<String, String>? = rustFields("aether_failure_signal", input)

    private fun rustFields(
        op: String,
        input: String,
    ): Map<String, String>? {
        val out = RustBrain.brainCall(op, input) ?: return null
        val fields = mutableMapOf<String, String>()
        for (line in out.split('\n')) {
            if (line.isEmpty()) continue
            val i = line.indexOf('=')
            if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                return null
            }
        }
        return fields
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
        Kind.REGISTRATION_TIMEOUT ->
            "Aether identity registration timed out repeatedly " +
                "(registration timeout); ending this NAT64 country " +
                "attempt to rotate country, never falling back to IR"
    }
}
