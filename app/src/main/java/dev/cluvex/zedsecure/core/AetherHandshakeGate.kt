package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.platform.rustBrainCall
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Single-launch gate for the Aether exit-steering handshake helper.
 *
 * The Psiphon helper is only an optimisation: it handshakes abroad so
 * Cloudflare hands out the wanted exit. It must never be a hard gate
 * on connecting. Whichever happens first — helper established, helper
 * stopped, or the handshake deadline — launches Aether exactly once;
 * the other two become no-ops. A fallback launch (no handshake port)
 * keeps the profile untouched, so AETHER_EXIT_LOC and TLS pinning
 * still apply in the core; only the steering is skipped.
 */
class AetherHandshakeGate {
    private val launched = AtomicBoolean(false)

    val isLaunched: Boolean get() = launched.get()

    /**
     * Helper established in time: launch Aether through it, but only
     * while this session is still current. A stale steered attempt
     * still consumes the gate so nothing can launch afterwards.
     */
    fun tryLaunchSteered(sessionStillCurrent: Boolean = true): Boolean =
        tryLaunch("steered", sessionStillCurrent)

    /**
     * Deadline hit or helper stopped: launch Aether directly, but only
     * while this session is still the current one (a user stop or a
     * newer session must not resurrect a launch). A stale fallback
     * consumes the gate too: a late helper establishment after it
     * must not launch into the stopped session.
     */
    fun tryLaunchFallback(sessionStillCurrent: Boolean): Boolean =
        tryLaunch("fallback", sessionStillCurrent)

    private fun tryLaunch(event: String, sessionStillCurrent: Boolean): Boolean {
        val launchedBefore = launched.get()
        val kotlinLaunch = !launchedBefore && sessionStillCurrent
        // Rust-first (3.4.56, op aether_handshake_gate): event
        // and gate flags only, no profile/session data crosses.
        // The Rust launch value is used only on exact equality
        // with the Kotlin expectation for this snapshot (and
        // the gate must report launched afterwards, so a stale
        // attempt still consumes it); null/malformed/disagreeing
        // wire falls back to the Kotlin CAS below unchanged.
        // The CAS remains the single-launch arbiter either way:
        // a race loser returns false even if Rust said launch.
        val rustLaunch = rustBrainCall(
            "aether_handshake_gate",
            "event=$event\n" +
                "launched=${if (launchedBefore) 1 else 0}\n" +
                "sessionStillCurrent=${if (sessionStillCurrent) 1 else 0}",
        )?.let { out ->
            val fields = mutableMapOf<String, String>()
            for (line in out.split('\n')) {
                if (line.isEmpty()) continue
                val i = line.indexOf('=')
                if (i <= 0 ||
                    fields.put(line.substring(0, i), line.substring(i + 1)) != null
                ) {
                    return@let null
                }
            }
            val launch = fields["launch"]
            if (fields.keys != setOf("launch", "launched") ||
                fields["launched"] != "1" ||
                (launch != "0" && launch != "1") ||
                (launch == "1") != kotlinLaunch
            ) {
                null
            } else {
                launch == "1"
            }
        }
        // Rust-first (3.4.57, op m15o_handshake_gate): exact
        // equality with the Kotlin snapshot; CAS stays arbiter.
        val rustGate = RustGate36.exact(
            "m15o_handshake_gate",
            "alreadyLaunched=${RustGate36.flag(launchedBefore)}\n" +
                "sessionCurrent=${RustGate36.flag(sessionStillCurrent)}\nkind=$event",
            mapOf(
                "launch" to if (kotlinLaunch) "1" else "0",
                "gateConsumed" to "1",
                "kind" to if (kotlinLaunch) event else "none",
            ),
        )
        val casWon = launched.compareAndSet(false, true)
        return casWon && sessionStillCurrent &&
            (if (rustGate) kotlinLaunch else (rustLaunch ?: true))
    }
}
