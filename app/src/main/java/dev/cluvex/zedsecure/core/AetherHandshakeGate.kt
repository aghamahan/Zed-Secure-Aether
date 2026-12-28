package dev.cluvex.zedsecure.core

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
        launched.compareAndSet(false, true) && sessionStillCurrent

    /**
     * Deadline hit or helper stopped: launch Aether directly, but only
     * while this session is still the current one (a user stop or a
     * newer session must not resurrect a launch). A stale fallback
     * consumes the gate too: a late helper establishment after it
     * must not launch into the stopped session.
     */
    fun tryLaunchFallback(sessionStillCurrent: Boolean): Boolean =
        launched.compareAndSet(false, true) && sessionStillCurrent
}
