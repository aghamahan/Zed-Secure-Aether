package dev.cluvex.zedsecure.core

/** Rate-limit + lockout + idle-session policy for LAN-facing auth. */
class LanAuthGuard(
    private val maxFailures: Int = 5,
    private val windowMs: Long = 60_000,
    private val lockoutMs: Long = 300_000,
    private val sessionIdleMs: Long = 900_000,
) {
    private data class State(var failures: MutableList<Long> = mutableListOf(), var lockedUntil: Long = 0, var lastActivity: Long = 0)
    private val states = mutableMapOf<String, State>()

    @Synchronized fun isLocked(key: String, now: Long = System.currentTimeMillis()): Boolean =
        (states[key]?.lockedUntil ?: 0) > now

    @Synchronized fun recordFailure(key: String, now: Long = System.currentTimeMillis()): Boolean {
        val s = states.getOrPut(key) { State() }
        s.failures.removeAll { now - it > windowMs }
        s.failures += now
        if (s.failures.size >= maxFailures) { s.lockedUntil = now + lockoutMs; s.failures.clear() }
        return isLocked(key, now)
    }

    @Synchronized fun recordSuccess(key: String, now: Long = System.currentTimeMillis()) {
        val s = states.getOrPut(key) { State() }
        s.failures.clear(); s.lockedUntil = 0; s.lastActivity = now
    }

    @Synchronized fun sessionExpired(key: String, now: Long = System.currentTimeMillis()): Boolean {
        val last = states[key]?.lastActivity ?: return true
        return last == 0L || now - last > sessionIdleMs
    }
}
