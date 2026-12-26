package dev.cluvex.zedsecure.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression tests for the 3.3.2 steering hard gate: the Psiphon
 * handshake helper never established (all handshakes EOF/timeout), so
 * Aether never launched. The gate must launch exactly once.
 */
class AetherHandshakeGateTest {

    @Test
    fun `helper established first launches steered and blocks fallback`() {
        val gate = AetherHandshakeGate()
        assertTrue(gate.tryLaunchSteered())
        assertFalse(gate.tryLaunchFallback(sessionStillCurrent = true))
    }

    @Test
    fun `deadline fallback launches once and blocks late helper`() {
        val gate = AetherHandshakeGate()
        assertTrue(gate.tryLaunchFallback(sessionStillCurrent = true))
        assertFalse(gate.tryLaunchSteered())
        assertFalse(gate.tryLaunchFallback(sessionStillCurrent = true))
    }

    @Test
    fun `helper stopped fallback launches instead of failing the session`() {
        val gate = AetherHandshakeGate()
        // onStopped path: same fallback entry as the deadline.
        assertTrue(gate.tryLaunchFallback(sessionStillCurrent = true))
        assertTrue(gate.isLaunched)
    }

    @Test
    fun `stale steered launch is blocked and consumes the gate`() {
        val gate = AetherHandshakeGate()
        assertFalse(gate.tryLaunchSteered(sessionStillCurrent = false))
        assertTrue(gate.isLaunched)
        assertFalse(gate.tryLaunchFallback(sessionStillCurrent = true))
    }

    @Test
    fun `fallback does not resurrect a stopped or superseded session`() {
        val gate = AetherHandshakeGate()
        assertFalse(gate.tryLaunchFallback(sessionStillCurrent = false))
        // The stale attempt consumes the gate: a late helper
        // establishment must not launch into the stopped session.
        assertTrue(gate.isLaunched)
        assertFalse(gate.tryLaunchSteered(sessionStillCurrent = true))
    }
}
