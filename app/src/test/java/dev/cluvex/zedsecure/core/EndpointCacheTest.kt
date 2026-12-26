package dev.cluvex.zedsecure.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EndpointCacheTest {

    private fun entry(
        endpoint: String = "1.2.3.4:443",
        loss: Double = 0.0,
        ping: Long = 100,
        at: Long = 1_000_000L,
        failures: Int = 0,
    ) = EndpointEntry(endpoint, "masque", "h3", loss, ping, at, failures)

    @Test
    fun `ttl expires after 24 hours`() {
        val e = entry()
        assertTrue(EndpointCache.isFresh(e, e.measuredAtMs + EndpointCache.TTL_MS))
        assertFalse(EndpointCache.isFresh(e, e.measuredAtMs + EndpointCache.TTL_MS + 1))
    }

    @Test
    fun `lower loss wins over lower ping`() {
        val incumbent = entry(loss = 0.3, ping = 50)
        val candidate = entry(endpoint = "5.6.7.8:443", loss = 0.0, ping = 500)
        assertTrue(EndpointCache.better(candidate, incumbent))
        assertFalse(EndpointCache.better(incumbent, candidate))
    }

    @Test
    fun `tie keeps incumbent and same endpoint refreshes`() {
        val incumbent = entry(loss = 0.1, ping = 100)
        val tie = entry(endpoint = "5.6.7.8:443", loss = 0.1, ping = 95)
        assertFalse(EndpointCache.better(tie, incumbent))
        val merged = EndpointCache.merge(incumbent, entry(loss = 0.2, ping = 300), incumbent.measuredAtMs)
        assertEquals(0.2, merged.lossRatio, 0.0)
        assertEquals(0, merged.pinFailures)
    }

    @Test
    fun `first pin failure keeps entry second invalidates`() {
        val once = EndpointCache.onPinFailure(entry())
        assertEquals(1, once?.pinFailures)
        assertNull(EndpointCache.onPinFailure(once!!))
    }
}

class ChainFallbackTest {

    private fun decide(
        enabled: Boolean = true,
        explicit: Boolean = false,
        escalated: Boolean = false,
        stopped: Boolean = false,
        current: Boolean = true,
        established: Boolean = false,
        pairing: Boolean = true,
    ) = ChainFallback.decide(enabled, explicit, escalated, stopped, current, established, pairing)

    @Test
    fun `escalates only when every condition holds`() {
        assertEquals(ChainFallbackDecision.ESCALATE, decide())
    }

    @Test
    fun `each blocking condition surfaces the error`() {
        assertEquals(ChainFallbackDecision.SURFACE_ERROR, decide(enabled = false))
        assertEquals(ChainFallbackDecision.SURFACE_ERROR, decide(explicit = true))
        assertEquals(ChainFallbackDecision.SURFACE_ERROR, decide(escalated = true))
        assertEquals(ChainFallbackDecision.SURFACE_ERROR, decide(stopped = true))
        assertEquals(ChainFallbackDecision.SURFACE_ERROR, decide(current = false))
        assertEquals(ChainFallbackDecision.SURFACE_ERROR, decide(established = true))
        assertEquals(ChainFallbackDecision.SURFACE_ERROR, decide(pairing = false))
    }
}
