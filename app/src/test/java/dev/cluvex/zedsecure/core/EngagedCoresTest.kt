package dev.cluvex.zedsecure.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.4.34: only the engaged core comes up. Aether -> Aether only,
 * Psiphon -> Psiphon only, Geph -> Geph only; the routing front
 * and TUN bridge are counted bridges, not second cores. Chain is
 * the sole exception: exactly carrier + final exit.
 */
class EngagedCoresTest {
    @Test fun emptyAetherEngagesAetherAlone() {
        val a = EngagedCores.forKind(VpnManager.KIND_AETHER)
        assertEquals(
            listOf("aether", EngagedCores.FRONT_BRIDGE, EngagedCores.TUN_BRIDGE),
            a.engaged,
        )
        // No helper, no second engine, no hidden exit lock core.
        assertFalse(a.engaged.contains(VpnManager.KIND_PSIPHON))
        assertFalse(a.engaged.contains(VpnManager.KIND_GEPH))
        assertEquals(null, a.carrier)
        assertEquals(null, a.exit)
    }

    @Test fun psiphonAndGephEngageAlone() {
        for (kind in listOf(VpnManager.KIND_PSIPHON, VpnManager.KIND_GEPH)) {
            val a = EngagedCores.forKind(kind)
            assertEquals(kind, a.engaged.first())
            assertEquals(3, a.engaged.size)
            assertTrue(a.engaged.contains(EngagedCores.FRONT_BRIDGE))
        }
    }

    @Test fun torEngagesAlone() {
        val a = EngagedCores.forKind(VpnManager.KIND_TOR)
        assertEquals(
            listOf("tor", EngagedCores.FRONT_BRIDGE, EngagedCores.TUN_BRIDGE),
            a.engaged,
        )
    }

    @Test fun xrayHasNoFrontBridge() {
        val a = EngagedCores.forKind(VpnManager.KIND_XRAY)
        assertEquals(listOf("xray", EngagedCores.TUN_BRIDGE), a.engaged)
        assertEquals(
            listOf("xray"),
            EngagedCores.forKind(VpnManager.KIND_XRAY, proxyOnly = true).engaged,
        )
    }

    @Test fun ownTunEnginesGetNoBridge() {
        for (kind in listOf(
            VpnManager.KIND_SINGBOX,
            VpnManager.KIND_OPENCONNECT,
            VpnManager.KIND_IKEV2,
        )) {
            assertEquals(listOf(kind), EngagedCores.forKind(kind).engaged)
        }
    }

    @Test fun proxyOnlyDropsTunBridgeOnly() {
        val a = EngagedCores.forKind(VpnManager.KIND_AETHER, proxyOnly = true)
        assertEquals(listOf("aether", EngagedCores.FRONT_BRIDGE), a.engaged)
    }

    @Test fun chainIsExactlyCarrierPlusExit() {
        val a = EngagedCores.forChain(
            innerKind = VpnManager.KIND_AETHER,
            outerKind = VpnManager.KIND_PSIPHON,
        )
        assertEquals(VpnManager.KIND_PSIPHON, a.carrier)
        assertEquals(VpnManager.KIND_AETHER, a.exit)
        assertEquals(
            listOf(
                "psiphon", "aether",
                EngagedCores.FRONT_BRIDGE, EngagedCores.TUN_BRIDGE,
            ),
            a.engaged,
        )
        assertFalse(a.engaged.contains(VpnManager.KIND_GEPH))
    }

    @Test fun chainXrayExitThroughAetherCarrier() {
        val a = EngagedCores.forChain(
            innerKind = VpnManager.KIND_XRAY,
            outerKind = VpnManager.KIND_AETHER,
        )
        assertEquals(VpnManager.KIND_AETHER, a.carrier)
        assertEquals(VpnManager.KIND_XRAY, a.exit)
        // No front bridge: the Xray exit is the routing core itself.
        assertFalse(a.engaged.contains(EngagedCores.FRONT_BRIDGE))
        assertEquals(listOf("aether", "xray", EngagedCores.TUN_BRIDGE), a.engaged)
    }

    @Test fun switchStopsEveryUnrelatedCore() {
        val running = listOf(
            VpnManager.KIND_XRAY, VpnManager.KIND_PSIPHON,
            EngagedCores.FRONT_BRIDGE, EngagedCores.TUN_BRIDGE,
        )
        val next = EngagedCores.forKind(VpnManager.KIND_GEPH)
        assertEquals(
            setOf(VpnManager.KIND_XRAY, VpnManager.KIND_PSIPHON),
            EngagedCores.stopSet(running, next),
        )
    }
}
