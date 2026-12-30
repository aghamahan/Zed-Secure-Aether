package dev.cluvex.zedsecure.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AetherFailureSignalTest {
    @Test fun exitRejected() {
        assertEquals(
            AetherFailureSignal.Kind.EXIT_REJECTED,
            AetherFailureSignal.classify(
                "WARN aether::exitloc [-] exit location IR rejected (exit must not be in IR)",
            ),
        )
        // Paired line per attempt must not double-count.
        assertNull(
            AetherFailureSignal.classify(
                "MASQUE tunnel ended: exit location IR does not satisfy the requested policy; reconnecting",
            ),
        )
    }

    @Test fun pinMismatch() {
        assertEquals(
            AetherFailureSignal.Kind.PIN_MISMATCH,
            AetherFailureSignal.classify(
                "WARN aether::tls [-] tls pin: the gateway's key abc is none of the keys aether pins",
            ),
        )
    }

    @Test fun bootstrapRefused() {
        assertEquals(
            AetherFailureSignal.Kind.BOOTSTRAP_REFUSED,
            AetherFailureSignal.classify(
                "MASQUE tunnel ended: masque: handoff: the bootstrap tunnel to x:8095 failed: the upstream proxy refused the request with code 1; reconnecting",
            ),
        )
    }

    @Test fun thresholds() {
        // Direct relaunch exit country cannot change: terminal at 1.
        assertEquals(1, AetherFailureSignal.threshold(AetherFailureSignal.Kind.EXIT_REJECTED, true))
        assertEquals(2, AetherFailureSignal.threshold(AetherFailureSignal.Kind.EXIT_REJECTED, false))
        assertEquals(3, AetherFailureSignal.threshold(AetherFailureSignal.Kind.PIN_MISMATCH, true))
        assertEquals(2, AetherFailureSignal.threshold(AetherFailureSignal.Kind.BOOTSTRAP_REFUSED, false))
    }

    @Test fun registrationTimeout() {
        // Device log 3.4.37: gool registration silent in NL.
        assertEquals(
            AetherFailureSignal.Kind.REGISTRATION_TIMEOUT,
            AetherFailureSignal.classify(
                "WARN aether::account [!] registration retry 1/4 by api.cloudflareclient.com in 0.7s: api: registration: api: api.devices.cloudflare.com did not answer within 20s",
            ),
        )
        assertEquals(
            AetherFailureSignal.Kind.REGISTRATION_TIMEOUT,
            AetherFailureSignal.classify(
                "registration retry 2/4: the upstream proxy at 127.0.0.1:45131 did not answer in time",
            ),
        )
        assertEquals(2, AetherFailureSignal.threshold(AetherFailureSignal.Kind.REGISTRATION_TIMEOUT, true))
        // 3.4.49: single explicit NAT64 country keeps core retries.
        assertEquals(
            99,
            AetherFailureSignal.threshold(
                AetherFailureSignal.Kind.REGISTRATION_TIMEOUT, true,
                singleNat64Country = true,
            ),
        )
    }

    @Test fun ordinaryLinesIgnored() {
        assertNull(AetherFailureSignal.classify("[+] exit location DE"))
        assertNull(AetherFailureSignal.classify("tls pin: the gateway's key is the pinned one"))
        assertNull(AetherFailureSignal.classify("MASQUE tunnel validated"))
    }
}
