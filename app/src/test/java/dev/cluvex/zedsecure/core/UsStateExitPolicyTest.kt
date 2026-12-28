package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.domain.config.UsStateExitPolicy
import dev.cluvex.zedsecure.domain.config.UsStateExitPolicy.Decision
import dev.cluvex.zedsecure.domain.config.UsStates
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * 3.4.18: device log — gool+nat64 landed on ORD (Chicago, US)
 * twice, the app killed the healthy US tunnel hunting Atlanta
 * and ended offline. A state is a preference, never a reason to
 * drop a proven US exit; a non-US exit is always rejected.
 */
class UsStateExitPolicyTest {
    @Test fun matchingColoAccepted() {
        assertEquals(
            Decision.ACCEPT_MATCH,
            UsStateExitPolicy.decide("GA", "US", "ATL", attempt = 1, otherUsSeen = 0),
        )
        assertEquals(
            Decision.ACCEPT_MATCH,
            UsStateExitPolicy.decide("TX", "US", "DFW", attempt = 1, otherUsSeen = 0),
        )
    }

    @Test fun otherUsColoRetriesOnceThenAccepted() {
        // First ORD while wanting Atlanta: one bounded retry.
        assertEquals(
            Decision.RETRY_STATE,
            UsStateExitPolicy.decide("GA", "US", "ORD", attempt = 1, otherUsSeen = 0),
        )
        // ORD again: colo is stable, keep the healthy US exit.
        assertEquals(
            Decision.ACCEPT_OTHER_US,
            UsStateExitPolicy.decide("GA", "US", "ORD", attempt = 2, otherUsSeen = 1),
        )
        // Attempts exhausted: still accept US, never fail offline.
        assertEquals(
            Decision.ACCEPT_OTHER_US,
            UsStateExitPolicy.decide(
                "GA", "US", "ORD",
                attempt = UsStateExitPolicy.MAX_ATTEMPTS, otherUsSeen = 0,
            ),
        )
    }

    @Test fun nonUsAlwaysRejected() {
        for (loc in listOf("IR", "DE", "NL", "GB")) {
            assertEquals(
                Decision.REJECT_NON_US,
                UsStateExitPolicy.decide("GA", loc, "ATL", attempt = 1, otherUsSeen = 0),
            )
            assertEquals(
                Decision.REJECT_NON_US,
                UsStateExitPolicy.decide(
                    "GA", loc, null,
                    attempt = UsStateExitPolicy.MAX_ATTEMPTS, otherUsSeen = 5,
                ),
            )
        }
    }

    @Test fun closedProbeReprobes() {
        assertEquals(
            Decision.PROBE_AGAIN,
            UsStateExitPolicy.decide("GA", null, null, attempt = 1, otherUsSeen = 0),
        )
        assertEquals(
            Decision.PROBE_AGAIN,
            UsStateExitPolicy.decide("GA", "", null, attempt = 1, otherUsSeen = 0),
        )
    }

    @Test fun strictStateRejectsOtherUsAfterBoundedRetries() {
        assertEquals(
            Decision.RETRY_STATE,
            UsStateExitPolicy.decide(
                "GA", "US", "ORD", attempt = 1, otherUsSeen = 0, strict = true,
            ),
        )
        assertEquals(
            Decision.REJECT_STATE_STRICT,
            UsStateExitPolicy.decide(
                "GA", "US", "ORD",
                attempt = UsStateExitPolicy.MAX_ATTEMPTS, otherUsSeen = 2,
                strict = true,
            ),
        )
        assertEquals(
            Decision.ACCEPT_MATCH,
            UsStateExitPolicy.decide(
                "GA", "US", "ATL", attempt = 1, otherUsSeen = 0, strict = true,
            ),
        )
    }

    @Test fun labelsAreCityDashState() {
        assertEquals("Atlanta — Georgia", UsStates.byCode("GA")?.name)
        assertEquals("Chicago — Illinois", UsStates.byCode("IL")?.name)
        assertEquals("Dallas — Texas", UsStates.byCode("TX")?.name)
        assertEquals("Chicago — Illinois (ORD)", UsStates.coloLabel("ORD"))
        assertEquals("Atlanta — Georgia (ATL)", UsStates.coloLabel("ATL"))
        assertEquals("Dallas — Texas (DFW)", UsStates.coloLabel("DFW"))
        // Unknown colo: bare code, never an invented city.
        assertEquals("XYZ", UsStates.coloLabel("XYZ"))
    }
}
