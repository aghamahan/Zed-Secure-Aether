package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.domain.config.AetherProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AetherEmptyConfigTest {
    @Test fun emptyConfigHasNoExitLock() {
        // 3.4.11: a plain/empty Aether config connects directly, as
        // before 3.4.2; "!IR" must not be the silent default.
        assertEquals(AetherProfile.EXIT_ANY, AetherProfile().exitCountry)
    }

    @Test fun defaultLockedEmptyConfigMigrates() {
        assertTrue(
            AetherProfile.isEmptyConfigWithDefaultExit(
                AetherProfile(exitCountry = AetherProfile.EXIT_ANY_NOT_IR),
            ),
        )
    }

    @Test fun explicitCountryLockNeverMigrates() {
        assertFalse(
            AetherProfile.isEmptyConfigWithDefaultExit(
                AetherProfile(exitCountry = "DE"),
            ),
        )
        assertFalse(
            AetherProfile.isEmptyConfigWithDefaultExit(
                AetherProfile(
                    exitCountry = AetherProfile.EXIT_ANY_NOT_IR,
                    endpoint = "1.2.3.4:443",
                ),
            ),
        )
        assertFalse(
            AetherProfile.isEmptyConfigWithDefaultExit(
                AetherProfile(
                    exitCountry = AetherProfile.EXIT_ANY_NOT_IR,
                    team = "example",
                ),
            ),
        )
    }
}
