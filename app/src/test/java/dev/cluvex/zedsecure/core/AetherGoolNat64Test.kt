package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.domain.config.AetherProfile
import dev.cluvex.zedsecure.domain.model.AppSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * 3.4.17: explicit exit in a NAT64 country uses the core's own
 * gool+nat64 method (`aether --gool --nat64 US`, core help
 * v2.5.0) with no helper tunnel. Everything else keeps its
 * proven path: empty config direct, "!IR"/other countries
 * steering, explicit MASQUE never silently overridden.
 */
class AetherGoolNat64Test {
    @Test fun nat64CountriesUseGool() {
        for (cc in listOf("US", "NL", "GB", "FI", "us")) {
            assertEquals(
                cc.uppercase(),
                AetherProfile.goolNat64Country(AetherProfile(exitCountry = cc)),
            )
        }
        assertEquals(
            "US",
            AetherProfile.goolNat64Country(
                AetherProfile(
                    protocol = AetherProfile.PROTOCOL_GOOL,
                    protocolExplicit = true,
                    exitCountry = "US",
                ),
            ),
        )
    }

    @Test fun emptyAndNotIrAndOtherCountriesDoNot() {
        assertNull(AetherProfile.goolNat64Country(AetherProfile()))
        assertNull(
            AetherProfile.goolNat64Country(
                AetherProfile(exitCountry = AetherProfile.EXIT_ANY_NOT_IR),
            ),
        )
        assertNull(AetherProfile.goolNat64Country(AetherProfile(exitCountry = "DE")))
        assertNull(AetherProfile.goolNat64Country(AetherProfile(exitCountry = "IR")))
    }

    @Test fun explicitMasqueStillUsesNat64WireGuardAndTeamDoNot() {
        // 3.4.25: saving the sheet sets protocolExplicit; that
        // must not gate US/NL/GB/FI behind a helper again.
        for (cc in listOf("US", "NL", "GB", "FI")) {
            assertEquals(cc, AetherProfile.goolNat64Country(
                AetherProfile(exitCountry = cc, protocolExplicit = true)))
        }
        assertNull(
            AetherProfile.goolNat64Country(
                AetherProfile(
                    protocol = AetherProfile.PROTOCOL_WG,
                    exitCountry = "US",
                ),
            ),
        )
        assertNull(
            AetherProfile.goolNat64Country(
                AetherProfile(exitCountry = "US", team = "example"),
            ),
        )
    }

    @Test fun notIrUsesNlNat64Fallback() {
        assertEquals("NL", AetherProfile.notIrNat64Country(
            AetherProfile(exitCountry = AetherProfile.EXIT_ANY_NOT_IR)))
        assertNull(AetherProfile.notIrNat64Country(AetherProfile()))
        assertNull(AetherProfile.notIrNat64Country(
            AetherProfile(exitCountry = "US")))
        // explicit MASQUE still native NL; WG / team own path
        assertEquals("NL", AetherProfile.notIrNat64Country(AetherProfile(
            exitCountry = AetherProfile.EXIT_ANY_NOT_IR, protocolExplicit = true)))
        assertNull(AetherProfile.notIrNat64Country(AetherProfile(
            exitCountry = AetherProfile.EXIT_ANY_NOT_IR,
            protocol = AetherProfile.PROTOCOL_WG)))
        assertNull(AetherProfile.notIrNat64Country(AetherProfile(
            exitCountry = AetherProfile.EXIT_ANY_NOT_IR, team = "example")))
    }

    @Test fun screenshotsBlockedByDefault() {
        assertFalse(AppSettings().allowScreenshots)
    }
}
