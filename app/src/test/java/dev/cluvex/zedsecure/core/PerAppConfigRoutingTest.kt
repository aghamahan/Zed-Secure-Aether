package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.domain.config.PerAppConfigRouting
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.VpnProfile
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class PerAppConfigRoutingTest {
    private fun socksProfile(id: String, host: String) = VpnProfile(
        id = id,
        name = id,
        protocol = "socks",
        address = host,
        port = 1080,
        transportLabel = "SOCKS",
        source = ProfileSource.Link("socks://user:pass@$host:1080#$id"),
        addedAt = 0L,
    )

    @Test
    fun `each assigned app gets its own exit and there is no direct outbound`() {
        val default = socksProfile("default", "198.51.100.1")
        val insta = socksProfile("insta", "198.51.100.2")
        val telegram = socksProfile("telegram", "198.51.100.3")
        val byId = mapOf(default.id to default, insta.id to insta, telegram.id to telegram)
        val json = PerAppConfigRouting.build(
            defaultProfile = default,
            routes = mapOf(
                "com.instagram.android" to insta.id,
                "org.telegram.messenger" to telegram.id,
            ),
            profiles = { byId[it] },
        )
        assertTrue(json.contains("com.instagram.android"))
        assertTrue(json.contains("org.telegram.messenger"))
        assertTrue(json.contains("198.51.100.1"))
        assertTrue(json.contains("198.51.100.2"))
        assertTrue(json.contains("198.51.100.3"))
        assertTrue(json.contains("hijack-dns"))
        // Fail-closed: no direct/freedom exit anywhere in the config.
        assertFalse(json.contains("\"direct\""))
        assertFalse(json.contains("freedom"))
    }

    @Test
    fun `unsupported profile fails closed instead of using the default exit`() {
        val default = socksProfile("default", "198.51.100.1")
        val tor = VpnProfile(
            id = "tor",
            name = "Tor",
            protocol = "tor",
            address = "",
            port = 0,
            transportLabel = "Tor",
            source = ProfileSource.Tor,
            addedAt = 0L,
        )
        try {
            PerAppConfigRouting.build(
                defaultProfile = default,
                routes = mapOf("com.example.app" to tor.id),
                profiles = { if (it == tor.id) tor else null },
            )
            fail("expected Unsupported")
        } catch (e: PerAppConfigRouting.Unsupported) {
            assertTrue(e.profileName == "Tor")
        }
        assertFalse(PerAppConfigRouting.supports(tor))
        assertTrue(PerAppConfigRouting.supports(default))
    }

    @Test
    fun `missing assigned profile fails closed`() {
        val default = socksProfile("default", "198.51.100.1")
        try {
            PerAppConfigRouting.build(
                defaultProfile = default,
                routes = mapOf("com.example.app" to "deleted-id"),
                profiles = { null },
            )
            fail("expected Unsupported")
        } catch (e: PerAppConfigRouting.Unsupported) {
            assertTrue(e.profileName == "deleted-id")
        }
    }
}
