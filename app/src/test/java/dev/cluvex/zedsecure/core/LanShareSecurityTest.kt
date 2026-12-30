package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import dev.cluvex.zedsecure.domain.config.lanShare
import dev.cluvex.zedsecure.domain.model.AppSettings
import org.junit.Assert.assertNull
import org.junit.Assert.assertNotNull
import org.junit.Test

class LanShareSecurityTest {
    @Test
    fun `lan sharing is off by default and weak passwords fail closed`() {
        assertNull(AppSettings().lanShare())
        assertNull(
            AppSettings(
                proxySharing = true,
                socksUsername = "zed",
                socksPassword = "short",
                lanShareAuth = false,
            ).lanShare(),
        )
        assertNotNull(
            AppSettings(
                proxySharing = true,
                socksUsername = "zed",
                socksPassword = "0123456789abcdef",
                lanShareAuth = false,
            ).lanShare("192.168.1.5"),
        )
    }

    @Test
    fun `builder rejects unauthenticated lan inbound`() {
        val weak = XrayJsonBuilder.LanShare(
            port = 10808,
            username = "zed",
            password = "0123456789abcdef",
            udp = false,
            auth = false,
        )
        org.junit.Assert.assertFalse(weak.isUsable)
    }
}
