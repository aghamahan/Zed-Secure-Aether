package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.domain.config.ConfigSanitizer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ConfigSanitizer345Test {
    @Test fun exposedInboundPinnedLoopback() {
        val root = Json.parseToJsonElement(
            """{"inbounds":[{"protocol":"socks","listen":"0.0.0.0","port":1080}],"outbounds":[]}""",
        ) as JsonObject
        val out = ConfigSanitizer.xray(root).toString()
        assertTrue(out.contains("127.0.0.1"))
        assertTrue(!out.contains("0.0.0.0"))
    }
    @Test fun weakCryptoRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            ConfigSanitizer.validateText("cipher BF-CBC auth MD5")
        }
    }
    @Test fun allowInsecureNeedsConfirmation() {
        assertThrows(IllegalArgumentException::class.java) {
            ConfigSanitizer.validateText("""{"allowInsecure":true}""")
        }
        ConfigSanitizer.validateText("""{"allowInsecure":true}""", allowInsecureConfirmed = true)
    }
    @Test fun readinessEvidenceGate() {
        assertTrue(TunnelReadiness.accepts(TunnelReadiness.Evidence(10, true, 3, 3, 7, 7)))
        assertEquals(false, TunnelReadiness.accepts(TunnelReadiness.Evidence(10, false, 3, 3, 7, 7)))
        assertEquals(false, TunnelReadiness.accepts(TunnelReadiness.Evidence(0, true, 3, 3, 7, 7)))
        assertEquals(false, TunnelReadiness.accepts(TunnelReadiness.Evidence(10, true, 3, 4, 7, 7)))
        assertEquals(false, TunnelReadiness.accepts(TunnelReadiness.Evidence(10, true, 3, 3, 7, 8)))
    }
}
