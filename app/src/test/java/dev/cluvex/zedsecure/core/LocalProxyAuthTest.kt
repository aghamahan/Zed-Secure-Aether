package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.domain.config.LocalProxyAuth
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalProxyAuthTest {
    @Test fun freshRandomTokenPerBegin() {
        val a = LocalProxyAuth.begin()
        val b = LocalProxyAuth.begin()
        assertTrue(a.pass.length >= 44) // >=32 random bytes of entropy
        assertTrue(a.user != b.user || a.pass != b.pass)
        LocalProxyAuth.end()
    }
    @Test fun xrayInboundRequiresPassword() {
        val cred = LocalProxyAuth.Credentials("ztest", "secret-token")
        val json = """{"inbounds":[{"tag":"socks-in","protocol":"socks","port":10808,"settings":{}}]}"""
        val out = LocalProxyAuth.secureXray(json, cred, 10808)
        assertTrue(out.contains("\"auth\":\"password\""))
        assertTrue(out.contains("secret-token"))
        assertFalse(out.contains("\"auth\":\"noauth\""))
    }
    @Test fun singBoxInboundHasUsers() {
        val cred = LocalProxyAuth.Credentials("ztest", "secret-token")
        val json = """{"inbounds":[{"tag":"zed-local","type":"mixed","listen":"127.0.0.1","listen_port":10808}]}"""
        val out = LocalProxyAuth.secureSingBox(json, cred)
        assertTrue(out.contains("secret-token"))
    }
}
