package dev.cluvex.zedsecure.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Security340Test {
    @Test
    fun `auto fallback chain is fail closed and never direct`() {
        assertEquals(
            FallbackStage.PSIPHON_CHAIN,
            AutoFallback.next(FallbackStage.AETHER, true, false, false, true, true, true),
        )
        assertEquals(
            FallbackStage.GEPH,
            AutoFallback.next(FallbackStage.PSIPHON_CHAIN, true, false, false, true, true, true),
        )
        // No holding TUN: Geph must not start (broker would see real IP).
        assertEquals(
            FallbackStage.GIVE_UP,
            AutoFallback.next(FallbackStage.PSIPHON_CHAIN, true, false, false, true, true, false),
        )
        // User stop / established / disabled: never escalate.
        assertEquals(
            FallbackStage.GIVE_UP,
            AutoFallback.next(FallbackStage.AETHER, true, true, false, true, true, true),
        )
        assertEquals(
            FallbackStage.GIVE_UP,
            AutoFallback.next(FallbackStage.AETHER, false, false, false, true, true, true),
        )
        assertEquals(
            FallbackStage.GIVE_UP,
            AutoFallback.next(FallbackStage.GEPH, true, false, false, true, true, true),
        )
    }

    @Test
    fun `encrypted backup round trip and wrong password fails closed`() {
        val plain = """{"zedsecureBackup":1,"profiles":[]}"""
        val encrypted = dev.cluvex.zedsecure.crypto.BackupCrypto
            .encrypt(plain, "correct horse battery".toCharArray())
        assertTrue(dev.cluvex.zedsecure.crypto.BackupCrypto.isEncrypted(encrypted))
        assertTrue(!encrypted.contains("profiles"))
        assertEquals(
            plain,
            dev.cluvex.zedsecure.crypto.BackupCrypto
                .decrypt(encrypted, "correct horse battery".toCharArray()),
        )
        assertNull(
            dev.cluvex.zedsecure.crypto.BackupCrypto
                .decrypt(encrypted, "wrong password here".toCharArray()),
        )
        assertNotNull(encrypted)
    }

    @Test
    fun `fallback indicator is visible and clears on connect`() {
        dev.cluvex.zedsecure.core.VpnManager.onFallback("Geph")
        val during = dev.cluvex.zedsecure.core.VpnManager.status.value
        assertEquals("Geph", during.fallbackStage)
        assertEquals(
            dev.cluvex.zedsecure.domain.model.ConnectionState.Reconnecting,
            during.state,
        )
        dev.cluvex.zedsecure.core.VpnManager.onConnected("x")
        assertNull(dev.cluvex.zedsecure.core.VpnManager.status.value.fallbackStage)
    }

    @Test
    fun `expected signing certificate is pinned`() {
        assertEquals(64, SecurityGuard.EXPECTED_CERT_SHA256.length)
        assertTrue(SecurityGuard.EXPECTED_CERT_SHA256.all { it in '0'..'9' || it in 'a'..'f' })
    }
}
