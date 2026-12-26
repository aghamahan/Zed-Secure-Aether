package dev.cluvex.zedsecure.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import javax.crypto.KeyGenerator

class SecretBoxTest {
    private fun key() = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    @Test
    fun `aes gcm round trip hides plaintext`() {
        val plain = "wireguard-private-key-material".encodeToByteArray()
        val sealed = SecretBox.sealBytes(plain, "configs:profiles", key())
        assertFalse(sealed.decodeToString().contains("wireguard"))
    }

    @Test
    fun `aad mismatch and tampering fail closed`() {
        val key = key()
        val sealed = SecretBox.sealBytes("secret".encodeToByteArray(), "a", key)
        assertArrayEquals("secret".encodeToByteArray(), SecretBox.openBytes(sealed, "a", key))
        runCatching { SecretBox.openBytes(sealed, "b", key) }
            .onSuccess { throw AssertionError("AAD mismatch must fail") }
        val tampered = sealed.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 1).toByte() }
        runCatching { SecretBox.openBytes(tampered, "a", key) }
            .onSuccess { throw AssertionError("tampered ciphertext must fail") }
    }
}
