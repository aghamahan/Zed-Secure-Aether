package dev.cluvex.zedsecure.crypto

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

@OptIn(ExperimentalEncodingApi::class)
actual object BackupCrypto {
    private const val MARK = "zedsecureEncryptedBackup"
    private const val ITERATIONS = 210_000
    private const val MIN_PASSWORD = 12

    actual fun encrypt(plaintext: String, password: CharArray): String {
        require(password.size >= MIN_PASSWORD) { "backup password too short" }
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(password, salt), GCMParameterSpec(128, iv))
        cipher.updateAAD(MARK.toByteArray(Charsets.US_ASCII))
        val body = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return """{"$MARK":1,"kdf":"PBKDF2-HMAC-SHA256","iterations":$ITERATIONS,""" +
            """"salt":"${Base64.encode(salt)}","iv":"${Base64.encode(iv)}","body":"${Base64.encode(body)}"}"""
    }

    actual fun isEncrypted(text: String): Boolean = text.contains("\"$MARK\"")

    actual fun decrypt(text: String, password: CharArray): String? = runCatching {
        fun field(name: String): String =
            Regex("\"$name\"\\s*:\\s*\"([^\"]+)\"").find(text)?.groupValues?.get(1)
                ?: error("missing $name")
        val salt = Base64.decode(field("salt"))
        val iv = Base64.decode(field("iv"))
        val body = Base64.decode(field("body"))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(password, salt), GCMParameterSpec(128, iv))
        cipher.updateAAD(MARK.toByteArray(Charsets.US_ASCII))
        String(cipher.doFinal(body), Charsets.UTF_8)
    }.getOrNull()

    private fun key(password: CharArray, salt: ByteArray): SecretKeySpec {
        val spec = PBEKeySpec(password, salt, ITERATIONS, 256)
        val raw = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(spec).encoded
        spec.clearPassword()
        return SecretKeySpec(raw, "AES")
    }
}
