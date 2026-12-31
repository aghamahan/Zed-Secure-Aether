package dev.cluvex.zedsecure.crypto

import dev.cluvex.zedsecure.platform.rustBrainCall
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

    // Rust-first (3.4.56, op m15_backup_password) and
    // Rust-first (3.4.56, op extra12b_encrypted_backup_decide): password length and
    // envelope metadata/lengths only; the password, salt, IV and
    // ciphertext body never cross (dummy base64 of the same
    // encoded length stands in for each field). A validated Rust
    // decision drives the accept/reject branch; null/malformed/
    // mismatched wire falls back to the exact Kotlin checks.
    private fun rustFields(op: String, input: String): Map<String, String>? {
        val out = rustBrainCall(op, input) ?: return null
        val fields = mutableMapOf<String, String>()
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                return null
            }
        }
        return fields
    }

    actual fun encrypt(plaintext: String, password: CharArray): String {
        val kotlinAccepted = password.size >= MIN_PASSWORD
        val rustPassword = rustFields(
            "m15_backup_password",
            "passwordLength=${password.size}",
        )?.takeIf {
            it == mapOf(
                "accepted" to if (kotlinAccepted) "1" else "0",
                "minPasswordLength" to MIN_PASSWORD.toString(),
            )
        }
        require(kotlinAccepted && (rustPassword == null ||
            rustPassword.getValue("accepted") == "1")
        ) { "backup password too short" }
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
        fun fieldOrNull(name: String): String? =
            Regex("\"$name\"\\s*:\\s*\"([^\"]+)\"").find(text)?.groupValues?.get(1)
        fun field(name: String): String = fieldOrNull(name) ?: error("missing $name")
        // Fail-closed envelope gate: version/KDF/iterations and
        // decoded field lengths must match what encrypt() writes;
        // a validated Rust reject returns null without decrypting.
        // Kotlin previously ignored the metadata fields, so this
        // only refuses envelopes this app never produced.
        val saltText = fieldOrNull("salt")
        val ivText = fieldOrNull("iv")
        val bodyText = fieldOrNull("body")
        fun decodedLen(value: String?): Int? =
            value?.let { runCatching { Base64.decode(it).size }.getOrNull() }
        val version = Regex("\"$MARK\"\\s*:\\s*(-?\\d+)")
            .find(text)?.groupValues?.get(1)?.toIntOrNull()
        val kdf = fieldOrNull("kdf")
        val iterations = Regex("\"iterations\"\\s*:\\s*(-?\\d+)")
            .find(text)?.groupValues?.get(1)?.toIntOrNull()
        val lens = listOf(decodedLen(saltText), decodedLen(ivText), decodedLen(bodyText))
        val kotlinDecision = when {
            !text.contains("\"$MARK\"") -> "not_encrypted_backup"
            version != 1 -> "reject_unsupported_version"
            kdf != "PBKDF2-HMAC-SHA256" -> "reject_unknown_kdf"
            iterations != ITERATIONS -> "reject_unexpected_iterations"
            lens.any { it == null } -> "reject_corrupt_field"
            lens[0] != 16 || lens[1] != 12 || (lens[2] ?: 0) < 16 ->
                "reject_corrupt_lengths"
            else -> "ready_for_kotlin_decrypt"
        }
        fun dummy(value: String?): String? {
            if (value == null) return null
            val trimmed = value.trim()
            val pad = trimmed.takeLastWhile { it == '=' }.length
            return if (decodedLen(value) == null) {
                "!"
            } else {
                "A".repeat((trimmed.length - pad).coerceAtLeast(0)) + "=".repeat(pad)
            }
        }
        val synthetic = buildString {
            append('{')
            if (text.contains("\"$MARK\"")) {
                append("\"$MARK\":").append(version ?: 0).append(',')
            }
            kdf?.let { append("\"kdf\":\"").append(it).append("\",") }
            iterations?.let { append("\"iterations\":").append(it).append(',') }
            dummy(saltText)?.let { append("\"salt\":\"").append(it).append("\",") }
            dummy(ivText)?.let { append("\"iv\":\"").append(it).append("\",") }
            dummy(bodyText)?.let { append("\"body\":\"").append(it).append("\",") }
            if (last() == ',') deleteCharAt(lastIndex)
            append('}')
        }
        val kotlinWouldTry =
            if (saltText != null && ivText != null && bodyText != null) "1" else "0"
        val expected = when (kotlinDecision) {
            "not_encrypted_backup" -> mapOf(
                "decision" to kotlinDecision,
                "kotlinWouldTry" to "0",
            )
            "ready_for_kotlin_decrypt" -> mapOf(
                "decision" to kotlinDecision,
                "kotlinWouldTry" to "1",
                "saltBytes" to lens[0].toString(),
                "ivBytes" to lens[1].toString(),
                "bodyBytes" to lens[2].toString(),
                "failClosed" to "1",
            )
            else -> mapOf(
                "decision" to kotlinDecision,
                "kotlinWouldTry" to kotlinWouldTry,
                "failClosed" to "1",
            )
        }
        val decision = rustFields("extra12b_encrypted_backup_decide", synthetic)
            ?.takeIf { it == expected }?.get("decision") ?: kotlinDecision
        if (decision != "ready_for_kotlin_decrypt") return@runCatching null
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
