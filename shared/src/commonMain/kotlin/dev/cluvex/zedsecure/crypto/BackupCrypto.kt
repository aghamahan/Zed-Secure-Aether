package dev.cluvex.zedsecure.crypto

/**
 * Encrypted backup export (3.4.0): AES-256-GCM under a key
 * derived from a user password with PBKDF2-HMAC-SHA256
 * (210k iterations, random salt). A backup file must never
 * carry server keys in plaintext. Wrong password or tampering
 * fails closed (GCM tag).
 */
expect object BackupCrypto {
    fun encrypt(plaintext: String, password: CharArray): String
    fun isEncrypted(text: String): Boolean
    fun decrypt(text: String, password: CharArray): String?
}
