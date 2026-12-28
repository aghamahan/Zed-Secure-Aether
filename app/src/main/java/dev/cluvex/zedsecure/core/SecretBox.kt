package dev.cluvex.zedsecure.core

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * AES-256-GCM envelope for sensitive values at rest.
 *
 * The wrapping key is generated inside Android Keystore and is
 * non-exportable. StrongBox is requested when the device offers it and
 * the platform TEE/keystore is the documented fallback. There is no
 * plaintext fallback: callers must fail closed if sealing fails.
 */
object SecretBox {
    const val PREFIX = "enc:v1:"
    private const val KEY_ALIAS = "zedsecure_at_rest_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128

    fun isSealed(value: String?): Boolean = value?.startsWith(PREFIX) == true

    fun seal(plain: String, aad: String): String {
        if (plain.isEmpty()) return plain
        val bytes = plain.encodeToByteArray()
        try {
            return PREFIX + Base64.encodeToString(sealBytes(bytes, aad, key()), Base64.NO_WRAP)
        } finally {
            bytes.fill(0)
        }
    }

    fun open(stored: String, aad: String): String {
        if (!isSealed(stored)) return stored
        val payload = Base64.decode(stored.removePrefix(PREFIX), Base64.NO_WRAP)
        val plain = openBytes(payload, aad, key())
        try {
            return plain.decodeToString()
        } finally {
            plain.fill(0)
            payload.fill(0)
        }
    }

    internal fun sealBytes(plain: ByteArray, aad: String, key: SecretKey): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(aad.encodeToByteArray())
        val iv = cipher.iv
        require(iv.size == IV_BYTES) { "unexpected GCM IV size" }
        return iv + cipher.doFinal(plain)
    }

    internal fun openBytes(payload: ByteArray, aad: String, key: SecretKey): ByteArray {
        require(payload.size > IV_BYTES) { "sealed value is truncated" }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(
            Cipher.DECRYPT_MODE,
            key,
            GCMParameterSpec(TAG_BITS, payload.copyOfRange(0, IV_BYTES)),
        )
        cipher.updateAAD(aad.encodeToByteArray())
        return cipher.doFinal(payload.copyOfRange(IV_BYTES, payload.size))
    }

    @Synchronized
    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey?.let { return it }
        return generateKey(strongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
            ?: generateKey(strongBox = false)
            ?: error("Android Keystore could not create the at-rest key")
    }

    private fun generateKey(strongBox: Boolean): SecretKey? = try {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .apply {
                if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    setIsStrongBoxBacked(true)
                }
            }
            .build()
        generator.init(spec)
        generator.generateKey()
    } catch (_: StrongBoxUnavailableException) {
        null
    }
}
