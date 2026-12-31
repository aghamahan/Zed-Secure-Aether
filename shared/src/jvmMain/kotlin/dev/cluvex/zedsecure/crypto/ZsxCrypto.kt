package dev.cluvex.zedsecure.crypto

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.io.encoding.Base64
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlin.io.encoding.ExperimentalEncodingApi

@OptIn(ExperimentalEncodingApi::class)
actual object ZsxCrypto {
    private val MAGIC = "ZSX1".toByteArray(Charsets.US_ASCII)
    private const val LEGACY_VERSION: Byte = 1
    private const val VERSION: Byte = 2
    private const val NONCE_LEN = 12
    private const val TAG_BITS = 128
    private const val KEY_LEN = 32

    private const val ARGON_MEM_KIB = 65_536
    private const val ARGON_ITERATIONS = 3
    private const val ARGON_PARALLELISM = 1

    private const val CFG_AAD = "zsx-cfg-v1"

    private val openKey: ByteArray =
        MessageDigest.getInstance("SHA-256").digest("ZedSecure .zsx v2".toByteArray(Charsets.US_ASCII))

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private val rng = SecureRandom()

    // Rust-first (3.4.56, op extra12b_zsx_header_decide) and
    // Rust-first (3.4.56, op extra12b_zsx_open_decide): header bytes, sizes, mode, expiry
    // and presence/KDF-parameter flags only; the password, salt
    // and config payload never cross. A validated Rust decision
    // drives the throw/proceed branch; null/malformed/mismatched
    // wire falls back to the exact Kotlin checks at each site.
    private fun rustDecision(op: String, input: String, expected: Map<String, String>): String? {
        val out = rustBrainCall(op, input) ?: return null
        val fields = mutableMapOf<String, String>()
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                return null
            }
        }
        return if (fields == expected) fields["decision"] else null
    }

    actual fun seal(request: ZsxSealRequest): ByteArray {
        val cfgNonce = randomBytes(NONCE_LEN)
        val mode: Int
        val kdf: ZsxKdf?
        val configKey: ByteArray
        if (request.password.isNullOrEmpty()) {
            mode = 0
            kdf = null
            configKey = openKey
        } else {
            mode = 1
            val salt = randomBytes(16)
            configKey = argon2(request.password, salt)
            kdf = ZsxKdf(Base64.encode(salt), ARGON_MEM_KIB, ARGON_ITERATIONS, ARGON_PARALLELISM)
        }

        val cfgCipher = aesGcmEncrypt(configKey, cfgNonce, CFG_AAD.toByteArray(), request.configPayload.toByteArray())

        val inner = ZsxInner(
            mode = mode,
            nameEn = request.nameEn,
            nameFa = request.nameFa,
            note = request.note,
            createdAt = System.currentTimeMillis(),
            expiresAt = request.expiresAt,
            kdf = kdf,
            cfgNonce = Base64.encode(cfgNonce),
            cfgCipher = Base64.encode(cfgCipher),
        )
        val innerBytes = json.encodeToString(ZsxInner.serializer(), inner).toByteArray()

        val outerNonce = randomBytes(NONCE_LEN)
        val outerCipher = aesGcmEncrypt(openKey, outerNonce, aad(), innerBytes)

        return MAGIC + byteArrayOf(VERSION) + outerNonce + outerCipher
    }

    actual fun peek(bytes: ByteArray): ZsxMetadata = readInner(bytes).let { inner ->
        ZsxMetadata(
            passwordProtected = inner.mode == 1,
            nameEn = inner.nameEn,
            nameFa = inner.nameFa,
            note = inner.note,
            createdAt = inner.createdAt,
            expiresAt = inner.expiresAt,
        )
    }

    actual fun open(bytes: ByteArray, password: String?): String {
        val inner = readInner(bytes)
        val now = System.currentTimeMillis()
        val expired = inner.expiresAt != null && now > inner.expiresAt
        val passwordPresent = !password.isNullOrEmpty()
        val kdf = inner.kdf
        val weakKdf = inner.mode == 1 && kdf != null &&
            (kdf.memKiB < ARGON_MEM_KIB || kdf.iterations < ARGON_ITERATIONS ||
                kdf.parallelism < ARGON_PARALLELISM)
        val kotlinDecision = when {
            expired -> "reject_expired"
            inner.mode == 1 && !passwordPresent -> "password_required"
            inner.mode == 1 && kdf == null -> "reject_tamper_missing_kdf"
            weakKdf -> "reject_weak_kdf_params"
            inner.mode == 1 -> "ready_for_kotlin_open_password"
            else -> "ready_for_kotlin_open_openkey"
        }
        val expected = when (kotlinDecision) {
            "ready_for_kotlin_open_password" -> mapOf(
                "decision" to kotlinDecision,
                "passwordProtected" to "1",
                "failClosed" to "1",
            )
            "ready_for_kotlin_open_openkey" -> mapOf(
                "decision" to kotlinDecision,
                "passwordProtected" to "0",
                "modeOtherThanOne" to if (inner.mode != 0) "1" else "0",
                "failClosed" to "1",
            )
            else -> mapOf("decision" to kotlinDecision, "failClosed" to "1")
        }
        val decision = rustDecision(
            "extra12b_zsx_open_decide",
            "mode=${inner.mode}\nnowMs=$now" +
                "\nexpiresAtMs=${inner.expiresAt?.toString().orEmpty()}" +
                "\npasswordPresent=${if (passwordPresent) 1 else 0}" +
                "\nkdfPresent=${if (kdf != null) 1 else 0}" +
                (kdf?.let {
                    "\nkdfMemKiB=${it.memKiB}\nkdfIterations=${it.iterations}" +
                        "\nkdfParallelism=${it.parallelism}"
                } ?: ""),
            expected,
        ) ?: kotlinDecision
        when (decision) {
            "reject_expired" -> throw ZsxExpiredException()
            "password_required" -> throw ZsxPasswordRequiredException()
            "reject_tamper_missing_kdf", "reject_weak_kdf_params" ->
                throw ZsxTamperException()
        }

        val configKey: ByteArray = if (decision == "ready_for_kotlin_open_password") {
            argon2(password!!, Base64.decode(kdf!!.salt))
        } else {
            openKey
        }
        return try {
            val plain = aesGcmDecrypt(
                configKey,
                Base64.decode(inner.cfgNonce),
                CFG_AAD.toByteArray(),
                Base64.decode(inner.cfgCipher),
            )
            String(plain, Charsets.UTF_8)
        } catch (e: AEADBadTagException) {
            if (inner.mode == 1) throw ZsxWrongPasswordException() else throw ZsxTamperException()
        }
    }

    private fun readInner(bytes: ByteArray): ZsxInner {
        val kotlinDecision = when {
            bytes.size < MAGIC.size + 1 -> "reject_tamper_too_short"
            !bytes.copyOfRange(0, MAGIC.size).contentEquals(MAGIC) ->
                "reject_tamper_bad_magic"
            bytes[MAGIC.size] == LEGACY_VERSION -> "reject_legacy_version"
            bytes[MAGIC.size] != VERSION -> "reject_unsupported_version"
            bytes.size < MAGIC.size + 1 + NONCE_LEN + 16 -> "reject_tamper_truncated"
            else -> "ready_for_kotlin_outer_decrypt"
        }
        val headHex = bytes.take(5).joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        val expected = if (kotlinDecision == "ready_for_kotlin_outer_decrypt") {
            mapOf(
                "decision" to kotlinDecision,
                "version" to "2",
                "failClosed" to "1",
            )
        } else {
            mapOf("decision" to kotlinDecision, "failClosed" to "1")
        }
        val decision = rustDecision(
            "extra12b_zsx_header_decide",
            "headHex=$headHex\nsizeBytes=${bytes.size}",
            expected,
        ) ?: kotlinDecision
        when (decision) {
            "reject_tamper_too_short", "reject_tamper_bad_magic",
            "reject_tamper_truncated" -> throw ZsxTamperException()
            "reject_legacy_version" -> throw ZsxLegacyException()
            "reject_unsupported_version" -> throw ZsxVersionException()
        }
        val nonceStart = MAGIC.size + 1
        val outerNonce = bytes.copyOfRange(nonceStart, nonceStart + NONCE_LEN)
        val outerCipher = bytes.copyOfRange(nonceStart + NONCE_LEN, bytes.size)
        val innerBytes = try {
            aesGcmDecrypt(openKey, outerNonce, aad(), outerCipher)
        } catch (e: AEADBadTagException) {
            throw ZsxTamperException()
        }
        return try {
            json.decodeFromString(ZsxInner.serializer(), String(innerBytes, Charsets.UTF_8))
        } catch (e: Exception) {
            throw ZsxTamperException()
        }
    }

    private fun aad(): ByteArray = MAGIC + byteArrayOf(VERSION)

    private fun aesGcmEncrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(plain)
    }

    private fun aesGcmDecrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, cipherText: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(cipherText)
    }

    private fun argon2(password: String, salt: ByteArray): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withSalt(salt)
            .withMemoryAsKB(ARGON_MEM_KIB)
            .withIterations(ARGON_ITERATIONS)
            .withParallelism(ARGON_PARALLELISM)
            .build()
        val generator = Argon2BytesGenerator().apply { init(params) }
        val out = ByteArray(KEY_LEN)
        generator.generateBytes(password.toCharArray(), out)
        return out
    }

    private fun randomBytes(n: Int): ByteArray = ByteArray(n).also { rng.nextBytes(it) }
}

@Serializable
private data class ZsxInner(
    val mode: Int,
    val nameEn: String,
    val nameFa: String,
    val note: String,
    val createdAt: Long,
    val expiresAt: Long? = null,
    val kdf: ZsxKdf? = null,
    val cfgNonce: String,
    val cfgCipher: String,
)

@Serializable
private data class ZsxKdf(
    val salt: String,
    val memKiB: Int,
    val iterations: Int,
    val parallelism: Int,
)
