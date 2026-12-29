@file:OptIn(kotlin.io.encoding.ExperimentalEncodingApi::class)

package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.crypto.ZsxCrypto
import dev.cluvex.zedsecure.crypto.ZsxSealRequest
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlin.io.encoding.Base64
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class Ikev2Profile(

    val server: String = "",

    val remoteId: String = "",

    val localId: String = "",

    val authType: Ikev2Auth = Ikev2Auth.EAP_MSCHAPV2,

    val username: String = "",

    val password: String = "",

    val psk: String = "",

    val caCertPem: String = "",

    val userCertAlias: String = "",

    val ikeProposal: String = "",

    val espProposal: String = "",

    val mtu: Int = 1280,

    val engine: Ikev2Engine = Ikev2Engine.SYSTEM,

    val userCertPem: String = "",

    val userKeyPem: String = "",
) {
    // Pure logic lives in the Rust brain (ikev2_profile op); the
    // Kotlin bodies below are the exact fallback when the native
    // library is absent. Validity sends only isNotBlank flags, so
    // no password/psk/key value crosses over.
    val onSingBox: Boolean
        get() = ikeBrainBool("on_sing_box", "engine=${engine.serialName()}") ?: onSingBoxFallback

    private val onSingBoxFallback: Boolean get() = engine == Ikev2Engine.SING_BOX

    val effectiveRemoteId: String
        get() = ikeBrainString(
            "effective_remote_id",
            "serverB64=${ikeB64(server)}\nremoteIdB64=${ikeB64(remoteId)}",
        ) ?: remoteId.ifBlank { server }

    val effectiveAuth: Ikev2Auth
        get() = ikeBrain("effective_auth", "auth=${authType.serialName()}")
            ?.let { ikeAuthFromSerial(it) } ?: effectiveAuthFallback

    private val effectiveAuthFallback: Ikev2Auth
        get() = if (authType == Ikev2Auth.EAP_TLS) Ikev2Auth.CERTIFICATE else authType

    val isValid: Boolean
        get() = ikeBrainBool(
            "is_valid",
            buildString {
                appendLine("engine=${engine.serialName()}")
                appendLine("auth=${authType.serialName()}")
                appendLine("serverNotBlank=${flag(server.isNotBlank())}")
                appendLine("usernameNotBlank=${flag(username.isNotBlank())}")
                appendLine("passwordNotBlank=${flag(password.isNotBlank())}")
                appendLine("pskNotBlank=${flag(psk.isNotBlank())}")
                appendLine("userCertAliasNotBlank=${flag(userCertAlias.isNotBlank())}")
                appendLine("userCertPemNotBlank=${flag(userCertPem.isNotBlank())}")
                appendLine("userKeyPemNotBlank=${flag(userKeyPem.isNotBlank())}")
            },
        ) ?: isValidFallback

    private val isValidFallback: Boolean
        get() = server.isNotBlank() && when (effectiveAuthFallback) {
            Ikev2Auth.EAP_MSCHAPV2 -> username.isNotBlank() && password.isNotBlank()
            Ikev2Auth.CERTIFICATE ->
                if (onSingBoxFallback) userCertPem.isNotBlank() && userKeyPem.isNotBlank() else userCertAlias.isNotBlank()
            Ikev2Auth.EAP_TLS -> false
            Ikev2Auth.PSK -> psk.isNotBlank()
        }

    fun plainPassword(): String = openSecret(password)

    fun plainPsk(): String = openSecret(psk)

    fun plainUserKey(): String = openSecret(userKeyPem)

    companion object {
        // seal/open stay in Kotlin: ZsxCrypto is the crypto boundary
        // and secret values never cross to the Rust brain.
        const val SEALED_PREFIX = "zsx:"

        fun sealPassword(plain: String): String = sealSecret(plain)

        fun sealPsk(plain: String): String = sealSecret(plain)

        fun sealUserKey(plain: String): String = sealSecret(plain)

        /**
         * Seal/open a secret for app-private storage (the Geph account
         * secret), the same mechanism profile passwords use. Note
         * [sealSecret] fails closed on failure, so
         * callers that must never store plaintext (Geph) have to
         * check the [SEALED_PREFIX] on the result. [openSecret]
         * returns "" for a sealed value it cannot read, and the input
         * unchanged when it was never sealed.
         */
        fun sealSecret(plain: String): String {
            if (plain.isBlank()) return ""
            if (plain.startsWith(SEALED_PREFIX)) return plain
            return runCatching {
                val sealed = ZsxCrypto.seal(
                    ZsxSealRequest(
                        configPayload = plain,
                        nameEn = "", nameFa = "", note = "", expiresAt = null, password = null,
                    ),
                )
                SEALED_PREFIX + Base64.encode(sealed)
            }.getOrDefault("")
        }

        fun openSecret(stored: String): String {
            if (!stored.startsWith(SEALED_PREFIX)) return stored
            val b64 = stored.removePrefix(SEALED_PREFIX)
            return runCatching { ZsxCrypto.open(Base64.decode(b64), password = null) }.getOrDefault("")
        }
    }
}

@Serializable
enum class Ikev2Engine {
    @SerialName("system")
    SYSTEM,

    @SerialName("sing_box")
    SING_BOX,
}

@Serializable
enum class Ikev2Auth {
    @SerialName("eap_mschapv2")
    EAP_MSCHAPV2,

    @SerialName("certificate")
    CERTIFICATE,

    @SerialName("eap_tls")
    EAP_TLS,

    @SerialName("psk")
    PSK,
}

// Rust brain wire: string fields base64 (edge whitespace/newlines
// survive byte-for-byte, as in master_dns_toml); replies are
// "ok\n<payload>", string payloads base64. Anything else -> null,
// and the caller uses the Kotlin fallback.
private fun flag(v: Boolean): Int = if (v) 1 else 0

private fun ikeB64(v: String): String = Base64.encode(v.encodeToByteArray())

private fun Ikev2Engine.serialName(): String = when (this) {
    Ikev2Engine.SYSTEM -> "system"
    Ikev2Engine.SING_BOX -> "sing_box"
}

private fun Ikev2Auth.serialName(): String = when (this) {
    Ikev2Auth.EAP_MSCHAPV2 -> "eap_mschapv2"
    Ikev2Auth.CERTIFICATE -> "certificate"
    Ikev2Auth.EAP_TLS -> "eap_tls"
    Ikev2Auth.PSK -> "psk"
}

private fun ikeAuthFromSerial(serial: String): Ikev2Auth? = when (serial) {
    "eap_mschapv2" -> Ikev2Auth.EAP_MSCHAPV2
    "certificate" -> Ikev2Auth.CERTIFICATE
    "eap_tls" -> Ikev2Auth.EAP_TLS
    "psk" -> Ikev2Auth.PSK
    else -> null
}

private fun ikeBrain(mode: String, fields: String): String? {
    val out = rustBrainCall("ikev2_profile", "mode=$mode\n$fields") ?: return null
    if (!out.startsWith("ok\n")) return null
    return out.substring(3)
}

private fun ikeBrainString(mode: String, fields: String): String? =
    ikeBrain(mode, fields)?.let { payload ->
        runCatching { Base64.decode(payload).decodeToString() }.getOrNull()
    }

private fun ikeBrainBool(mode: String, fields: String): Boolean? =
    when (ikeBrain(mode, fields)) {
        "1" -> true
        "0" -> false
        else -> null
    }
