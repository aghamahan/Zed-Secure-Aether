package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.serialization.Serializable

@Serializable
data class OpenConnectProfile(

    val server: String = "",

    val protocol: String = PROTO_ANYCONNECT,
    val username: String = "",

    val password: String = "",

    val authgroup: String = "",

    val caCertPem: String = "",

    val serverCertSha256: String = "",

    val clientCertPem: String = "",

    val clientKeyPem: String = "",
    val clientKeyPassword: String = "",

    val userAgent: String = "",

    val reportedOs: String = "android",

    val tokenMode: String = TOKEN_NONE,

    val tokenSecret: String = "",

    val disableDtls: Boolean = false,

    val clientCertP12Base64: String = "",

    val sni: String = "",

    val mtu: Int = 0,

    val reconnectTimeoutSec: Int = DEFAULT_RECONNECT_TIMEOUT,

    val proxy: String = "",

    val proxyAuth: String = "",

    val disableIpv6: Boolean = false,

    val formEntries: Map<String, String> = emptyMap(),
) {
    // Pure logic lives in the Rust brain (openconnect_profile op);
    // the Kotlin bodies below are the exact fallback when the native
    // library is absent. No password/cert/token fields cross over.
    fun effectiveUserAgent(): String =
        ocBrainString("effective_user_agent", protocol = protocol, userAgent = userAgent)
            ?: userAgent.trim().ifBlank { defaultUserAgentForFallback(protocol) }

    fun serverUrl(): String =
        ocBrainString("server_url", server = server) ?: serverUrlFallback()

    private fun serverUrlFallback(): String {
        val s = server.trim()
        return when {
            s.startsWith("https://", true) -> s
            s.startsWith("http://", true) -> "https://" + s.substring(7)
            else -> "https://$s"
        }
    }

    fun serverPort(): Int =
        ocBrain("server_port", server = server)?.toIntOrNull()?.takeIf { it in 1..65535 }
            ?: serverPortFallback()

    private fun serverPortFallback(): Int {
        val authority = serverUrlFallback().removePrefix("https://").substringBefore('/')

        val hostEnd = if (authority.startsWith("[")) authority.indexOf(']') + 1 else 0
        val colon = authority.indexOf(':', startIndex = hostEnd)
        if (colon < 0) return 443
        return authority.substring(colon + 1).substringBefore('/').toIntOrNull()?.takeIf { it in 1..65535 } ?: 443
    }

    val isValid: Boolean
        get() = ocBrainBool("is_valid", server = server) ?: server.isNotBlank()

    companion object {
        @OptIn(ExperimentalEncodingApi::class)
        fun splitPort(server: String): Pair<String, Int?> =
            ocBrain("split_port", server = server)?.let { payload ->
                val parts = payload.split('\n')
                if (parts.size != 2) return@let null
                val base = runCatching { Base64.decode(parts[0]).decodeToString() }.getOrNull()
                    ?: return@let null
                val port = if (parts[1].isEmpty()) null
                    else parts[1].toIntOrNull()?.takeIf { it in 1..65535 } ?: return@let null
                base to port
            } ?: splitPortFallback(server)

        private fun splitPortFallback(server: String): Pair<String, Int?> {
            val s = server.trim()
            if (s.isEmpty()) return "" to null
            val schemeEnd = s.indexOf("://").let { if (it < 0) 0 else it + 3 }
            val scheme = s.substring(0, schemeEnd)
            val rest = s.substring(schemeEnd)
            val pathStart = rest.indexOf('/').let { if (it < 0) rest.length else it }
            val authority = rest.substring(0, pathStart)
            val path = rest.substring(pathStart)

            val hostEnd = if (authority.startsWith("[")) authority.indexOf(']') + 1 else 0
            val colon = authority.indexOf(':', startIndex = hostEnd)
            if (colon < 0) return s to null
            val port = authority.substring(colon + 1).toIntOrNull()?.takeIf { it in 1..65535 }
                ?: return s to null
            return (scheme + authority.substring(0, colon) + path) to port
        }

        fun withPort(server: String, port: Int?): String =
            ocBrainString("with_port", server = server, port = port, includePort = true)
                ?: withPortFallback(server, port)

        private fun withPortFallback(server: String, port: Int?): String {
            val base = splitPortFallback(server).first
            if (port == null || port !in 1..65535) return base
            val schemeEnd = base.indexOf("://").let { if (it < 0) 0 else it + 3 }
            val scheme = base.substring(0, schemeEnd)
            val rest = base.substring(schemeEnd)
            val pathStart = rest.indexOf('/').let { if (it < 0) rest.length else it }
            return scheme + rest.substring(0, pathStart) + ":" + port + rest.substring(pathStart)
        }

        const val PROTO_ANYCONNECT = "anyconnect"
        const val PROTO_GP = "gp"
        const val PROTO_PULSE = "pulse"
        const val PROTO_NC = "nc"
        const val PROTO_F5 = "f5"
        const val PROTO_FORTINET = "fortinet"
        const val PROTO_ARRAY = "array"

        const val TOKEN_NONE = "none"
        const val TOKEN_STOKEN = "stoken"
        const val TOKEN_TOTP = "totp"
        const val TOKEN_HOTP = "hotp"

        const val TOKEN_OIDC = "oidc"

        const val DEFAULT_RECONNECT_TIMEOUT = 300

        val REPORTED_OS_VALUES = listOf(
            "android" to "Android",
            "apple-ios" to "Apple iOS",
            "linux" to "Linux (32-bit)",
            "linux-64" to "Linux (64-bit)",
            "win" to "Windows",
            "mac-intel" to "macOS",
        )

        fun isMobileOs(os: String): Boolean =
            ocBrainBool("is_mobile_os", os = os) ?: (os == "android" || os == "apple-ios")

        val PROTOCOLS = listOf(
            PROTO_ANYCONNECT to "Cisco AnyConnect",
            PROTO_GP to "GlobalProtect",
            PROTO_PULSE to "Pulse / Juniper (Pulse)",
            PROTO_NC to "Juniper Network Connect",
            PROTO_F5 to "F5 BIG-IP",
            PROTO_FORTINET to "Fortinet",
            PROTO_ARRAY to "Array Networks",
        )

        val TOKEN_MODES = listOf(
            TOKEN_NONE to "None",
            TOKEN_STOKEN to "RSA SecurID (stoken)",
            TOKEN_TOTP to "TOTP",
            TOKEN_HOTP to "HOTP",
            TOKEN_OIDC to "OIDC bearer token",
        )

        fun defaultUserAgentFor(protocol: String): String =
            ocBrainString("default_user_agent", protocol = protocol)
                ?: defaultUserAgentForFallback(protocol)

        private fun defaultUserAgentForFallback(protocol: String): String = when (protocol) {
            PROTO_GP -> "PAN GlobalProtect"
            PROTO_PULSE, PROTO_NC -> "Pulse-Secure/9.1.11.6725"
            PROTO_F5 -> "F5 Networks"
            PROTO_FORTINET -> "FortiGate"
            PROTO_ARRAY -> "Array"
            else -> "Cisco AnyConnect VPN Agent for Windows 4.10.06079"
        }
    }
}

// Rust brain wire: string fields base64 (edge whitespace/newlines
// survive byte-for-byte, as in master_dns_toml); replies are
// "ok\n<payload>", string payloads base64. Anything else -> null,
// and the caller uses the Kotlin fallback.
@OptIn(ExperimentalEncodingApi::class)
private fun ocBrain(
    mode: String,
    server: String = "",
    protocol: String = "",
    userAgent: String = "",
    os: String = "",
    port: Int? = null,
    includePort: Boolean = false,
): String? {
    fun b64(v: String): String = Base64.encode(v.encodeToByteArray())
    val out = rustBrainCall(
        "openconnect_profile",
        buildString {
            appendLine("mode=$mode")
            appendLine("serverB64=${b64(server)}")
            appendLine("protocolB64=${b64(protocol)}")
            appendLine("userAgentB64=${b64(userAgent)}")
            appendLine("osB64=${b64(os)}")
            if (includePort) appendLine("port=${port?.toString() ?: "null"}")
        },
    ) ?: return null
    if (!out.startsWith("ok\n")) return null
    return out.substring(3)
}

@OptIn(ExperimentalEncodingApi::class)
private fun ocBrainString(
    mode: String,
    server: String = "",
    protocol: String = "",
    userAgent: String = "",
    port: Int? = null,
    includePort: Boolean = false,
): String? = ocBrain(mode, server, protocol, userAgent, port = port, includePort = includePort)?.let { payload ->
    runCatching { Base64.decode(payload).decodeToString() }.getOrNull()
}

private fun ocBrainBool(mode: String, server: String = "", os: String = ""): Boolean? =
    when (ocBrain(mode, server = server, os = os)) {
        "1" -> true
        "0" -> false
        else -> null
    }
