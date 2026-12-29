package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject

object DnsTunnelEngineConfig {
    data class Via(val address: String, val user: String = "", val pass: String = "")

    fun build(profile: DnsTunnelProfile, listen: String, resolvers: String, via: Via? = null, listenAuth: Via? = null): String {
        // The Rust bridge is key=value lines and trims values; keep
        // the Kotlin builder for values that would not survive it
        // byte-for-byte (newlines or edge whitespace in secrets).
        val exact = listOf(
            listen, resolvers, profile.recordType, profile.socksUser, profile.socksPass,
            via?.address.orEmpty(), via?.user.orEmpty(), via?.pass.orEmpty(),
            listenAuth?.user.orEmpty(), listenAuth?.pass.orEmpty(),
        )
        if (exact.none { it.contains('\n') || it != it.trim() } &&
            !profile.domain.contains('\n') && !profile.publicKey.contains('\n')
        ) {
            rustBrainCall(
                "dns_tunnel_config",
                buildString {
                    appendLine("listen=$listen")
                    appendLine("domain=${profile.domain}")
                    appendLine("publicKey=${profile.publicKey}")
                    appendLine("resolvers=$resolvers")
                    appendLine("resolverMode=${profile.resolverMode}")
                    appendLine("rrSpreadCount=${profile.rrSpreadCount}")
                    appendLine("isVaydns=${if (profile.isVaydns) 1 else 0}")
                    appendLine("dnsttCompat=${if (profile.dnsttCompat) 1 else 0}")
                    appendLine("socksUser=${profile.socksUser}")
                    appendLine("socksPass=${profile.socksPass}")
                    appendLine("hasListenAuth=${if (listenAuth != null) 1 else 0}")
                    appendLine("listenAuthUser=${listenAuth?.user.orEmpty()}")
                    appendLine("listenAuthPass=${listenAuth?.pass.orEmpty()}")
                    appendLine("hasVia=${if (via != null) 1 else 0}")
                    appendLine("viaAddress=${via?.address.orEmpty()}")
                    appendLine("viaUser=${via?.user.orEmpty()}")
                    appendLine("viaPass=${via?.pass.orEmpty()}")
                    appendLine("recordType=${profile.recordType}")
                    appendLine("maxQnameLen=${profile.maxQnameLen}")
                    appendLine("rps=${profile.rps}")
                    appendLine("idleTimeout=${profile.idleTimeout}")
                    appendLine("keepalive=${profile.keepalive}")
                    appendLine("udpTimeout=${profile.udpTimeout}")
                    appendLine("maxNumLabels=${profile.maxNumLabels}")
                    appendLine("clientIdSize=${profile.clientIdSize}")
                    appendLine("authoritative=${if (profile.authoritative) 1 else 0}")
                    appendLine("dnsPayloadSize=${profile.dnsPayloadSize}")
                },
            )?.takeIf { it.startsWith("{") }?.let { return it }
        }
        return buildJsonObject {
            put("listen", listen)
            put("domain", profile.domain.trim())
            put("serverKey", profile.publicKey.trim())
            put("resolvers", buildJsonArray {
                resolvers.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { add(JsonPrimitive(it)) }
            })
            put("strategy", if (profile.resolverMode == DnsTunnelProfile.MODE_ROUND_ROBIN) "rotate" else "all")
            put("perQuery", profile.rrSpreadCount)
            put("wire", if (!profile.isVaydns || profile.dnsttCompat) "dnstt" else "vaydns")
            if (profile.socksUser.isNotEmpty()) {
                putJsonObject("exitAuth") {
                    put("user", profile.socksUser)
                    put("pass", profile.socksPass)
                }
            }
            // 3.4.23: local listener requires the session token;
            // the core refuses to start without it.
            if (listenAuth != null) {
                putJsonObject("listenAuth") {
                    put("user", listenAuth.user)
                    put("pass", listenAuth.pass)
                }
            }
            if (via != null) {
                putJsonObject("via") {
                    put("address", via.address)
                    put("user", via.user)
                    put("pass", via.pass)
                }
            }
            if (profile.isVaydns) {
                put("record", profile.recordType)
                if (profile.maxQnameLen != DEFAULT_NAME_LIMIT) put("nameLimit", profile.maxQnameLen)
                if (profile.rps > 0) put("queriesPerSecond", profile.rps)
                if (profile.idleTimeout > 0) put("idleSeconds", profile.idleTimeout)
                if (profile.keepalive > 0) put("keepaliveSeconds", profile.keepalive)
                if (profile.udpTimeout > 0) put("resolverTimeoutMs", profile.udpTimeout)
                if (profile.maxNumLabels > 0) put("labelLimit", profile.maxNumLabels)
                if (profile.clientIdSize > 0) put("idBytes", profile.clientIdSize)
            } else {
                put("authoritative", profile.authoritative)
                if (profile.dnsPayloadSize > 0) put("payloadLimit", profile.dnsPayloadSize)
            }
        }.toString()
    }

    private const val DEFAULT_NAME_LIMIT = 101
}
