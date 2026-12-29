package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.rustBrainBool
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive

data class CustomConfigInfo(
    val remarks: String?,
    val protocol: String?,
    val address: String?,
    val port: Int?,
) {
    val label: String
        get() {
            // Rust brain first (brain.rs custom_label); the framed
            // field is "-1\n" for null or "<length>\n<protocol>\n".
            val framed = if (protocol == null) "-1\n" else "${protocol.length}\n$protocol\n"
            rustBrainCall("custom_label", framed)?.let { return it }
            return listOfNotNull(protocol?.uppercase(), "Custom").joinToString(" · ")
        }
}

object CustomConfig {
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    private val PROXY_PROTOCOLS = setOf(
        "vless", "vmess", "trojan", "shadowsocks", "socks", "http",
        "wireguard", "hysteria2", "hysteria",
    )

    fun looksLikeCustomJson(text: String): Boolean {
        rustBrainBool("custom_looks_like", text)?.let { return it }
        val t = Jsonc.strip(text).trim()
        if (!t.startsWith("{") && !t.startsWith("[")) return false

        return t.contains("outbounds") && !SingBoxJson.isSingBox(t)
    }

    fun inspect(rawJson: String): CustomConfigInfo {
        // Rust brain first (brain.rs custom_inspect): four framed
        // fields (remarks, protocol, address, port), each "-1\n"
        // for null or "<length>\n<chars>\n". Any malformed wire
        // falls through to the original Kotlin body below.
        rustBrainCall("custom_inspect", rawJson)?.let { wire ->
            parseFramed(wire, 4)?.let { fields ->
                val port = fields[3]?.toIntOrNull()
                if (fields[3] == null || port != null) {
                    return CustomConfigInfo(fields[0], fields[1], fields[2], port)
                }
            }
        }
        val root = runCatching { json.parseToJsonElement(Jsonc.strip(rawJson)) }.getOrNull()
        val obj = root as? JsonObject ?: return CustomConfigInfo(null, null, null, null)

        val remarks = obj["remarks"]?.let {
            runCatching { it.jsonPrimitive.content }.getOrNull()
        }?.takeIf { it.isNotBlank() }

        val outbound = (obj["outbounds"] as? JsonArray)
            ?.mapNotNull { it as? JsonObject }
            ?.firstOrNull { ob ->
                val p = runCatching { ob["protocol"]?.jsonPrimitive?.content }.getOrNull()
                p != null && p.lowercase() in PROXY_PROTOCOLS
            }

        val protocol = runCatching { outbound?.get("protocol")?.jsonPrimitive?.content }.getOrNull()
        val settings = outbound?.get("settings") as? JsonObject

        val node = (settings?.get("vnext") as? JsonArray)?.firstOrNull() as? JsonObject
            ?: (settings?.get("servers") as? JsonArray)?.firstOrNull() as? JsonObject
            ?: settings

        val address = runCatching { node?.get("address")?.jsonPrimitive?.content }.getOrNull()
        val port = runCatching { node?.get("port")?.jsonPrimitive?.content?.toIntOrNull() }.getOrNull()

        return CustomConfigInfo(remarks, protocol, address, port)
    }

    private fun parseFramed(wire: String, count: Int): List<String?>? {
        val fields = ArrayList<String?>(count)
        var at = 0
        repeat(count) {
            val newline = wire.indexOf('\n', at)
            if (newline < 0) return null
            val length = wire.substring(at, newline).toIntOrNull() ?: return null
            at = newline + 1
            if (length < 0) {
                fields += null
            } else {
                if (at + length > wire.length) return null
                fields += wire.substring(at, at + length)
                at += length
                if (at >= wire.length || wire[at] != '\n') return null
                at++
            }
        }
        return if (at == wire.length) fields else null
    }

    private val UDP_PROTOCOLS = setOf("wireguard", "hysteria2", "hysteria")

    private val SERVERLESS_PROTOCOLS = setOf("freedom", "direct", "blackhole", "block", "dns", "loopback")

    fun isServerless(rawJson: String): Boolean {
        rustBrainBool("custom_serverless", rawJson)?.let { return it }
        val obj = runCatching { json.parseToJsonElement(Jsonc.strip(rawJson)) }.getOrNull() as? JsonObject ?: return false
        val protocols = (obj["outbounds"] as? JsonArray)?.mapNotNull { ob ->
            runCatching { (ob as? JsonObject)?.get("protocol")?.jsonPrimitive?.content?.lowercase() }.getOrNull()
        }.orEmpty()
        return protocols.isNotEmpty() && protocols.all { it in SERVERLESS_PROTOCOLS } &&
            protocols.any { it == "freedom" || it == "direct" }
    }

    fun tcpProbeable(rawJson: String): Boolean {
        rustBrainBool("custom_tcp_probeable", rawJson)?.let { return it }
        val obj = runCatching { json.parseToJsonElement(Jsonc.strip(rawJson)) }.getOrNull() as? JsonObject
            ?: return false
        val outbounds = (obj["outbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject } ?: return false

        if (outbounds.any { ob ->
                ((ob["streamSettings"] as? JsonObject)?.get("sockopt") as? JsonObject)
                    ?.get("dialerProxy") != null
            }
        ) return false
        val proxy = outbounds.firstOrNull { ob ->
            val p = runCatching { ob["protocol"]?.jsonPrimitive?.content }.getOrNull()
            p != null && p.lowercase() in PROXY_PROTOCOLS
        } ?: return false
        val protocol = runCatching { proxy["protocol"]?.jsonPrimitive?.content }.getOrNull()?.lowercase()
        return protocol != null && protocol !in UDP_PROTOCOLS
    }
}
