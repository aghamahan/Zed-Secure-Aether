package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

@OptIn(ExperimentalEncodingApi::class)
object ShareLink {
    fun build(s: ServerConfig): String {
        // Rust brain first (brain.rs share_link_build); the config
        // rides the same base64 field wire ConfigParser reads, and
        // any malformed wire keeps the Kotlin fallback below.
        serverWire(s)?.let { wire ->
            rustBrainCall("share_link_build", wire)?.let { out ->
                okB64Payload(out)?.takeIf { it.isNotEmpty() }?.let { return it }
            }
        }
        return buildFallback(s)
    }

    private fun buildFallback(s: ServerConfig): String = when (s.protocol) {
        Protocol.VMESS -> buildVmess(s)
        Protocol.VLESS -> buildUri("vless", s.userId, s)
        Protocol.TROJAN -> buildUri("trojan", s.userId, s)
        Protocol.SHADOWSOCKS -> buildShadowsocks(s)
        Protocol.SOCKS, Protocol.HTTP -> buildUserPass(s)
        Protocol.HYSTERIA -> buildUri("hysteria2", s.secretKey.ifBlank { s.userId }, s)
        Protocol.WIREGUARD, Protocol.AMNEZIAWG -> buildWireguard(s)
        Protocol.MASQUE -> buildMasque(s)
    }

    private fun buildMasque(s: ServerConfig): String {
        val host = if (s.address.contains(":")) "[${s.address}]" else s.address
        val fragment = if (s.remark.isBlank()) "" else "#${enc(s.remark)}"
        val creds = when {
            s.username.isBlank() && s.userId.isBlank() -> ""
            s.userId.isBlank() -> "${enc(s.username)}@"
            else -> "${enc(s.username)}:${enc(s.userId)}@"
        }
        val params = buildList {
            s.tls.sni?.takeIf { it.isNotBlank() }?.let { add("sni" to it) }
            s.tls.alpn?.takeIf { it.isNotBlank() }?.let { add("alpn" to it) }
            s.tls.fingerprint?.takeIf { it.isNotBlank() }?.let { add("fp" to it) }
            s.tls.echConfigList?.takeIf { it.isNotBlank() }?.let { add("ech" to it) }
            s.tls.verifyPeerCertByName?.takeIf { it.isNotBlank() }?.let { add("vcn" to it) }
            if (s.tls.allowInsecure) add("allowInsecure" to "1")
            s.pinnedCertSha256?.takeIf { it.isNotBlank() }?.let { add("pcs" to it) }
            s.transport.host?.takeIf { it.isNotBlank() }?.let { add("host" to it) }
            s.transport.path?.takeIf { it.isNotBlank() }?.let { add("path" to it) }
            s.transport.headers?.takeIf { it.isNotBlank() }?.let { add("headers" to it) }
            s.transport.xhttpExtra?.takeIf { it.isNotBlank() }?.let { add("extra" to it) }
            s.transport.finalMask?.takeIf { it.isNotBlank() }?.let { add("fm" to it) }
            if (s.dnsServers.isNotEmpty()) add("dns" to s.dnsServers.joinToString(","))
            if (s.secretKey.isNotBlank()) add("privatekey" to s.secretKey)
            if (s.peerPublicKey.isNotBlank()) add("publickey" to s.peerPublicKey)
            if (s.localAddresses.isNotEmpty()) add("address" to s.localAddresses.joinToString(","))
        }.joinToString("&") { (k, v) -> "$k=${enc(v)}" }
        val query = if (params.isEmpty()) "" else "?$params"
        return "masque://$creds$host:${s.port}$query$fragment"
    }

    private fun buildUserPass(s: ServerConfig): String {
        val scheme = s.protocol.id
        val host = if (s.address.contains(":")) "[${s.address}]" else s.address
        val fragment = if (s.remark.isBlank()) "" else "#${enc(s.remark)}"
        val creds = if (s.username.isBlank() && s.userId.isBlank()) {
            ""
        } else {
            Base64.encode("${s.username}:${s.userId}".toByteArray()) + "@"
        }
        val query = commonStreamParams(s)
            .filterNot { it.first == "type" && it.second == "tcp" }
            .joinToString("&") { (k, v) -> "$k=${enc(v)}" }
        val q = if (query.isBlank()) "" else "?$query"
        return "$scheme://$creds$host:${s.port}$q$fragment"
    }

    private fun buildWireguard(s: ServerConfig): String {
        val host = if (s.address.contains(":")) "[${s.address}]" else s.address
        val fragment = if (s.remark.isBlank()) "" else "#${enc(s.remark)}"
        val params = buildList {
            if (s.peerPublicKey.isNotBlank()) add("publickey" to s.peerPublicKey)
            s.preSharedKey?.takeIf { it.isNotBlank() }?.let { add("presharedkey" to it) }
            if (s.localAddresses.isNotEmpty()) add("address" to s.localAddresses.joinToString(","))
            s.reserved?.takeIf { it.isNotBlank() }?.let { add("reserved" to it) }
            s.wireguardMtu?.let { add("mtu" to it.toString()) }
            s.wireguardKeepalive?.let { add("keepalive" to it.toString()) }
            if (s.dnsServers.isNotEmpty()) add("dns" to s.dnsServers.joinToString(","))
            if (s.allowedIps.isNotEmpty()) add("allowedips" to s.allowedIps.joinToString(","))
            addAll(s.awg.entries)
            s.transport.finalMask?.takeIf { it.isNotBlank() }?.let { add("fm" to it) }
            if (s.runOnSingBox) add("core" to "singbox")
        }.joinToString("&") { (k, v) -> "$k=${enc(v)}" }
        val scheme = if (s.protocol == Protocol.AMNEZIAWG) "awg" else "wireguard"
        return "$scheme://${enc(s.secretKey)}@$host:${s.port}?$params$fragment"
    }

    private fun buildVmess(s: ServerConfig): String {
        val net = s.transport.network
        val isGrpc = net == "grpc"
        val isKcp = net == "kcp" || net == "mkcp"
        val obj = buildJsonObject {
            put("v", "2")
            put("ps", s.remark)
            put("add", s.address)
            put("port", s.port.toString())
            put("id", s.userId)
            put("aid", (s.alterId ?: 0).toString())
            put("scy", s.vmessSecurity)
            put("net", net)

            put("type", (if (isGrpc) s.transport.mode else s.transport.headerType) ?: "none")
            put("host", (if (isGrpc) s.transport.authority else s.transport.host) ?: "")
            put("path", (when { isGrpc -> s.transport.serviceName; isKcp -> s.transport.seed; else -> s.transport.path }) ?: "")

            if (!isGrpc) s.transport.mode?.takeIf { it.isNotBlank() }?.let { put("mode", it) }
            s.transport.xhttpExtra?.takeIf { it.isNotBlank() }?.let { put("extra", it) }
            s.transport.finalMask?.takeIf { it.isNotBlank() }?.let { put("fm", it) }
            put("tls", s.tls.security)
            put("sni", s.tls.sni ?: "")
            put("alpn", s.tls.alpn ?: "")
            put("fp", s.tls.fingerprint ?: "")
            put("cs", s.tls.cipherSuites ?: "")

            s.tls.publicKey?.takeIf { it.isNotBlank() }?.let { put("pbk", it) }
            s.tls.shortId?.takeIf { it.isNotBlank() }?.let { put("sid", it) }
            s.tls.spiderX?.takeIf { it.isNotBlank() }?.let { put("spx", it) }
            s.tls.mldsa65Verify?.takeIf { it.isNotBlank() }?.let { put("pqv", it) }
            s.tls.echConfigList?.takeIf { it.isNotBlank() }?.let { put("ech", it) }
            s.tls.verifyPeerCertByName?.takeIf { it.isNotBlank() }?.let { put("vcn", it) }
            s.pinnedCertSha256?.takeIf { it.isNotBlank() }?.let { put("pcs", it) }
            if (s.tls.allowInsecure) put("allowInsecure", "1")
            if (s.runOnSingBox) put("core", "singbox")
        }
        val payload = Json.encodeToString(JsonObject.serializer(), obj)
        return "vmess://" + Base64.encode(payload.toByteArray())
    }

    private fun commonStreamParams(s: ServerConfig): List<Pair<String, String>> = buildList {
        add("type" to s.transport.network)
        if (s.tls.security.isNotBlank()) add("security" to s.tls.security)
        s.transport.host?.takeIf { it.isNotBlank() }?.let { add("host" to it) }
        s.transport.path?.takeIf { it.isNotBlank() }?.let { add("path" to it) }
        s.transport.serviceName?.takeIf { it.isNotBlank() }?.let { add("serviceName" to it) }
        s.transport.mode?.takeIf { it.isNotBlank() }?.let { add("mode" to it) }
        s.transport.authority?.takeIf { it.isNotBlank() }?.let { add("authority" to it) }
        s.transport.xhttpExtra?.takeIf { it.isNotBlank() }?.let { add("extra" to it) }
        s.transport.kcpMtu?.let { add("mtu" to it.toString()) }
        s.transport.kcpTti?.let { add("tti" to it.toString()) }
        s.transport.headerType?.takeIf { it.isNotBlank() }?.let { add("headerType" to it) }
        s.transport.seed?.takeIf { it.isNotBlank() }?.let { add("seed" to it) }
        s.tls.sni?.takeIf { it.isNotBlank() }?.let { add("sni" to it) }
        s.tls.alpn?.takeIf { it.isNotBlank() }?.let { add("alpn" to it) }
        s.tls.fingerprint?.takeIf { it.isNotBlank() }?.let { add("fp" to it) }
        s.tls.publicKey?.takeIf { it.isNotBlank() }?.let { add("pbk" to it) }
        s.tls.shortId?.takeIf { it.isNotBlank() }?.let { add("sid" to it) }
        s.tls.spiderX?.takeIf { it.isNotBlank() }?.let { add("spx" to it) }
        s.tls.echConfigList?.takeIf { it.isNotBlank() }?.let { add("ech" to it) }
        s.tls.cipherSuites?.takeIf { it.isNotBlank() }?.let { add("cs" to it) }
        s.transport.finalMask?.takeIf { it.isNotBlank() }?.let { add("fm" to it) }
        s.transport.xdriveSettings?.takeIf { it.isNotBlank() }?.let { add("xdrive" to it) }

        if (s.protocol != Protocol.HYSTERIA) {
            s.pinnedCertSha256?.takeIf { it.isNotBlank() }?.let { add("pcs" to it) }
        }
        s.tls.verifyPeerCertByName?.takeIf { it.isNotBlank() }?.let { add("vcn" to it) }
        s.tls.mldsa65Verify?.takeIf { it.isNotBlank() }?.let { add("pqv" to it) }
        if (s.tls.allowInsecure) add("allowInsecure" to "1")
        if (s.protocol == Protocol.HTTP) s.transport.headers?.takeIf { it.isNotBlank() }?.let { add("headers" to it) }
        if (s.runOnSingBox) add("core" to "singbox")
    }

    private fun buildUri(scheme: String, credential: String, s: ServerConfig): String {
        val params = buildList {
            addAll(commonStreamParams(s))
            if (scheme == "vless") {
                add("encryption" to s.encryption.ifBlank { "none" })
                s.flow?.takeIf { it.isNotBlank() }?.let { add("flow" to it) }
            }
            if (scheme == "hysteria2") {
                s.obfsPassword?.takeIf { it.isNotBlank() }?.let {
                    add("obfs" to "salamander")
                    add("obfs-password" to it)
                }
                s.portHopping?.takeIf { it.isNotBlank() }?.let { add("mport" to it) }
                s.hopInterval?.takeIf { it.isNotBlank() }?.let { add("hopInterval" to it) }
                s.pinnedCertSha256?.takeIf { it.isNotBlank() }?.let { add("pinSHA256" to it) }
                s.bandwidthUp?.takeIf { it.isNotBlank() }?.let { add("upmbps" to it) }
                s.bandwidthDown?.takeIf { it.isNotBlank() }?.let { add("downmbps" to it) }
            }
        }.joinToString("&") { (k, v) -> "$k=${enc(v)}" }

        val host = if (s.address.contains(":")) "[${s.address}]" else s.address
        val fragment = if (s.remark.isBlank()) "" else "#${enc(s.remark)}"
        return "$scheme://${enc(credential)}@$host:${s.port}?$params$fragment"
    }

    private fun buildShadowsocks(s: ServerConfig): String {
        val creds = Base64.encode("${s.shadowsocksMethod ?: "aes-256-gcm"}:${s.userId}".toByteArray())
        val host = if (s.address.contains(":")) "[${s.address}]" else s.address
        val fragment = if (s.remark.isBlank()) "" else "#${enc(s.remark)}"

        val query = commonStreamParams(s)
            .filterNot { it.first == "type" && it.second == "tcp" }
            .joinToString("&") { (k, v) -> "$k=${enc(v)}" }
        val q = if (query.isBlank()) "" else "?$query"
        return "ss://$creds@$host:${s.port}$q$fragment"
    }

    fun enc(value: String): String {
        // Rust brain first (brain.rs share_link_enc); an unpaired
        // surrogate cannot ride UTF-8, so it keeps the fallback.
        if (!hasUnpairedSurrogate(value)) {
            rustBrainCall("share_link_enc", Base64.encode(value.encodeToByteArray()))?.let { out ->
                okB64Payload(out)?.let { return it }
            }
        }
        return encFallback(value)
    }

    private fun encFallback(value: String): String {
        val unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
        val sb = StringBuilder()
        for (byte in value.encodeToByteArray()) {
            val c = byte.toInt() and 0xFF
            if (c < 128 && unreserved.indexOf(c.toChar()) >= 0) {
                sb.append(c.toChar())
            } else {
                sb.append('%').append(HEX[c shr 4]).append(HEX[c and 0x0F])
            }
        }
        return sb.toString()
    }

    private const val HEX = "0123456789ABCDEF"

    // ----- Rust brain wire (share_link_build) -----
    // Same field names ConfigParser's serverFromWire reads:
    // key=value lines, string values base64, nullable fields omitted
    // when null, ints plain, bools 0/1, lists as <name>.count +
    // <name>.<i>, the raw AWG map as awg.count + awg.<i>.key/value,
    // protocol as the enum name. Null when any string carries an
    // unpaired surrogate, which cannot ride UTF-8 exactly.

    private fun serverWire(s: ServerConfig): String? {
        val lines = ArrayList<String>()
        var bad = false
        fun str(key: String, value: String) {
            if (hasUnpairedSurrogate(value)) bad = true
            lines.add("$key=${Base64.encode(value.encodeToByteArray())}")
        }
        fun optStr(key: String, value: String?) {
            if (value != null) str(key, value)
        }
        fun int(key: String, value: Int) {
            lines.add("$key=$value")
        }
        fun optInt(key: String, value: Int?) {
            if (value != null) int(key, value)
        }
        fun bool(key: String, value: Boolean) {
            lines.add("$key=${if (value) 1 else 0}")
        }
        fun list(key: String, values: List<String>) {
            int("$key.count", values.size)
            values.forEachIndexed { i, value -> str("$key.$i", value) }
        }
        lines.add("protocol=${s.protocol.name}")
        str("remark", s.remark)
        str("address", s.address)
        int("port", s.port)
        str("userId", s.userId)
        optInt("alterId", s.alterId)
        str("encryption", s.encryption)
        str("vmessSecurity", s.vmessSecurity)
        optStr("flow", s.flow)
        optStr("shadowsocksMethod", s.shadowsocksMethod)
        str("transport.network", s.transport.network)
        optStr("transport.headerType", s.transport.headerType)
        optStr("transport.host", s.transport.host)
        optStr("transport.path", s.transport.path)
        optStr("transport.seed", s.transport.seed)
        optStr("transport.quicSecurity", s.transport.quicSecurity)
        optStr("transport.quicKey", s.transport.quicKey)
        optStr("transport.mode", s.transport.mode)
        optStr("transport.serviceName", s.transport.serviceName)
        optStr("transport.authority", s.transport.authority)
        optStr("transport.xhttpExtra", s.transport.xhttpExtra)
        optInt("transport.kcpMtu", s.transport.kcpMtu)
        optInt("transport.kcpTti", s.transport.kcpTti)
        optStr("transport.finalMask", s.transport.finalMask)
        optStr("transport.headers", s.transport.headers)
        optStr("transport.xdriveSettings", s.transport.xdriveSettings)
        str("tls.security", s.tls.security)
        optStr("tls.sni", s.tls.sni)
        optStr("tls.fingerprint", s.tls.fingerprint)
        optStr("tls.alpn", s.tls.alpn)
        optStr("tls.publicKey", s.tls.publicKey)
        optStr("tls.shortId", s.tls.shortId)
        optStr("tls.spiderX", s.tls.spiderX)
        optStr("tls.echConfigList", s.tls.echConfigList)
        optStr("tls.cipherSuites", s.tls.cipherSuites)
        optStr("tls.verifyPeerCertByName", s.tls.verifyPeerCertByName)
        optStr("tls.mldsa65Verify", s.tls.mldsa65Verify)
        bool("tls.allowInsecure", s.tls.allowInsecure)
        str("username", s.username)
        str("secretKey", s.secretKey)
        str("peerPublicKey", s.peerPublicKey)
        optStr("preSharedKey", s.preSharedKey)
        optStr("reserved", s.reserved)
        optInt("wireguardMtu", s.wireguardMtu)
        int("awg.count", s.awg.values.size)
        s.awg.values.entries.forEachIndexed { i, (key, value) ->
            str("awg.$i.key", key)
            str("awg.$i.value", value)
        }
        optStr("obfsPassword", s.obfsPassword)
        optStr("portHopping", s.portHopping)
        optStr("hopInterval", s.hopInterval)
        optStr("pinnedCertSha256", s.pinnedCertSha256)
        list("localAddresses", s.localAddresses)
        list("dnsServers", s.dnsServers)
        optInt("wireguardKeepalive", s.wireguardKeepalive)
        list("allowedIps", s.allowedIps)
        optStr("bandwidthUp", s.bandwidthUp)
        optStr("bandwidthDown", s.bandwidthDown)
        bool("runOnSingBox", s.runOnSingBox)
        return if (bad) null else lines.joinToString("\n")
    }

    private fun okB64Payload(out: String): String? {
        if (!out.startsWith("ok\n")) return null
        return try {
            Base64.decode(out.substring(3)).decodeToString()
        } catch (e: Exception) {
            null
        }
    }

    private fun hasUnpairedSurrogate(text: String): Boolean {
        var i = 0
        while (i < text.length) {
            val c = text[i]
            when {
                c.isHighSurrogate() -> {
                    if (i + 1 >= text.length || !text[i + 1].isLowSurrogate()) return true
                    i += 2
                }
                c.isLowSurrogate() -> return true
                else -> i++
            }
        }
        return false
    }
}
