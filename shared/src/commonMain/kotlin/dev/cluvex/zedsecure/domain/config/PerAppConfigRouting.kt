package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.hasAesGcmHardware
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/**
 * Per-app config routing: each assigned app exits through its own
 * profile, everything else through the active (default) profile.
 *
 * This runs on the sing-box engine because it is the only engine in
 * the app whose TUN keeps the originating package name
 * (route rules with `package_name`). The Xray path aggregates the
 * TUN through hev into one SOCKS inbound, so app identity is lost
 * there; Aether/Psiphon/Geph/Tor/SSH/OpenConnect/IKEv2 are single
 * managed tunnels with no per-app identity at all.
 *
 * Fail-closed contract:
 * - Only profiles that convert to a sing-box outbound/endpoint are
 *   accepted (link servers sing-box can run, sing-box fragments).
 *   Anything else throws [Unsupported] naming the profile; the
 *   caller must refuse to start rather than silently route the app
 *   through the wrong exit.
 * - The generated config has no direct/freedom outbound. An app
 *   whose assigned outbound is down gets a failed connection, never
 *   a direct one.
 * - DNS is hijacked and resolved through a per-outbound DNS server
 *   (detour), so an app's lookups leave through its own exit too.
 */
object PerAppConfigRouting {

    class Unsupported(val profileName: String) :
        IllegalStateException("per-app routing cannot run profile: $profileName")

    /** True when [profile] can be one exit of a per-app routing config. */
    fun supports(profile: VpnProfile): Boolean {
        // Rust brain first (brain.rs perapp_routing); any null or
        // malformed wire falls through to the original Kotlin
        // body below.
        paCall(listOf("supports") + paProfileFields(profile) + paEnvFields())?.let { fields ->
            if (fields.size == 1) when (fields[0]) {
                "1" -> return true
                "0" -> return false
            }
        }
        return profile.aetherSettings() != null || profile.psiphonSettings() != null ||
            profile.gephSettings() != null ||
            runCatching { exitOf(profile.unsealed(), "probe") }.isSuccess
    }

    /**
     * Builds the sing-box config (without TUN/local inbounds;
     * [SingBoxConfigs.prepareForDevice] adds those).
     *
     * [routes] maps package name to profile id. [profiles] resolves
     * ids; a missing id throws [Unsupported] with the id so the user
     * sees the assignment is broken instead of leaking to default.
     */
    fun build(
        defaultProfile: VpnProfile,
        routes: Map<String, String>,
        profiles: (String) -> VpnProfile?,
        // 3.4.16: profile id -> local SOCKS port of a managed core
        // (Aether/Psiphon/Geph) the service starts for this config.
        // Each such config keeps its own split-tunnel exit; the
        // outbound is plain SOCKS to loopback and there is still
        // no direct outbound, so a dead core fails closed.
        localSocks: Map<String, Int> = emptyMap(),
    ): String {
        // Rust brain first (brain.rs perapp_routing): framed
        // fields in, framed ("ok", json) / ("unsupported", name)
        // out, so the fail-closed Unsupported is rethrown here
        // with the same profile name. Any null or malformed wire
        // falls through to the original Kotlin body below, which
        // also reproduces the require() throw for empty routes.
        if (routes.isNotEmpty()) {
            val fields = mutableListOf<String?>("build")
            fields += paProfileFields(defaultProfile)
            fields += routes.size.toString()
            routes.forEach { (pkg, profileId) ->
                fields += pkg
                fields += profileId
                val profile = profiles(profileId)
                fields += if (profile != null) "1" else "0"
                if (profile != null) fields += paProfileFields(profile)
            }
            fields += localSocks.size.toString()
            localSocks.forEach { (id, port) ->
                fields += id
                fields += port.toString()
            }
            fields += paEnvFields()
            paCall(fields)?.let { result ->
                if (result.size == 2) when (result[0]) {
                    "ok" -> result[1]?.let { return it }
                    "unsupported" -> result[1]?.let { throw Unsupported(it) }
                }
            }
        }
        require(routes.isNotEmpty()) { "per-app routing needs at least one assignment" }
        val exits = LinkedHashMap<String, Exit>()
        fun exitFor(profile: VpnProfile): Exit = exits.getOrPut(profile.id) {
            val tag = "app-${exits.size}"
            val port = localSocks[profile.id]
            if (port != null) {
                Exit(tag, listOf(buildJsonObject {
                    put("type", "socks")
                    put("tag", tag)
                    put("server", "127.0.0.1")
                    put("server_port", port)
                    put("version", "5")
                    // 3.4.23: per-app local core requires the token.
                    LocalProxyAuth.current?.let { c ->
                        put("username", c.user)
                        put("password", c.pass)
                    }
                }), emptyList())
            } else {
                exitOf(profile.unsealed(), tag)
            }
        }
        val defaultExit = exitFor(defaultProfile)
        val packageRules = routes.entries
            .sortedBy { it.key }
            .map { (pkg, profileId) ->
                val profile = profiles(profileId) ?: throw Unsupported(profileId)
                pkg to exitFor(profile)
            }

        val outbounds = buildJsonArray {
            exits.values.forEach { exit -> exit.outbounds.forEach { add(it) } }
        }
        val endpoints = buildJsonArray {
            exits.values.forEach { exit -> exit.endpoints.forEach { add(it) } }
        }
        val config = buildJsonObject {
            putJsonObject("log") {
                put("level", "warn")
                put("timestamp", true)
            }
            putJsonObject("dns") {
                putJsonArray("servers") {
                    exits.values.forEach { exit ->
                        add(buildJsonObject {
                            put("type", "udp")
                            put("tag", dnsTag(exit.tag))
                            put("server", "8.8.8.8")
                            put("detour", exit.tag)
                        })
                    }
                }
                putJsonArray("rules") {
                    packageRules.forEach { (pkg, exit) ->
                        add(buildJsonObject {
                            putJsonArray("package_name") { add(pkg) }
                            put("server", dnsTag(exit.tag))
                        })
                    }
                }
                put("final", dnsTag(defaultExit.tag))
                put("strategy", "prefer_ipv4")
            }
            if (outbounds.isNotEmpty()) put("outbounds", outbounds)
            if (endpoints.isNotEmpty()) put("endpoints", endpoints)
            putJsonObject("route") {
                putJsonArray("rules") {
                    add(buildJsonObject { put("action", "sniff") })
                    add(buildJsonObject {
                        put("protocol", "dns")
                        put("action", "hijack-dns")
                    })
                    packageRules.forEach { (pkg, exit) ->
                        add(buildJsonObject {
                            putJsonArray("package_name") { add(pkg) }
                            put("outbound", exit.tag)
                        })
                    }
                }
                put("final", defaultExit.tag)
                put("auto_detect_interface", true)
                put("default_domain_resolver", dnsTag(defaultExit.tag))
            }
        }
        return SingBoxJson.encode(config)
    }

    private fun dnsTag(exitTag: String) = "dns-$exitTag"

    private data class Exit(
        val tag: String,
        val outbounds: List<JsonObject>,
        val endpoints: List<JsonObject>,
    )

    private fun exitOf(profile: VpnProfile, tag: String): Exit {
        profile.linkServer?.let { server ->
            if (!SingBoxConvert.canRun(server)) throw Unsupported(profile.name)
            val built = SingBoxConvert.outbound(server, tag)
            return if (SingBoxConvert.isEndpoint(server)) {
                Exit(tag, emptyList(), listOf(built))
            } else {
                Exit(tag, listOf(built), emptyList())
            }
        }
        val fragment = when (val src = profile.source) {
            is ProfileSource.SingBox -> src.json
            is ProfileSource.Link -> runCatching { SingBoxLinks.parse(src.link).fragment }
                .getOrElse { throw Unsupported(profile.name) }
            else -> throw Unsupported(profile.name)
        }
        return fragmentExit(profile, fragment, tag)
    }

    private fun fragmentExit(profile: VpnProfile, fragment: String, tag: String): Exit {
        val root = SingBoxJson.parse(fragment) as? JsonObject ?: throw Unsupported(profile.name)
        val outbounds = (root["outbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        val endpoints = (root["endpoints"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        val all = outbounds + endpoints
        if (all.isEmpty()) throw Unsupported(profile.name)
        // A per-app exit must never be a direct/block/selector
        // outbound: that would silently send the assigned app
        // outside the tunnel.
        val firstType = (all.first()["type"] as? JsonPrimitive)?.contentOrNull?.lowercase()
        if (firstType in setOf("direct", "block", "selector", "urltest")) {
            throw Unsupported(profile.name)
        }
        // Retag every entry under this exit's namespace and remap
        // detour references, so two profiles that both call their
        // outbound "proxy" cannot collide or cross-wire.
        val renamed = all.mapIndexed { index, entry ->
            val old = (entry["tag"] as? JsonPrimitive)?.contentOrNull
            old to if (index == 0) tag else "$tag-$index"
        }.toMap()
        fun retag(entry: JsonObject, index: Int): JsonObject = JsonObject(
            entry.mapValues { (key, value) ->
                when {
                    key == "tag" -> JsonPrimitive(if (index == 0) tag else "$tag-$index")
                    key == "detour" && value is JsonPrimitive ->
                        renamed[value.contentOrNull]?.let { JsonPrimitive(it) } ?: value
                    else -> value
                }
            },
        )
        return Exit(
            tag = tag,
            outbounds = outbounds.mapIndexed { i, entry -> retag(entry, i) },
            endpoints = endpoints.mapIndexed { i, entry -> retag(entry, outbounds.size + i) },
        )
    }

    // ----- Rust brain wire (brain.rs perapp_routing) -----
    //
    // Fields are framed "-1\n" (null) or "<length>\n<chars>\n".
    // A profile travels as id, name, managed-core flag
    // (aether/psiphon/geph settings on the original profile) and
    // its unsealed source: kind ("link"/"singbox"/"other"),
    // sing-box json, link, and the SingBoxLinks fragment for Link
    // profiles. unsealed() (Sealed decryption, Ikev2-on-sing-box
    // transform) and SingBoxLinks.parse are not mirrored in Rust
    // yet, so the encoder supplies their results; when each is
    // used, and the Unsupported when a fragment is absent, is
    // decided in Rust exactly as exitOf decides it. The env
    // trailer carries LocalProxyAuth.current (read without
    // throwing) and hasAesGcmHardware().

    private fun paCall(fields: List<String?>): List<String?>? =
        rustBrainCall("perapp_routing", paFrame(fields))?.let(::paParseFramed)

    private fun paFrame(fields: List<String?>): String = buildString {
        fields.forEach { field ->
            if (field == null) {
                append("-1\n")
            } else {
                append(field.length).append('\n').append(field).append('\n')
            }
        }
    }

    private fun paParseFramed(wire: String): List<String?>? {
        val fields = ArrayList<String?>()
        var at = 0
        while (at < wire.length) {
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
        return fields
    }

    private fun paBool(value: Boolean): String = if (value) "1" else "0"

    private fun paProfileFields(profile: VpnProfile): List<String?> {
        val managed = profile.aetherSettings() != null || profile.psiphonSettings() != null ||
            profile.gephSettings() != null
        val (kind, json, link, fragment) = when (val src = profile.unsealed().source) {
            is ProfileSource.Link -> listOf(
                "link",
                null,
                src.link,
                runCatching { SingBoxLinks.parse(src.link).fragment }.getOrNull(),
            )
            is ProfileSource.SingBox -> listOf("singbox", src.json, src.link, null)
            else -> listOf("other", null, null, null)
        }
        return listOf(profile.id, profile.name, paBool(managed), kind, json, link, fragment)
    }

    private fun paEnvFields(): List<String?> {
        val auth = LocalProxyAuth.current
        return listOf(auth?.user, auth?.pass, paBool(hasAesGcmHardware()))
    }
}
