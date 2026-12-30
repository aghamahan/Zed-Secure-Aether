package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.rustBrainCall
import dev.cluvex.zedsecure.platform.secureRandomToken
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray

object SingBoxConfigs {
    const val TUN_TAG = "zed-tun"

    const val LOCAL_TAG = "zed-local"

    const val BLOCKED_APP = "zedsecure.blocked"

    data class Prepared(
        val json: String,

        val socksPort: Int,

        val addedTun: Boolean,
    )

    fun prepareForDevice(
        json: String,
        socksPort: Int = LocalProxy.SOCKS_PORT,
        ipv6: Boolean = true,

        device: DeviceOptions = DeviceOptions(),

        lan: XrayJsonBuilder.LanShare? = null,
    ): Prepared {
        // Rust brain first (brain.rs singbox_prepare_device, which
        // also mirrors ImportedListeners.singBox closing); framed
        // fields in, framed json/socksPort/addedTun out. Any null
        // or malformed wire falls through to the original Kotlin
        // body below, which also reproduces the throw for a
        // non-object config.
        rustBrainCall(
            "singbox_prepare_device",
            frameFields(
                listOf(
                    json,
                    socksPort.toString(),
                    if (ipv6) "1" else "0",
                    device.stack,
                    if (device.strictRoute) "1" else "0",
                    device.mtu.toString(),
                    if (device.storeCache) "1" else "0",
                    device.ntpServer,
                ) + lanFields(lan),
            ),
        )?.let { wire ->
            parseFramed(wire, 3)?.let { fields ->
                val port = fields[1]?.toIntOrNull()
                val addedTun = when (fields[2]) {
                    "1" -> true
                    "0" -> false
                    else -> null
                }
                if (fields[0] != null && port != null && addedTun != null) {
                    return Prepared(fields[0]!!, port, addedTun)
                }
            }
        }
        val given = SingBoxJson.parse(json) as? JsonObject
            ?: throw IllegalArgumentException("the sing-box config is not a JSON object")
        val localPort = openLocalPort(given)
        val root = ConfigSanitizer.singBox(given)
        val inbounds = inboundsOf(root)

        val hasTun = inbounds.any { it.string("type") == "tun" }

        val newInbounds = buildJsonArray {
            if (!hasTun) add(tunInbound(ipv6, device))

            inbounds.forEach { add(if (it.string("type") == "tun") withDeviceOptions(it, device) else it) }
            if (localPort == null) add(localInbound(socksPort))
            lanInbounds(lan, inbounds).forEach { add(it) }
        }

        val route = root["route"] as? JsonObject
        val newRoute = if (hasTun) route else routeForAddedTun(route)

        val prepared = JsonObject(buildMap {
            putAll(root)
            put("inbounds", newInbounds)
            if (newRoute != null) put("route", newRoute)
            experimentalWithCache(root, device)?.let { put("experimental", it) }
            ntp(root, device)?.let { put("ntp", it) }
        })
        return Prepared(SingBoxJson.encode(prepared), localPort ?: socksPort, addedTun = !hasTun)
    }

    data class PreparedDesktop(
        val json: String,

        val socksPort: Int,

        val clashApi: String,

        val clashSecret: String?,
    )

    fun prepareForDesktop(
        json: String,
        socksPort: Int,
        clashApiPort: Int,
        lan: XrayJsonBuilder.LanShare? = null,
    ): PreparedDesktop {
        // Rust brain first (brain.rs singbox_prepare_desktop);
        // framed fields in, framed json/socksPort/clashApi/
        // clashSecret out. Generated secrets come from the OS
        // random source in Rust; if it is unavailable the op
        // returns null and the original Kotlin body below runs.
        rustBrainCall(
            "singbox_prepare_desktop",
            frameFields(
                listOf(json, socksPort.toString(), clashApiPort.toString()) + lanFields(lan),
            ),
        )?.let { wire ->
            parseFramed(wire, 4)?.let { fields ->
                val port = fields[1]?.toIntOrNull()
                if (fields[0] != null && port != null && fields[2] != null) {
                    return PreparedDesktop(fields[0]!!, port, fields[2]!!, fields[3])
                }
            }
        }
        val given = SingBoxJson.parse(json) as? JsonObject
            ?: throw IllegalArgumentException("the sing-box config is not a JSON object")
        val localPort = openLocalPort(given)
        val root = ConfigSanitizer.singBox(given)
        val inbounds = inboundsOf(root).filter { it.string("type") != "tun" }
        val newInbounds = buildJsonArray {
            inbounds.forEach { add(it) }
            if (localPort == null) add(localInbound(socksPort))
            lanInbounds(lan, inbounds).forEach { add(it) }
        }

        val experimental = root["experimental"] as? JsonObject
        val clash = experimental?.get("clash_api") as? JsonObject
        val controller = clash?.string("external_controller")?.takeIf { it.isNotBlank() } ?: "127.0.0.1:$clashApiPort"
        val secret = clash?.string("secret")?.takeIf { it.isNotBlank() } ?: secureRandomToken(32)
        val newExperimental = JsonObject(buildMap<String, JsonElement> {
            experimental?.let { putAll(it) }
            put("clash_api", JsonObject(buildMap {
                clash?.let { putAll(it) }
                put("external_controller", JsonPrimitive(controller))
                put("secret", JsonPrimitive(secret))
            }))
        })

        val route = root["route"] as? JsonObject
        val rules = (route?.get("rules") as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        val newRules = buildJsonArray {
            if (rules.none { it.string("action") == "sniff" && it["inbound"] == null }) {
                add(buildJsonObject { put("action", "sniff") })
            }
            if (rules.none { it.string("action") == "hijack-dns" }) add(buildJsonObject {
                put("protocol", "dns")
                put("action", "hijack-dns")
            })
            rules.forEach { add(it) }
        }
        val newRoute = JsonObject(buildMap<String, JsonElement> {
            route?.let { putAll(it) }
            put("rules", newRules)
        })

        val prepared = JsonObject(buildMap {
            putAll(root)
            put("inbounds", newInbounds)
            put("route", newRoute)
            put("experimental", newExperimental)
            lockedServices(root)?.let { put("services", it) }
        })
        return PreparedDesktop(
            json = SingBoxJson.encode(prepared),
            socksPort = localPort ?: socksPort,
            clashApi = controller,
            clashSecret = secret,
        )
    }

    fun localPortOf(json: String): Int? {
        // Rust brain first (brain.rs singbox_local_port); one
        // framed field in, one framed port-or-null out.
        rustBrainCall("singbox_local_port", frameFields(listOf(json)))?.let { wire ->
            parseFramed(wire, 1)?.let { fields ->
                if (fields[0] == null) return null
                fields[0]?.toIntOrNull()?.let { return it }
            }
        }
        val inbounds = (SingBoxJson.parse(json) as? JsonObject)?.let(::inboundsOf).orEmpty()
        return inbounds.firstOrNull { it.string("tag") == LOCAL_TAG }?.int("listen_port") ?: openLocalPort(inbounds)
    }

    private fun inboundsOf(root: JsonObject): List<JsonObject> =
        (root["inbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()

    private fun openLocalPort(root: JsonObject): Int? = openLocalPort(inboundsOf(root))

    private fun openLocalPort(inbounds: List<JsonObject>): Int? = inbounds.firstNotNullOfOrNull { inbound ->
        val type = inbound.string("type")
        val listen = inbound.string("listen")
        val open = (inbound["users"] as? JsonArray).isNullOrEmpty()
        if ((type == "mixed" || type == "socks") && open && listen != null && ImportedListeners.isLoopback(listen)) {
            inbound.int("listen_port")
        } else null
    }

    private fun lanInbounds(lan: XrayJsonBuilder.LanShare?, taken: List<JsonObject>): List<JsonObject> {
        if (lan == null || !lan.isUsable) return emptyList()
        val ports = taken.mapNotNull { it.int("listen_port") }
        val wanted = listOfNotNull("socks" to lan.port, ("http" to lan.port + 1).takeIf { lan.http })
        return wanted.filter { (_, port) -> port !in ports }.map { (type, port) ->
            buildJsonObject {
                put("type", type)
                put("tag", "zed-lan-$type")
                put("listen", lan.bindAddress)
                put("listen_port", port)
                if (lan.auth) putJsonArray("users") {
                    add(buildJsonObject {
                        put("username", lan.username)
                        put("password", lan.password)
                    })
                }
            }
        }
    }

    data class DeviceOptions(

        val stack: String = "",
        val strictRoute: Boolean = false,

        val mtu: Int = 0,

        val storeCache: Boolean = false,

        val ntpServer: String = "",
    )

    private fun tunInbound(ipv6: Boolean, device: DeviceOptions) = buildJsonObject {
        put("type", "tun")
        put("tag", TUN_TAG)
        putJsonArray("address") {
            add(JsonPrimitive("172.19.0.1/30"))
            if (ipv6) add(JsonPrimitive("fdfe:dcba:9876::1/126"))
        }
        put("auto_route", true)

        if (device.stack.isNotBlank()) put("stack", device.stack)
        if (device.mtu > 0) put("mtu", device.mtu)
        if (device.strictRoute) put("strict_route", true)
    }

    private fun withDeviceOptions(tun: JsonObject, device: DeviceOptions): JsonObject {
        val changes = buildMap<String, JsonElement> {
            if (device.stack.isNotBlank()) put("stack", JsonPrimitive(device.stack))
            if (device.strictRoute) put("strict_route", JsonPrimitive(true))
            // Imported TUNs must also capture IPv6, or v6 traffic
            // bypasses the tunnel entirely.
            val addresses = (tun["address"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
            if (addresses.none { it.contains(':') }) {
                put("address", buildJsonArray {
                    addresses.forEach { add(JsonPrimitive(it)) }
                    if (addresses.isEmpty()) add(JsonPrimitive("172.19.0.1/30"))
                    add(JsonPrimitive("fdfe:dcba:9876::1/126"))
                })
            }
        }
        return if (changes.isEmpty()) tun else JsonObject(tun + changes)
    }

    private fun experimentalWithCache(root: JsonObject, device: DeviceOptions): JsonElement? {
        if (!device.storeCache) return null
        val experimental = root["experimental"] as? JsonObject
        if ((experimental?.get("cache_file") as? JsonObject) != null) return null
        return JsonObject(
            buildMap<String, JsonElement> {
                experimental?.let { putAll(it) }
                put("cache_file", buildJsonObject { put("enabled", true) })
            },
        )
    }

    private fun ntp(root: JsonObject, device: DeviceOptions): JsonElement? {
        if (device.ntpServer.isBlank() || root["ntp"] != null) return null
        return buildJsonObject {
            put("enabled", true)
            put("server", device.ntpServer)
            put("interval", "30m")
        }
    }

    fun guardForDevice(json: String): String {
        // Rust brain first (brain.rs singbox_guard_device); one
        // framed field in, one framed field out. Generated
        // secrets come from the OS random source in Rust; if it
        // is unavailable the op returns null and the original
        // Kotlin body below runs.
        rustBrainCall("singbox_guard_device", frameFields(listOf(json)))?.let { wire ->
            parseFramed(wire, 1)?.let { fields ->
                fields[0]?.let { return it }
            }
        }
        val root = SingBoxJson.parse(json) as? JsonObject ?: return json
        val route = root["route"] as? JsonObject
        val rules = (route?.get("rules") as? JsonArray).orEmpty()
        val guard = buildJsonObject {
            putJsonArray("package_name") { add(BLOCKED_APP) }
            put("action", "reject")
        }
        val guarded = rules.firstOrNull() == guard
        val experimental = root["experimental"] as? JsonObject
        val lockedClash = (experimental?.get("clash_api") as? JsonObject)
            ?.takeIf { !it.string("external_controller").isNullOrBlank() && it.string("secret").isNullOrBlank() }
            ?.let { JsonObject(it + ("secret" to JsonPrimitive(secureRandomToken(32)))) }
        val lockedServices = lockedServices(root)
        if (guarded && lockedClash == null && lockedServices == null) return json
        val changes = buildMap<String, JsonElement> {
            if (!guarded) put("route", JsonObject(buildMap<String, JsonElement> {
                route?.let { putAll(it) }
                put("rules", JsonArray(listOf<JsonElement>(guard) + rules))
            }))
            if (lockedClash != null) put("experimental", JsonObject(experimental + ("clash_api" to lockedClash)))
            if (lockedServices != null) put("services", lockedServices)
        }
        return SingBoxJson.encode(JsonObject(root + changes))
    }

    private fun lockedServices(root: JsonObject): JsonArray? {
        val services = root["services"] as? JsonArray ?: return null
        val locked = services.map { element ->
            val service = element as? JsonObject
            if (service == null || service.string("type") != "api" || !service.string("secret").isNullOrBlank()) element
            else JsonObject(service + ("secret" to JsonPrimitive(secureRandomToken(32))))
        }
        return if (locked == services.toList()) null else JsonArray(locked)
    }

    private fun localInbound(port: Int) = buildJsonObject {
        put("type", "mixed")
        put("tag", LOCAL_TAG)
        put("listen", "127.0.0.1")
        put("listen_port", port)
    }

    private fun routeForAddedTun(route: JsonObject?): JsonObject {
        val rules = (route?.get("rules") as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        val sniffs = rules.any { it.string("action") == "sniff" }
        val hijacks = rules.any { it.string("action") == "hijack-dns" }
        val newRules = buildJsonArray {
            if (!sniffs) add(buildJsonObject {
                put("inbound", TUN_TAG)
                put("action", "sniff")
            })
            if (!hijacks) add(buildJsonObject {
                put("protocol", "dns")
                put("action", "hijack-dns")
            })
            rules.forEach { add(it) }
        }
        return JsonObject(buildMap<String, JsonElement> {
            route?.let { putAll(it) }
            put("rules", newRules)
        })
    }

    private fun JsonObject.string(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull

    private fun JsonObject.int(key: String): Int? =
        (this[key] as? JsonPrimitive)?.let { it.intOrNull ?: it.contentOrNull?.toIntOrNull() }

    // Rust-brain wire framing, same as CustomConfig: each field is
    // "-1\n" (null) or "<length>\n<chars>\n" (Kotlin String length).
    private fun frameFields(fields: List<String?>): String = buildString {
        fields.forEach { field ->
            if (field == null) {
                append("-1\n")
            } else {
                append(field.length).append('\n').append(field).append('\n')
            }
        }
    }

    private fun lanFields(lan: XrayJsonBuilder.LanShare?): List<String?> =
        if (lan == null) {
            listOf(null, null, null, null, null, null)
        } else {
            listOf(
                lan.port.toString(),
                lan.username,
                lan.password,
                if (lan.udp) "1" else "0",
                if (lan.auth) "1" else "0",
                if (lan.http) "1" else "0",
            )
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
}
