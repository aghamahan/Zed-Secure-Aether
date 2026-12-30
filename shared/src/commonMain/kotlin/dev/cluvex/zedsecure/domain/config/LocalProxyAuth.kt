package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.installLocalProxyAuthenticator
import dev.cluvex.zedsecure.platform.secureRandomToken
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import kotlin.concurrent.Volatile

object LocalProxyAuth {
    data class Credentials(val user: String, val pass: String)

    private const val XRAY_SOCKS_TAG = "socks-in"

    private val XRAY_SOCKS_PROTOCOLS = setOf("socks", "mixed", "http")

    @Volatile
    var current: Credentials? = null
        private set

    fun begin(): Credentials {
        // 3.4.23: pass carries >=32 random bytes of entropy
        // (48 chars from a 56-char alphabet, ~279 bits), fresh
        // per VPN session, never logged or persisted.
        val credentials = Credentials(user = "z" + secureRandomToken(11), pass = secureRandomToken(48))
        current = credentials
        installLocalProxyAuthenticator()
        return credentials
    }

    fun end() {
        current = null
    }

    /** 3.4.47 race: distinct token per racing core, not current. */
    fun fresh(): Credentials =
        Credentials(user = "z" + secureRandomToken(11), pass = secureRandomToken(48))

    /** Winner token becomes session token before TUN bridge dials it. */
    fun adopt(credentials: Credentials) {
        current = credentials
        installLocalProxyAuthenticator()
    }

    /** Fail-closed: a native core must never start unauthenticated. */
    fun requireCurrent(): Credentials =
        current ?: throw IllegalStateException("local proxy auth: no session token; refusing to start core unauthenticated")

    /** socks5 URL with the session token for upstream/handshake dialers. */
    fun socksUrl(port: Int): String {
        val c = requireCurrent()
        return "socks5://${c.user}:${c.pass}@127.0.0.1:$port"
    }

    fun secureXray(json: String, credentials: Credentials, port: Int? = null): String {
        val root = runCatching { Json.parseToJsonElement(json) as? JsonObject }.getOrNull()
            ?: throw IllegalStateException("local proxy auth: unparseable Xray config")
        val inbounds = root["inbounds"] as? JsonArray
            ?: throw IllegalStateException("local proxy auth: Xray config has no inbounds")
        var changed = false
        val secured = buildJsonArray {
            inbounds.forEach { element ->
                val inbound = element as? JsonObject
                val tag = (inbound?.get("tag") as? JsonPrimitive)?.contentOrNull
                val protocol = (inbound?.get("protocol") as? JsonPrimitive)?.contentOrNull?.lowercase()
                val inboundPort = (inbound?.get("port") as? JsonPrimitive)?.contentOrNull?.trim()?.toIntOrNull()
                val listen = (inbound?.get("listen") as? JsonPrimitive)?.contentOrNull.orEmpty()
                val bridged = tag != "socks-lan" && tag != "http-lan" &&
                    (tag == XRAY_SOCKS_TAG || tag == "http-in" ||
                        (port != null && inboundPort == port) || (port != null && inboundPort == port + 1) ||
                        ImportedListeners.isLoopback(listen) || listen.isBlank())
                if (inbound != null && bridged && protocol in XRAY_SOCKS_PROTOCOLS) {
                    val settings = inbound["settings"] as? JsonObject ?: JsonObject(emptyMap())
                    add(JsonObject(inbound + ("settings" to JsonObject(settings + mapOf(
                        "auth" to JsonPrimitive("password"),
                        "accounts" to buildJsonArray {
                            add(buildJsonObject {
                                put("user", credentials.user)
                                put("pass", credentials.pass)
                            })
                        },
                    )))))
                    changed = true
                } else {
                    add(element)
                }
            }
        }
        if (!changed) throw IllegalStateException("local proxy auth: no loopback Xray inbound to secure")
        return JsonObject(root + ("inbounds" to secured)).toString()
    }

    fun secureSingBox(json: String, credentials: Credentials): String {
        val root = runCatching { SingBoxJson.parse(json) as? JsonObject }.getOrNull()
            ?: throw IllegalStateException("local proxy auth: unparseable sing-box config")
        val inbounds = root["inbounds"] as? JsonArray
            ?: throw IllegalStateException("local proxy auth: sing-box config has no inbounds")
        var changed = false
        val secured = buildJsonArray {
            inbounds.forEach { element ->
                val inbound = element as? JsonObject
                val tag = (inbound?.get("tag") as? JsonPrimitive)?.contentOrNull
                val type = (inbound?.get("type") as? JsonPrimitive)?.contentOrNull?.lowercase()
                val listen = (inbound?.get("listen") as? JsonPrimitive)?.contentOrNull.orEmpty()
                val localProxy = type in setOf("socks", "mixed", "http") &&
                    tag?.startsWith("zed-lan-") != true &&
                    (ImportedListeners.isLoopback(listen) || listen.isBlank())
                if (inbound != null && (tag == SingBoxConfigs.LOCAL_TAG || localProxy)) {
                    add(JsonObject(inbound + ("users" to buildJsonArray {
                        add(buildJsonObject {
                            put("username", credentials.user)
                            put("password", credentials.pass)
                        })
                    })))
                    changed = true
                } else {
                    add(element)
                }
            }
        }
        if (!changed) throw IllegalStateException("local proxy auth: no loopback sing-box inbound to secure")
        return JsonObject(root + ("inbounds" to secured)).toString()
    }
}
