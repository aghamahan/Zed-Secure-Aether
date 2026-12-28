package dev.cluvex.zedsecure.data.net

import dev.cluvex.zedsecure.core.VpnManager
import dev.cluvex.zedsecure.domain.model.ConnectionState
import dev.cluvex.zedsecure.platform.httpGetViaSocks
import dev.cluvex.zedsecure.platform.currentTimeMillis
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

object GeoLookup {
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }
    private val cacheLock = Mutex()
    private val cache = HashMap<String, String>()

    private const val FAILURE_TTL_MS = 10 * 60_000L
    private val failures = HashMap<String, Long>()


    suspend fun countryOf(host: String): String? {
        if (host.isBlank() || host == "-") return null
        val now = currentTimeMillis()
        cacheLock.withLock {
            cache[host]?.let { return it }
            failures[host]?.let { if (now - it < FAILURE_TTL_MS) return null }
        }

        // Fail closed: never resolve the server host on the real
        // network and never send its IP to a geo API direct. Only an
        // IP literal already in the config may be looked up, and only
        // through the authenticated tunnel SOCKS.
        val ip = host.trim().trim('[', ']').takeIf { it.isNotBlank() && it.all { c -> c.isDigit() || c == '.' || c == ':' || c in 'a'..'f' || c in 'A'..'F' } && (it.contains('.') || it.contains(':')) }
            ?: return null.also { rememberFailure(host) }
        val tunnel = VpnManager.activeSocksPort.takeIf { VpnManager.status.value.state == ConnectionState.Connected }
            ?: return null.also { rememberFailure(host) }
        val body = runCatching {
            httpGetViaSocks("https://api.ip.sb/geoip/$ip", socksPort = tunnel, connectTimeoutMs = 6_000, readTimeoutMs = 6_000)
        }.getOrNull() ?: return null.also { rememberFailure(host) }

        val code = runCatching {
            val obj = json.parseToJsonElement(body).jsonObject
            obj["country_code"]?.jsonPrimitive?.content
                ?: obj["countryCode"]?.jsonPrimitive?.content
        }.getOrNull()?.takeIf { it.length == 2 }?.uppercase()

        if (code != null) cacheLock.withLock { cache[host] = code } else rememberFailure(host)
        return code
    }

    private suspend fun rememberFailure(host: String) {
        cacheLock.withLock { failures[host] = currentTimeMillis() }
    }
}
