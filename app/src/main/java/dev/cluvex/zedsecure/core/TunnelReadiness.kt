package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.core.AppLog as Log
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocketFactory

object TunnelReadiness {
    private val networkEpoch = java.util.concurrent.atomic.AtomicLong(0)
    fun noteNetworkChanged() { networkEpoch.incrementAndGet() }
    data class Evidence(val bytes: Int, val dnsOk: Boolean, val generation: Int, val currentGeneration: Int, val epoch: Long, val currentEpoch: Long)
    fun accepts(e: Evidence): Boolean = e.bytes > 0 && e.dnsOk && e.generation == e.currentGeneration && e.epoch == e.currentEpoch

    private const val TAG = "TunnelReadiness"

    private const val PROBE_HOST = "cp.cloudflare.com"
    private const val PROBE_PORT = 80

    const val DNS_TUNNEL_TIMEOUT_MS = 30_000

    fun verify(
        socksPort: Int,
        timeoutMs: Int = DNS_TUNNEL_TIMEOUT_MS,
        host: String = PROBE_HOST,
        port: Int = PROBE_PORT,

        attempts: Int = 1,
        quiet: Boolean = false,
        credentials: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.Credentials? = null,
    ): Boolean {
        val generation = dev.cluvex.zedsecure.core.VpnManager.status.value.sessionId
        val epoch = networkEpoch.get()
        repeat(attempts) { i ->
            val uidBefore = runCatching { android.net.TrafficStats.getUidRxBytes(android.os.Process.myUid()) }.getOrDefault(-1L)
            val probeBytes = attemptBytes(socksPort, timeoutMs, host, port, quiet, credentials)
            val uidAfter = runCatching { android.net.TrafficStats.getUidRxBytes(android.os.Process.myUid()) }.getOrDefault(-1L)
            val tunBytes = if (uidBefore >= 0 && uidAfter > uidBefore) (uidAfter - uidBefore).coerceAtMost(Int.MAX_VALUE.toLong()).toInt() else 0
            val bytes = minOf(probeBytes, tunBytes)
            val dnsOk = bytes > 0 && dnsViaSocks(socksPort, timeoutMs, credentials)
            val evidence = Evidence(bytes, dnsOk, generation, dev.cluvex.zedsecure.core.VpnManager.status.value.sessionId, epoch, networkEpoch.get())
            if (accepts(evidence)) return true
            if (i < attempts - 1) Thread.sleep(700)
        }
        return false
    }

    /**
     * Cloudflare colo of the finished tunnel, read from the trace
     * endpoint through the SOCKS proxy; null when unreadable or the
     * exit country is not the US. Used for the best-effort US-state
     * preference (colo city, not a guaranteed IP location).
     */
    /** Exit country (loc) of the finished tunnel from the trace endpoint. */
    fun exitLoc(
        socksPort: Int,
        timeoutMs: Int = 10_000,
        credentials: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.Credentials? = null,
    ): String? =
        traceFields(socksPort, timeoutMs, credentials = credentials)?.first?.get("loc")?.uppercase()?.takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } }

    fun exitColo(socksPort: Int, timeoutMs: Int = 10_000): String? {
        val trace = exitTrace(socksPort, timeoutMs) ?: return null
        return if (trace.loc != "US") null else trace.colo
    }

    /** Exit country + colo from one trace read; null = probe failed. */
    data class ExitTrace(val loc: String?, val colo: String?, val bytes: Int = 0)

    /**
     * 3.4.18: loc and colo together. exitColo alone returned null
     * both for a closed probe and for a non-US exit, so the state
     * logic could not tell "re-probe" from "reject fail-closed".
     */
    fun exitTrace(
        socksPort: Int,
        timeoutMs: Int = 10_000,
        host: String = "www.cloudflare.com",
        credentials: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.Credentials? = null,
    ): ExitTrace? {
        val (fields, bytes) = traceFields(socksPort, timeoutMs, host, credentials) ?: return null
        // Strict parse (kain 3.4.18): loc is exactly two letters,
        // colo exactly three; anything missing/malformed is a
        // closed probe, never an accepted unknown exit. loc and
        // colo come atomically from this one in-tunnel TLS trace
        // response, never from a direct request.
        return ExitTrace(
            loc = fields["loc"]?.uppercase()
                ?.takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } },
            colo = fields["colo"]?.uppercase()
                ?.takeIf { it.length == 3 && it.all { c -> c in 'A'..'Z' } },
            bytes = bytes,
        )
    }

    private fun traceFields(
        socksPort: Int,
        timeoutMs: Int,
        host: String = "www.cloudflare.com",
        credentials: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.Credentials? = null,
    ): Pair<Map<String, String>, Int>? {
        // 3.4.40 stage instrumentation: which layer dies is in the
        // log (socks-connect / tls-handshake / http-read + bytes),
        // so a dead plane is separated from DNS/front/TUN layers.
        var stage = "socks-handshake"
        var bytes = 0
        return runCatching {
        Socket().use { socket ->
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress("127.0.0.1", socksPort), 5_000)
            socket.soTimeout = timeoutMs
            val out = socket.getOutputStream()
            val input = socket.getInputStream()
            // 3.4.2 P2: authenticated HTTPS probe; plain HTTP trace
            // could be forged by an on-path after the exit, which
            // would defeat the !IR gate that trusts loc.
            if (!socks5Connect(out, input, host, 443, credentials) { stage = it }) return@runCatching null
            stage = "tls-handshake"
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(socket, host, 443, true) as javax.net.ssl.SSLSocket
            ssl.sslParameters = ssl.sslParameters.apply {
                endpointIdentificationAlgorithm = "HTTPS"
            }
            ssl.startHandshake()
            stage = "http-read"
            val sout = ssl.outputStream
            sout.write(
                ("GET /cdn-cgi/trace HTTP/1.1\r\nHost: $host\r\n" +
                    "User-Agent: ZedSecure\r\nConnection: close\r\n\r\n").toByteArray(),
            )
            sout.flush()
            val raw = ssl.inputStream.readBytes()
            bytes = raw.size
            Log.i(TAG, "exit trace probe ok stage=$stage bytes=$bytes")
            val body = raw.toString(Charsets.UTF_8)
            body.lineSequence()
                .mapNotNull { line ->
                    val i = line.indexOf('=')
                    if (i <= 0) null else line.substring(0, i).trim() to line.substring(i + 1).trim()
                }
                .toMap() to bytes
        }
    }.getOrElse {
        Log.w(TAG, "exit trace probe via 127.0.0.1:$socksPort failed stage=$stage bytes=$bytes: ${it.message}")
        null
    }
    }

    /**
     * 3.4.42 diagnostic: greeting/auth + CONNECT only, no payload.
     * Separates listener/token/process death (socks-handshake)
     * from target/DNS/data-plane death (socks-connect-target).
     * IP literal skips core-side DNS entirely.
     */
    fun connectOnly(
        socksPort: Int,
        host: String,
        port: Int,
        timeoutMs: Int = 8_000,
        credentials: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.Credentials? = null,
    ): Boolean {
        var stage = "socks-handshake"
        return runCatching {
            Socket().use { socket ->
                socket.tcpNoDelay = true
                socket.connect(InetSocketAddress("127.0.0.1", socksPort), 5_000)
                socket.soTimeout = timeoutMs
                val ok = socks5Connect(socket.getOutputStream(), socket.getInputStream(), host, port, credentials) { stage = it }
                Log.i(TAG, "connect-only $host:$port ok=$ok stage=$stage")
                ok
            }
        }.getOrElse {
            Log.w(TAG, "connect-only $host:$port failed stage=$stage: ${it.message}")
            false
        }
    }

    private fun dnsViaSocks(
        socksPort: Int,
        timeoutMs: Int,
        credentials: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.Credentials? = null,
    ): Boolean = runCatching {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", socksPort), 5_000)
            socket.soTimeout = timeoutMs.coerceAtMost(10_000)
            val out = socket.getOutputStream(); val input = socket.getInputStream()
            if (!socks5Connect(out, input, "1.1.1.1", 53, credentials)) return@runCatching false
            val q = byteArrayOf(0x12,0x34,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,7)+
                "example".toByteArray()+byteArrayOf(3)+"com".toByteArray()+byteArrayOf(0,0,1,0,1)
            out.write(byteArrayOf((q.size shr 8).toByte(), q.size.toByte())); out.write(q); out.flush()
            val lenBytes = input.readExactly(2) ?: return@runCatching false
            val len = ((lenBytes[0].toInt() and 0xff) shl 8) or (lenBytes[1].toInt() and 0xff)
            if (len < 12) return@runCatching false
            val resp = input.readExactly(len) ?: return@runCatching false
            resp[0] == 0x12.toByte() && resp[1] == 0x34.toByte() && (resp[3].toInt() and 0x0f) == 0
        }
    }.getOrDefault(false)

    private fun attemptBytes(
        socksPort: Int,
        timeoutMs: Int,
        host: String,
        port: Int,
        quiet: Boolean = false,
        credentials: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.Credentials? = null,
    ): Int = runCatching {
        Socket().use { socket ->
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress("127.0.0.1", socksPort), 5_000)
            socket.soTimeout = timeoutMs
            val out = socket.getOutputStream()
            val input = socket.getInputStream()
            if (!socks5Connect(out, input, host, port, credentials)) return@runCatching 0

            out.write(
                ("HEAD / HTTP/1.1\r\nHost: $host\r\nUser-Agent: ZedSecure\r\nConnection: close\r\n\r\n")
                    .toByteArray(),
            )
            out.flush()
            val buf = ByteArray(4096)
            val n = input.read(buf)
            if (n > 0) n else 0
        }
    }.getOrElse {
        if (!quiet) Log.w(TAG, "readiness probe via 127.0.0.1:$socksPort failed: ${it.message}")
        0
    }

    private fun socks5Connect(
        out: OutputStream,
        input: InputStream,
        host: String,
        port: Int,
        credentialsOverride: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.Credentials? = null,
        onStage: (String) -> Unit = {},
    ): Boolean {
        // 3.4.48: race cores each own a token; probes must use
        // that core's token, not the session token (3.4.47 race
        // probes authenticated with the wrong token and no
        // Aether mode could prove readiness).
        val credentials = credentialsOverride
            ?: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.current
        out.write(if (credentials != null) byteArrayOf(0x05, 0x02, 0x00, 0x02) else byteArrayOf(0x05, 0x01, 0x00))
        out.flush()
        val greeting = input.readExactly(2) ?: return false
        if (greeting[0] != 0x05.toByte()) return false
        when (greeting[1]) {
            0x00.toByte() -> Unit
            0x02.toByte() -> {
                val auth = credentials ?: return false
                val user = auth.user.toByteArray()
                val pass = auth.pass.toByteArray()
                out.write(byteArrayOf(0x01, user.size.toByte()) + user + byteArrayOf(pass.size.toByte()) + pass)
                out.flush()
                val reply = input.readExactly(2) ?: return false
                if (reply[1] != 0x00.toByte()) return false
            }
            else -> return false
        }

        onStage("socks-connect-target")
        val ipv4 = host.split('.').map { it.toIntOrNull() }
            .takeIf { it.size == 4 && it.all { v -> v != null && v in 0..255 } }
            ?.map { it!!.toByte() }
        val request = if (ipv4 != null) {
            byteArrayOf(0x05, 0x01, 0x00, 0x01) + ipv4.toByteArray() +
                byteArrayOf(((port shr 8) and 0xFF).toByte(), (port and 0xFF).toByte())
        } else {
            val domain = host.toByteArray()
            ByteArray(7 + domain.size).also { req ->
                req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03
                req[4] = domain.size.toByte()
                domain.copyInto(req, 5)
                req[5 + domain.size] = ((port shr 8) and 0xFF).toByte()
                req[6 + domain.size] = (port and 0xFF).toByte()
            }
        }
        out.write(request)
        out.flush()

        val head = input.readExactly(4) ?: return false
        if (head[1] != 0x00.toByte()) return false
        val skip = when (head[3]) {
            0x01.toByte() -> 4
            0x04.toByte() -> 16
            0x03.toByte() -> (input.read().takeIf { it >= 0 } ?: return false)
            else -> return false
        }
        return input.readExactly(skip + 2) != null
    }

    private fun InputStream.readExactly(n: Int): ByteArray? {
        val buf = ByteArray(n)
        var read = 0
        while (read < n) {
            val r = read(buf, read, n - read)
            if (r < 0) return null
            read += r
        }
        return buf
    }
}
