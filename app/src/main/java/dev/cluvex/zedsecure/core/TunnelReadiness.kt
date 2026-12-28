package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.core.AppLog as Log
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocketFactory

object TunnelReadiness {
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
    ): Boolean {
        repeat(attempts) { i ->
            if (attempt(socksPort, timeoutMs, host, port, quiet)) return true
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
    fun exitLoc(socksPort: Int, timeoutMs: Int = 10_000): String? =
        traceFields(socksPort, timeoutMs)?.get("loc")?.uppercase()?.takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } }

    fun exitColo(socksPort: Int, timeoutMs: Int = 10_000): String? {
        val trace = exitTrace(socksPort, timeoutMs) ?: return null
        return if (trace.loc != "US") null else trace.colo
    }

    /** Exit country + colo from one trace read; null = probe failed. */
    data class ExitTrace(val loc: String?, val colo: String?)

    /**
     * 3.4.18: loc and colo together. exitColo alone returned null
     * both for a closed probe and for a non-US exit, so the state
     * logic could not tell "re-probe" from "reject fail-closed".
     */
    fun exitTrace(socksPort: Int, timeoutMs: Int = 10_000): ExitTrace? {
        val fields = traceFields(socksPort, timeoutMs) ?: return null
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
        )
    }

    private fun traceFields(socksPort: Int, timeoutMs: Int): Map<String, String>? = runCatching {
        Socket().use { socket ->
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress("127.0.0.1", socksPort), 5_000)
            socket.soTimeout = timeoutMs
            val out = socket.getOutputStream()
            val input = socket.getInputStream()
            // 3.4.2 P2: authenticated HTTPS probe; plain HTTP trace
            // could be forged by an on-path after the exit, which
            // would defeat the !IR gate that trusts loc.
            if (!socks5Connect(out, input, "www.cloudflare.com", 443)) return@runCatching null
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(socket, "www.cloudflare.com", 443, true) as javax.net.ssl.SSLSocket
            ssl.sslParameters = ssl.sslParameters.apply {
                endpointIdentificationAlgorithm = "HTTPS"
            }
            ssl.startHandshake()
            val sout = ssl.outputStream
            sout.write(
                ("GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\n" +
                    "User-Agent: ZedSecure\r\nConnection: close\r\n\r\n").toByteArray(),
            )
            sout.flush()
            val body = ssl.inputStream.readBytes().toString(Charsets.UTF_8)
            body.lineSequence()
                .mapNotNull { line ->
                    val i = line.indexOf('=')
                    if (i <= 0) null else line.substring(0, i).trim() to line.substring(i + 1).trim()
                }
                .toMap()
        }
    }.getOrElse {
        Log.w(TAG, "exit trace probe via 127.0.0.1:$socksPort failed: ${it.message}")
        null
    }

    private fun attempt(
        socksPort: Int,
        timeoutMs: Int,
        host: String,
        port: Int,
        quiet: Boolean = false,
    ): Boolean = runCatching {
        Socket().use { socket ->
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress("127.0.0.1", socksPort), 5_000)
            socket.soTimeout = timeoutMs
            val out = socket.getOutputStream()
            val input = socket.getInputStream()
            if (!socks5Connect(out, input, host, port)) return@runCatching false

            out.write(
                ("HEAD / HTTP/1.1\r\nHost: $host\r\nUser-Agent: ZedSecure\r\nConnection: close\r\n\r\n")
                    .toByteArray(),
            )
            out.flush()
            input.read() >= 0
        }
    }.getOrElse {
        if (!quiet) Log.w(TAG, "readiness probe via 127.0.0.1:$socksPort failed: ${it.message}")
        false
    }

    private fun socks5Connect(out: OutputStream, input: InputStream, host: String, port: Int): Boolean {
        val credentials = dev.cluvex.zedsecure.domain.config.LocalProxyAuth.current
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

        val domain = host.toByteArray()
        val request = ByteArray(7 + domain.size)
        request[0] = 0x05
        request[1] = 0x01
        request[2] = 0x00
        request[3] = 0x03
        request[4] = domain.size.toByte()
        domain.copyInto(request, 5)
        request[5 + domain.size] = ((port shr 8) and 0xFF).toByte()
        request[6 + domain.size] = (port and 0xFF).toByte()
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
