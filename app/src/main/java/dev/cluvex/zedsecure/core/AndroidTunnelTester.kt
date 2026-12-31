package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.domain.config.DnsTunnelEngineConfig
import dev.cluvex.zedsecure.domain.config.DnsTunnelProfile
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.scan.TunnelProbe
import dev.cluvex.zedsecure.scan.TunnelTester
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI

class AndroidTunnelTester : TunnelTester {
    override fun supports(profile: VpnProfile): Boolean {
        val src = profile.source as? ProfileSource.DnsTunnel ?: return false
        return src.settings.dnsTransport != DnsTunnelProfile.TRANSPORT_DOH && src.settings.domain.isNotBlank()
    }

    override suspend fun test(profile: VpnProfile, resolver: String, full: Boolean, url: String, timeoutMs: Int): TunnelProbe =
        withContext(Dispatchers.IO) {
            val settings = (profile.source as? ProfileSource.DnsTunnel)?.settings
                ?: return@withContext TunnelProbe(ok = false, error = "unsupported")
            val one = settings.copy(resolvers = resolver, resolverMode = DnsTunnelProfile.MODE_FANOUT)
            val port = ServerSocket(0).use { it.localPort }
            val start = System.nanoTime()
            // 3.4.23: ephemeral token for this probe listener;
            // the core refuses to start without listen auth.
            val probeUser = "z" + java.util.UUID.randomUUID().toString().replace("-", "").take(11)
            val probePass = java.util.UUID.randomUUID().toString().replace("-", "") +
                java.util.UUID.randomUUID().toString().replace("-", "")
            val session = try {
                zeddns.Zeddns.open(
                    DnsTunnelEngineConfig.build(
                        one, "127.0.0.1:$port", one.dnsAddress(),
                        listenAuth = DnsTunnelEngineConfig.Via("", probeUser, probePass),
                    ),
                )
            } catch (e: Throwable) {
                return@withContext TunnelProbe(ok = false, error = e.message ?: e.javaClass.simpleName)
            }
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", port), 3000)
                    s.soTimeout = timeoutMs
                    val out = s.getOutputStream()
                    val inp = s.getInputStream()
                    out.write(byteArrayOf(5, 1, 2))
                    out.flush()
                    val greet = readN(inp, 2)
                    // Rust-first (3.4.56, op extra12_probe_readiness,
                    // modes socks_greeting/socks_auth/socks_connect):
                    // reply bytes as hex and an auth-presence flag
                    // only; the probe credentials never cross. This
                    // wires the op here instead of TunnelReadiness
                    // (owned by another section). Validated Rust
                    // actions are ANDed with the exact Kotlin reply
                    // checks; null/malformed/mismatched wire falls
                    // back to those checks alone.
                    fun rustAction(input: String, expected: Map<String, String>): Map<String, String>? {
                        val outWire = RustBrain.brainCall("extra12_probe_readiness", input)
                            ?: return null
                        val fields = mutableMapOf<String, String>()
                        for (line in outWire.split('\n')) {
                            val i = line.indexOf('=')
                            if (i <= 0 ||
                                fields.put(line.substring(0, i), line.substring(i + 1)) != null
                            ) {
                                return null
                            }
                        }
                        return if (fields == expected) fields else null
                    }
                    fun hex(bytes: ByteArray): String =
                        bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
                    val greetOk = greet[0] == 5.toByte() && greet[1] == 2.toByte()
                    val rustGreet = rustAction(
                        "mode=socks_greeting\nreply=${hex(greet)}\nhasAuth=1",
                        mapOf("action" to if (greetOk) "auth" else "fail"),
                    )
                    require(greetOk && rustGreet?.get("action") != "fail") { "SOCKS greeting refused" }
                    val u = probeUser.toByteArray(); val pw = probePass.toByteArray()
                    out.write(byteArrayOf(1, u.size.toByte()) + u + byteArrayOf(pw.size.toByte()) + pw)
                    out.flush()
                    val authReply = readN(inp, 2)
                    val authOk = authReply[1] == 0.toByte()
                    val rustAuth = rustAction(
                        "mode=socks_auth\nreply=${hex(authReply)}",
                        mapOf("action" to if (authOk) "connect" else "fail"),
                    )
                    require(authOk && rustAuth?.get("action") != "fail") { "SOCKS auth refused" }
                    val ssh = settings.sshEnabled && settings.sshHost.isNotBlank()
                    val target = if (ssh) Target(settings.sshHost, settings.sshPort, "") else targetOf(url)
                    val host = target.host.toByteArray()
                    out.write(byteArrayOf(5, 1, 0, 3, host.size.toByte()) + host + byteArrayOf((target.port shr 8).toByte(), target.port.toByte()))
                    out.flush()
                    val head = readN(inp, 4)
                    require(head[1] == 0.toByte()) { "tunnel could not connect (${head[1].toInt() and 0xFF})" }
                    // Rust-first (3.4.56, op extra12_probe_readiness,
                    // mode socks_connect): the validated skipBytes
                    // value drives the bound-address read for the
                    // three SOCKS address types; an unknown type or
                    // an EOF domain length keeps the exact Kotlin
                    // behaviour below.
                    when (head[3].toInt()) {
                        1, 4 -> {
                            val kotlinSkip = if (head[3].toInt() == 1) 6 else 18
                            val rustSkip = rustAction(
                                "mode=socks_connect\nreply=${hex(head)}",
                                mapOf(
                                    "action" to "ready",
                                    "skipBytes" to kotlinSkip.toString(),
                                ),
                            )?.get("skipBytes")?.toIntOrNull()
                            readN(inp, rustSkip ?: kotlinSkip)
                        }
                        3 -> {
                            val domainLen = inp.read()
                            val kotlinSkip = domainLen + 2
                            val rustSkip = if (domainLen >= 0) {
                                rustAction(
                                    "mode=socks_connect\nreply=${hex(head)}" +
                                        "\ndomainLen=$domainLen",
                                    mapOf(
                                        "action" to "ready",
                                        "skipBytes" to kotlinSkip.toString(),
                                    ),
                                )?.get("skipBytes")?.toIntOrNull()
                            } else {
                                null
                            }
                            readN(inp, rustSkip ?: kotlinSkip)
                        }
                    }
                    val setup = elapsed(start)
                    if (ssh) {
                        val banner = readLine(inp)
                        require(banner.startsWith("SSH-")) { "no SSH banner" }
                        return@withContext TunnelProbe(ok = true, setupMs = setup, totalMs = elapsed(start))
                    }
                    if (!full) return@withContext TunnelProbe(ok = true, setupMs = setup, totalMs = setup)
                    out.write("GET ${target.path} HTTP/1.1\r\nHost: ${target.host}\r\nUser-Agent: ZedSecure\r\nConnection: close\r\n\r\n".toByteArray())
                    out.flush()
                    val status = readLine(inp)
                    val code = status.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
                    require(code in 200..399) { "HTTP $code" }
                    TunnelProbe(ok = true, setupMs = setup, totalMs = elapsed(start))
                }
            } catch (e: Throwable) {
                TunnelProbe(ok = false, totalMs = elapsed(start), error = e.message ?: e.javaClass.simpleName)
            } finally {
                runCatching { session.close() }
            }
        }

    private class Target(val host: String, val port: Int, val path: String)

    private fun targetOf(url: String): Target {
        val u = runCatching { URI(url.trim()) }.getOrNull()
        val host = u?.host?.takeIf { it.isNotBlank() } ?: "www.gstatic.com"
        val https = u?.scheme.equals("https", ignoreCase = true)
        val port = u?.port?.takeIf { it > 0 } ?: if (https) 443 else 80
        val path = u?.rawPath?.takeIf { it.isNotBlank() } ?: "/generate_204"
        return Target(host, port, path + (u?.rawQuery?.let { "?$it" } ?: ""))
    }

    private fun elapsed(start: Long): Int = ((System.nanoTime() - start) / 1_000_000).toInt()

    private fun readN(inp: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = inp.read(buf, off, n - off)
            if (r < 0) throw java.io.EOFException("closed")
            off += r
        }
        return buf
    }

    private fun readLine(inp: InputStream): String {
        val sb = StringBuilder()
        while (sb.length < 512) {
            val c = inp.read()
            if (c < 0 || c == '\n'.code) break
            if (c != '\r'.code) sb.append(c.toChar())
        }
        return sb.toString()
    }
}
