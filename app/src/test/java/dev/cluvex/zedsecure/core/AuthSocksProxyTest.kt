package dev.cluvex.zedsecure.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * 3.4.23 acceptance simulation for the Tor front proxy: a fake
 * no-auth SOCKS upstream stands in for Tor on its unix socket.
 * No-token and wrong-token clients must be rejected before any
 * byte reaches the upstream; the correct token is relayed.
 * (Real different-UID proof is only possible on the phone.)
 */
class AuthSocksProxyTest {
    private val user = "ztestuser"
    private val pass = "0123456789abcdef0123456789abcdef0123456789abcdef"

    private fun withProxy(block: (Int, () -> Int) -> Unit) {
        val upstreamHits = java.util.concurrent.atomic.AtomicInteger(0)
        val fakeTor = ServerSocket(0).apply {
            Thread {
                while (!isClosed) {
                    val conn = runCatching { accept() }.getOrNull() ?: break
                    Thread {
                        upstreamHits.incrementAndGet()
                        val inp = conn.getInputStream()
                        val out = conn.getOutputStream()
                        val greet = ByteArray(3)
                        inp.readNBytes(greet, 0, 3)
                        out.write(byteArrayOf(5, 0)); out.flush()
                        // Echo one request head back as success.
                        val head = ByteArray(4)
                        inp.readNBytes(head, 0, 4)
                        out.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)); out.flush()
                        runCatching { conn.close() }
                    }.apply { isDaemon = true; start() }
                }
            }.apply { isDaemon = true; start() }
        }
        val port = ServerSocket(0).use { it.localPort }
        val proxy = AuthSocksProxy(port, user, pass) {
            val socket = Socket()
            socket.connect(InetSocketAddress("127.0.0.1", fakeTor.localPort), 3000)
            AuthSocksProxy.Upstream(socket.getInputStream(), socket.getOutputStream(), socket)
        }
        assertTrue(proxy.start())
        try {
            block(port) { upstreamHits.get() }
        } finally {
            proxy.stop()
            fakeTor.close()
        }
    }

    private fun readN(inp: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var read = 0
        while (read < n) {
            val r = inp.read(buf, read, n - read)
            if (r < 0) break
            read += r
        }
        return buf.copyOf(read)
    }

    private fun attempt(port: Int, greeting: ByteArray, auth: ByteArray?): Pair<ByteArray, ByteArray?> =
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", port), 3000)
            s.soTimeout = 3000
            val out: OutputStream = s.getOutputStream()
            val inp = s.getInputStream()
            out.write(greeting); out.flush()
            val reply = readN(inp, 2)
            var authReply: ByteArray? = null
            if (auth != null && reply.size == 2 && reply[1] == 2.toByte()) {
                out.write(auth); out.flush()
                authReply = readN(inp, 2)
            }
            reply to authReply
        }

    @Test fun noAuthOnlyGreetingRefusedWithFF() = withProxy { port, hits ->
        val (reply, _) = attempt(port, byteArrayOf(5, 1, 0), null)
        assertEquals(0xFF.toByte(), reply[1])
        Thread.sleep(150)
        assertEquals(0, hits())
    }

    @Test fun wrongTokenRejected() = withProxy { port, hits ->
        val wrong = byteArrayOf(1, user.length.toByte()) + user.toByteArray() +
            byteArrayOf(5) + "wrong".toByteArray()
        val (_, authReply) = attempt(port, byteArrayOf(5, 1, 2), wrong)
        assertEquals(1.toByte(), authReply!![1])
        Thread.sleep(150)
        assertEquals(0, hits())
    }

    @Test fun correctTokenRelayedToUpstream() = withProxy { port, hits ->
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", port), 3000)
            s.soTimeout = 3000
            val out = s.getOutputStream(); val inp = s.getInputStream()
            out.write(byteArrayOf(5, 2, 0, 2)); out.flush()
            assertEquals(2.toByte(), readN(inp, 2)[1])
            val auth = byteArrayOf(1, user.length.toByte()) + user.toByteArray() +
                byteArrayOf(pass.length.toByte()) + pass.toByteArray()
            out.write(auth); out.flush()
            assertEquals(0.toByte(), readN(inp, 2)[1])
            // CONNECT 127.0.0.1:443 through the fake upstream.
            out.write(byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1, 1, 0xBB.toByte())); out.flush()
            val head = readN(inp, 10)
            assertEquals(0.toByte(), head[1])
        }
        assertTrue(hits() >= 1)
    }

    @Test fun udpAssociateGoesThroughAuth() = withProxy { port, _ ->
        // UDP ASSOCIATE request after correct auth reaches the
        // upstream (Tor itself refuses UDP; the proxy must not
        // let it through unauthenticated, covered above).
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", port), 3000)
            s.soTimeout = 3000
            val out = s.getOutputStream(); val inp = s.getInputStream()
            out.write(byteArrayOf(5, 1, 2)); out.flush()
            readN(inp, 2)
            val auth = byteArrayOf(1, user.length.toByte()) + user.toByteArray() +
                byteArrayOf(pass.length.toByte()) + pass.toByteArray()
            out.write(auth); out.flush()
            assertEquals(0.toByte(), readN(inp, 2)[1])
            out.write(byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0)); out.flush()
            val head = readN(inp, 10)
            assertEquals(10, head.size)
        }
    }
}
