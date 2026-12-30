package dev.cluvex.zedsecure.core

import android.net.LocalSocket
import android.net.LocalSocketAddress
import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 3.4.23: authenticated loopback front for a core that listens
 * only on a unix socket inside the app-private directory (Tor).
 * The core has no TCP listener at all, so another app cannot
 * dial it directly; this proxy is the only TCP path and it
 * requires the per-session token (SOCKS5 username/password,
 * constant-time compare, immediate reject on no/wrong token).
 * The token is never logged.
 */
class AuthSocksProxy(
    private val listenPort: Int,
    private val user: String,
    private val pass: String,
    private val upstream: () -> Upstream,
) {
    class Upstream(
        val input: InputStream,
        val output: OutputStream,
        private val closer: Closeable,
    ) : Closeable {
        override fun close() = runCatching { closer.close() }.let { }
    }

    private val active = AtomicBoolean(false)
    private var server: ServerSocket? = null
    private val permits = Semaphore(MAX_CLIENTS)
    private val authGuard = LanAuthGuard()

    fun start(): Boolean {
        if (!active.compareAndSet(false, true)) return true
        return try {
            val socket = ServerSocket()
            socket.reuseAddress = false
            socket.bind(InetSocketAddress("127.0.0.1", listenPort))
            server = socket
            Thread({ acceptLoop(socket) }, "auth-socks-accept").apply {
                isDaemon = true
                start()
            }
            true
        } catch (e: Exception) {
            active.set(false)
            false
        }
    }

    fun stop() {
        active.set(false)
        runCatching { server?.close() }
        server = null
    }

    private fun acceptLoop(socket: ServerSocket) {
        while (active.get()) {
            val client = try {
                socket.accept()
            } catch (e: Exception) {
                break
            }
            if (!permits.tryAcquire()) {
                runCatching { client.close() }
                continue
            }
            Thread({
                try {
                    handle(client)
                } catch (_: Exception) {
                    // Client ended or presented a bad token; nothing to log (never the token).
                } finally {
                    permits.release()
                    runCatching { client.close() }
                }
            }, "auth-socks-client").apply { isDaemon = true; start() }
        }
    }

    private fun handle(client: Socket) {
        client.tcpNoDelay = true
        client.soTimeout = HANDSHAKE_TIMEOUT_MS
        val input = client.getInputStream()
        val output = client.getOutputStream()
        val peer = client.inetAddress?.hostAddress ?: "unknown"
        if (authGuard.isLocked(peer)) return
        if (!authenticate(input, output, user, pass)) { authGuard.recordFailure(peer); return }
        authGuard.recordSuccess(peer)

        val up = upstream()
        try {
            // The core on the unix socket speaks plain SOCKS5
            // no-auth; only this process can reach that socket.
            up.output.write(byteArrayOf(0x05, 0x01, 0x00))
            up.output.flush()
            val choice = readExactly(up.input, 2) ?: return
            if (choice[0] != 0x05.toByte() || choice[1] != 0x00.toByte()) return
            client.soTimeout = 900_000 // 15-minute idle session timeout
            val toUpstream = Thread({
                runCatching { input.copyTo(up.output) }
                runCatching { up.output.flush() }
                runCatching { client.shutdownInput() }
            }, "auth-socks-up").apply { isDaemon = true; start() }
            runCatching { up.input.copyTo(output) }
            runCatching { output.flush() }
            runCatching { client.shutdownOutput() }
            toUpstream.join(JOIN_MS)
        } finally {
            up.close()
        }
    }

    companion object {
        private const val MAX_CLIENTS = 512
        private const val HANDSHAKE_TIMEOUT_MS = 10_000
        private const val JOIN_MS = 2_000L

        /** Unix-socket upstream inside the app-private directory. */
        fun unixUpstream(path: String): () -> Upstream = {
            val socket = LocalSocket()
            socket.connect(LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM))
            Upstream(socket.inputStream, socket.outputStream, socket)
        }

        /**
         * SOCKS5 greeting + username/password subnegotiation.
         * No token, wrong token, or a greeting that does not offer
         * username/password auth is rejected immediately.
         */
        internal fun authenticate(
            input: InputStream,
            output: OutputStream,
            user: String,
            pass: String,
        ): Boolean {
            val head = readExactly(input, 2) ?: return false
            if (head[0] != 0x05.toByte()) return false
            val methods = readExactly(input, head[1].toInt() and 0xFF) ?: return false
            if (methods.none { it == 0x02.toByte() }) {
                output.write(byteArrayOf(0x05, 0xFF.toByte()))
                output.flush()
                return false
            }
            output.write(byteArrayOf(0x05, 0x02))
            output.flush()
            val authHead = readExactly(input, 2) ?: return false
            if (authHead[0] != 0x01.toByte()) return false
            val givenUser = readExactly(input, authHead[1].toInt() and 0xFF) ?: return false
            val passLen = readExactly(input, 1) ?: return false
            val givenPass = readExactly(input, passLen[0].toInt() and 0xFF) ?: return false
            val ok = MessageDigest.isEqual(givenUser, user.toByteArray()) &&
                MessageDigest.isEqual(givenPass, pass.toByteArray())
            output.write(byteArrayOf(0x01, if (ok) 0x00 else 0x01))
            output.flush()
            return ok
        }

        private fun readExactly(input: InputStream, n: Int): ByteArray? {
            if (n == 0) return ByteArray(0)
            val buf = ByteArray(n)
            var read = 0
            while (read < n) {
                val r = input.read(buf, read, n - read)
                if (r < 0) return null
                read += r
            }
            return buf
        }
    }
}
