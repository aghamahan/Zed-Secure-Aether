package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.platform.rustBrainCall
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket

object LocalPortPicker {
    private val loopback: InetAddress = InetAddress.getByName("127.0.0.1")
    private val windows = System.getProperty("os.name").orEmpty().startsWith("Windows")

    fun isFree(port: Int): Boolean = runCatching {
        ServerSocket().use {
            if (!windows) it.reuseAddress = true
            it.bind(InetSocketAddress(loopback, port))
        }
        true
    }.getOrDefault(false)

    // Rust-first (3.4.55, op extra12_port_select): port numbers
    // only; no config, credential or LocalProxyAuth token crosses
    // the wire, and the caller still binds and authenticates the
    // chosen port exactly as before. Kotlin still probes the
    // device with isFree() (only it can), so every skipped scan
    // port that was not caller-taken is reported as occupied and
    // Rust must re-derive the same bind port (or the same
    // scan-exhausted ephemeral verdict) from taken/occupied.
    // Null/malformed wire or any disagreement returns null here
    // and the caller falls back to the Kotlin scan result /
    // ephemeral loop, unchanged. The internal/policyOk fields
    // are format-checked only, never used as a gate: the Rust
    // internal list does not know LocalPorts.LAN_SOCKS (10880),
    // so gating on it would reject a port Kotlin deliberately
    // prefers.
    private fun rustPort(
        pair: Boolean,
        preferred: Int,
        taken: Set<Int>,
        occupied: List<Int>,
        span: Int,
        kotlinPort: Int?,
    ): Int? {
        val out = rustBrainCall(
            "extra12_port_select",
            "mode=${if (pair) "pair" else "single"}\n" +
                "preferred=$preferred\n" +
                "taken=${taken.sorted().joinToString(",")}\n" +
                "occupied=${occupied.joinToString(",")}\n" +
                "span=$span\n" +
                "waited=${if (pair) 1 else 0}",
        ) ?: return null
        val fields = mutableMapOf<String, String>()
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                return null
            }
        }
        if (fields["internal"] !in setOf("0", "1") ||
            fields["policyOk"] !in setOf("0", "1")
        ) {
            return null
        }
        if (kotlinPort == null) {
            // Ephemeral verdict only; the caller performs the OS
            // ephemeral allocation itself, as before.
            return if (fields["action"] == "ephemeral" &&
                fields["port"] == "0" &&
                fields["moved"] == "1"
            ) {
                0
            } else {
                null
            }
        }
        return if (fields["action"] == "bind" &&
            fields["port"] == kotlinPort.toString() &&
            fields["pairPort"] == (if (pair) (kotlinPort + 1).toString() else "") &&
            fields["moved"] == (if (kotlinPort != preferred) "1" else "0")
        ) {
            kotlinPort
        } else {
            null
        }
    }

    fun pick(preferred: Int, taken: Set<Int> = emptySet(), span: Int = 40): Int {
        val limit = minOf(preferred + span, 65_536)
        var kotlin: Int? = null
        for (port in preferred until limit) {
            if (port !in taken && isFree(port)) {
                kotlin = port
                break
            }
        }
        if (kotlin != null) {
            val occupied = (preferred until kotlin).filter { it !in taken }
            // Rust-first (3.4.55, op extra12_port_select,
            // mode=single): null/malformed/disagreeing wire
            // falls back to the Kotlin scan result.
            return rustPort(false, preferred, taken, occupied, span, kotlin) ?: kotlin
        }
        // Scan exhausted: Rust must agree on the ephemeral
        // verdict; either way the OS ephemeral loop below is the
        // execution and the fallback, unchanged.
        val occupied = (preferred until limit).filter { it !in taken }
        rustPort(false, preferred, taken, occupied, span, null)
        while (true) {
            val port = ServerSocket(0, 1, loopback).use { it.localPort }
            if (port !in taken) return port
        }
    }

    /** Unpredictable ephemeral loopback port for internal cores. */
    fun pickRandom(taken: Set<Int> = emptySet()): Int {
        while (true) {
            val port = ServerSocket(0, 1, loopback).use { it.localPort }
            if (port !in taken && port > 1024) return port
        }
    }

    fun pickPair(preferred: Int, taken: Set<Int> = emptySet(), span: Int = 200): Int {
        val limit = minOf(preferred + span, 65_535)
        var kotlin: Int? = null
        var port = preferred
        while (port < limit) {
            if (port !in taken && port + 1 !in taken && isFree(port) && isFree(port + 1)) {
                kotlin = port
                break
            }
            port += 2
        }
        // waited=1 mirrors freePairFor, which only calls pickPair
        // after its wait deadline: a busy preferred pair steps to
        // preferred+2, exactly the Kotlin scan's next candidate.
        // span-2 keeps the Rust scan window ending where the
        // Kotlin window ends despite that +2 start.
        if (kotlin != null) {
            val occupied = (preferred until kotlin).filter { it !in taken }
            // Rust-first (3.4.55, op extra12_port_select,
            // mode=pair): null/malformed/disagreeing wire falls
            // back to the Kotlin scan result.
            return rustPort(true, preferred, taken, occupied, span - 2, kotlin) ?: kotlin
        }
        val occupied = (preferred until limit).filter { it !in taken }
        rustPort(true, preferred, taken, occupied, span - 2, null)
        while (true) {
            val ephemeral = ServerSocket(0, 1, loopback).use { it.localPort }
            if (ephemeral < 65_535 && ephemeral !in taken && ephemeral + 1 !in taken &&
                isFree(ephemeral + 1)
            ) {
                return ephemeral
            }
        }
    }
}
