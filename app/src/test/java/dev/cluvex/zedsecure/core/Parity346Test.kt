package dev.cluvex.zedsecure.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class Parity346Test {
    @Test fun parityCorpusPresent() {
        var dir: File? = File(System.getProperty("user.dir"))
        var corpus: File? = null
        while (dir != null && corpus == null) {
            val c = File(dir, "docs/parity-corpus")
            if (c.isDirectory) corpus = c else dir = dir.parentFile
        }
        val files = requireNotNull(corpus).listFiles { f -> f.extension == "tsv" }.orEmpty()
        assertEquals(16, files.size)
        assertTrue(files.sumOf { it.readLines().count { l -> l.isNotBlank() } } >= 140)
    }

    @Test fun lanAuthGuardLockoutAndSession() {
        val g = LanAuthGuard()
        repeat(5) { g.recordFailure("192.168.1.2", 1_000L + it) }
        assertTrue(g.isLocked("192.168.1.2", 2_000L))
        assertFalse(g.isLocked("192.168.1.2", 400_000L))
        g.recordSuccess("192.168.1.3", 1_000L)
        assertFalse(g.sessionExpired("192.168.1.3", 100_000L))
        assertTrue(g.sessionExpired("192.168.1.3", 1_000_000L))
    }

    @Test fun lanBindMustBePrivateInterface() {
        assertTrue(dev.cluvex.zedsecure.domain.config.XrayJsonBuilder.LanShare.isPrivateLanAddress("192.168.1.5"))
        assertFalse(dev.cluvex.zedsecure.domain.config.XrayJsonBuilder.LanShare.isPrivateLanAddress("0.0.0.0"))
        assertFalse(dev.cluvex.zedsecure.domain.config.XrayJsonBuilder.LanShare.isPrivateLanAddress(null))
    }
}
