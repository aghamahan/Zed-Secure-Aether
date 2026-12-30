package dev.cluvex.zedsecure.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Psiphon Homepage notices are JSON with escaped slashes; the secret must not survive. */
class LogBusCleanTest {

    @Test
    fun `homepage url with escaped slashes is fully redacted`() {
        val out = LogBus.clean(
            """Homepage: {"URL":"https:\/\/example.com\/hp?secret=ABC123"}""",
        )
        assertFalse(out.contains("ABC123"))
        assertFalse(out.contains("example.com"))
    }

    @Test
    fun `homepage url secret in path is redacted`() {
        val out = LogBus.clean("Homepage: https://example.com/hp/SECRETXYZ")
        assertFalse(out.contains("SECRETXYZ"))
    }

    @Test
    fun `escaped url query is redacted`() {
        val out = LogBus.clean(
            """Info: {"message":"see https:\/\/example.com\/x?token=zzz"}""",
        )
        assertFalse(out.contains("zzz"))
    }

    @Test
    fun `bearer token is redacted not the word bearer`() {
        val out = LogBus.clean("Authorization: Bearer SECRETXYZ")
        assertFalse(out.contains("SECRETXYZ"))
        assertTrue(out.contains("Bearer"))
    }

    @Test
    fun `env style and json token keys are redacted`() {
        assertFalse(LogBus.clean("AETHER_ACCESS_TOKEN=SECRETXYZ").contains("SECRETXYZ"))
        assertFalse(LogBus.clean("\"access_token\":\"SECRETXYZ\"").contains("SECRETXYZ"))
    }

    @Test
    fun `shared redaction corpus`() {
        var dir: File? = File(System.getProperty("user.dir"))
        var corpus: File? = null
        while (dir != null && corpus == null) {
            val candidate = File(dir, "docs/log-redaction-corpus.tsv")
            if (candidate.isFile) corpus = candidate else dir = dir.parentFile
        }
        val lines = requireNotNull(corpus).readLines().filter { it.isNotBlank() }
        assertTrue(lines.size >= 50)
        for (line in lines) {
            val parts = line.split("\t", limit = 2)
            org.junit.Assert.assertEquals(parts[1], LogBus.clean(parts[0]))
        }
    }

    @Test
    fun `ordinary prose and tls flag survive`() {
        assertTrue(LogBus.clean("token expired").contains("token expired"))
        assertTrue(LogBus.clean("AETHER_TLS_VERIFY=1").contains("AETHER_TLS_VERIFY=1"))
    }
}
