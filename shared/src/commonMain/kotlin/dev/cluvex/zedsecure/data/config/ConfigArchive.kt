package dev.cluvex.zedsecure.data.config

import dev.cluvex.zedsecure.platform.rustBrainBool
import dev.cluvex.zedsecure.platform.rustBrainCall
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.charset.Charset
import java.util.Base64
import java.util.zip.ZipInputStream

object ConfigArchive {
    private const val MAX_ENTRIES = 5_000
    private const val MAX_ENTRY_BYTES = 1 shl 20
    private const val MAX_TOTAL_BYTES = 64 shl 20

    private val SKIPPED = setOf(
        "png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "pdf", "apk", "exe", "dll", "so", "zip", "rar",
        "7z", "gz", "tgz", "tar", "xz", "mp3", "mp4", "mkv", "doc", "docx", "xls", "xlsx",
    )

    class Entry(val path: String, val text: String) {
        val baseName: String
            get() {
                // Rust brain first (brain.rs archive_entry_meta):
                // "<isOvpn 0/1>\n" then one framed field.
                rustBrainCall("archive_entry_meta", path)?.let { wire ->
                    parseMeta(wire)?.let { return it.second }
                }
                return path.substringAfterLast('/').substringBeforeLast('.').trim()
            }
        val isOvpn: Boolean
            get() {
                rustBrainCall("archive_entry_meta", path)?.let { wire ->
                    parseMeta(wire)?.let { return it.first }
                }
                return path.endsWith(".ovpn", ignoreCase = true)
            }
    }

    private fun parseMeta(wire: String): Pair<Boolean, String>? {
        val newline = wire.indexOf('\n')
        if (newline < 0) return null
        val isOvpn = when (wire.substring(0, newline)) {
            "0" -> false
            "1" -> true
            else -> return null
        }
        val rest = wire.substring(newline + 1)
        val fields = parseFramed(rest, 1) ?: return null
        val baseName = fields[0] ?: return null
        return isOvpn to baseName
    }

    private fun parseFramed(wire: String, count: Int): List<String?>? {
        val fields = ArrayList<String?>(count)
        var at = 0
        repeat(count) {
            val newline = wire.indexOf('\n', at)
            if (newline < 0) return null
            val length = wire.substring(at, newline).toIntOrNull() ?: return null
            at = newline + 1
            if (length < 0) {
                fields += null
            } else {
                if (at + length > wire.length) return null
                fields += wire.substring(at, at + length)
                at += length
                if (at >= wire.length || wire[at] != '\n') return null
                at++
            }
        }
        return if (at == wire.length) fields else null
    }

    fun isZip(bytes: ByteArray): Boolean {
        // Only the magic prefix crosses the text bridge.
        val head = Base64.getEncoder().encodeToString(bytes.copyOf(minOf(bytes.size, 4)))
        rustBrainBool("archive_is_zip", head)?.let { return it }
        return bytes.size >= 4 && bytes[0] == 0x50.toByte() && bytes[1] == 0x4B.toByte() &&
            bytes[2] == 0x03.toByte() && bytes[3] == 0x04.toByte()
    }

    fun entries(bytes: ByteArray): List<Entry> {
        // Rust brain first (brain.rs archive_entries): archive bytes
        // as base64 in, "<count>\n" + framed path/text pairs out.
        // Any malformed wire falls through to the original body.
        rustBrainCall("archive_entries", Base64.getEncoder().encodeToString(bytes))?.let { wire ->
            parseEntries(wire)?.let { return it }
        }
        val utf8 = runCatching { read(bytes, Charsets.UTF_8) }.getOrNull()
        if (utf8 != null) return utf8
        return runCatching { read(bytes, Charsets.ISO_8859_1) }.getOrDefault(emptyList())
    }

    private fun parseEntries(wire: String): List<Entry>? {
        val newline = wire.indexOf('\n')
        if (newline < 0) return null
        val count = wire.substring(0, newline).toIntOrNull() ?: return null
        if (count < 0 || count > MAX_ENTRIES) return null
        val fields = parseFramed(wire.substring(newline + 1), count * 2) ?: return null
        val entries = ArrayList<Entry>(count)
        for (i in 0 until count) {
            val path = fields[i * 2] ?: return null
            val text = fields[i * 2 + 1] ?: return null
            entries += Entry(path, text)
        }
        return entries
    }

    private fun read(bytes: ByteArray, names: Charset): List<Entry> {
        val out = ArrayList<Entry>()
        var total = 0L
        ZipInputStream(bytes.inputStream(), names).use { zip ->
            while (out.size < MAX_ENTRIES) {
                val entry = try {
                    zip.nextEntry ?: break
                } catch (e: IllegalArgumentException) {
                    throw e
                } catch (_: Exception) {
                    break
                }
                if (entry.isDirectory) continue
                val path = entry.name.replace('\\', '/')
                val name = path.substringAfterLast('/')
                if (name.isEmpty() || name.startsWith(".") || path.startsWith("__MACOSX/")) continue
                if (name.substringAfterLast('.', "").lowercase() in SKIPPED) continue
                val data = runCatching { readCapped(zip, MAX_ENTRY_BYTES) }.getOrNull() ?: continue
                total += data.size
                if (total > MAX_TOTAL_BYTES) break
                val text = data.decodeToString().trimStart('﻿').trim()
                if (text.isEmpty() || text.indexOf('\u0000') >= 0) continue
                out += Entry(path, text)
            }
        }
        return out
    }

    private fun readCapped(input: InputStream, cap: Int): ByteArray? {
        val buffer = ByteArrayOutputStream()
        val chunk = ByteArray(8192)
        while (true) {
            val n = input.read(chunk)
            if (n < 0) break
            if (buffer.size() + n > cap) return null
            buffer.write(chunk, 0, n)
        }
        return buffer.toByteArray()
    }
}
