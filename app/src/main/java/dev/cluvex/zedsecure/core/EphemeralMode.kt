package dev.cluvex.zedsecure.core

import android.content.Context
import dev.cluvex.zedsecure.platform.rustBrainCall
import java.io.File

/**
 * Ephemeral mode (3.4.0): when enabled, keys, profiles and
 * settings live in memory only. Stores check [enabled] before
 * persisting; core work directories are redirected under
 * cacheDir/ephemeral and wiped on start and stop. The toggle
 * itself is the only persisted bit, so the mode survives a
 * restart until the user turns it off.
 *
 * Honest limit: binary cores write inside the directories they
 * are given; those directories are wiped, but a core writing
 * outside its given directory cannot be proven absent from
 * source. See SECURITY.md.
 */
object EphemeralMode {
    @Volatile var enabled: Boolean = false

    fun init(context: Context) {
        enabled = context.applicationContext
            .getSharedPreferences("zed_settings", Context.MODE_PRIVATE)
            .getBoolean("ephemeral_mode", false)
        if (enabled) wipe(context)
    }

    /** Work dir for a core: cache (wiped) in ephemeral, files otherwise. */
    fun workDir(context: Context, name: String): File {
        val base = if (enabled) File(context.cacheDir, "ephemeral") else context.filesDir
        return File(base, name).apply { mkdirs() }
    }

    fun wipe(context: Context) {
        // Rust-first (3.4.55, op x20_temp_cleanup): index ids,
        // ages, sizes and kinds only — file names/paths and file
        // contents never cross the wire. Every entry below is an
        // ephemeral-wipe target (the sealed pending config and
        // the crash file included), so Rust must select all of
        // them; null/malformed wire or any short selection falls
        // back to the previous Kotlin wipe below, unchanged, so
        // the wipe is never weakened.
        val targets = mutableListOf<Pair<File, String>>()
        File(context.cacheDir, "ephemeral").listFiles()
            ?.forEach { targets += it to "ephemeral" }
        File(context.cacheDir, "shared").listFiles()
            ?.forEach { targets += it to "shared" }
        targets += File(context.noBackupFilesDir, "pending-config.sealed") to "ephemeral"
        targets += File(context.noBackupFilesDir, "core-crash.txt") to "crash"
        val now = System.currentTimeMillis()
        val rows = targets.mapIndexed { index, (file, kind) ->
            val age = (now - file.lastModified()).coerceAtLeast(0L)
            val size = if (file.isFile) file.length().coerceAtLeast(0L) else 0L
            "$index|$age|$size|$kind"
        }.joinToString("\n")
        val connected = VpnManager.status.value.state.isActive
        val rustDelete = rustBrainCall(
            "x20_temp_cleanup",
            "connected=${if (connected) 1 else 0}\nephemeral=1\n---\n$rows",
        )?.let { out ->
            val fields = out.lineSequence().mapNotNull { line ->
                val i = line.indexOf('=')
                if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
            }.toMap()
            val ids = fields["delete"]?.takeIf { it.isNotEmpty() }
                ?.split(',')?.map { it.toIntOrNull() ?: return@let null }
                ?: if (targets.isEmpty()) emptyList() else return@let null
            if (fields["rejected_names"] != "0" ||
                ids.size != targets.size ||
                ids.toSet() != targets.indices.toSet()
            ) {
                null
            } else {
                ids
            }
        }
        if (rustDelete != null) {
            rustDelete.forEach { index ->
                runCatching { targets[index].first.deleteRecursively() }
            }
            // The (now empty) roots go too, as before.
            runCatching { File(context.cacheDir, "ephemeral").deleteRecursively() }
            runCatching { File(context.cacheDir, "shared").deleteRecursively() }
            return
        }
        runCatching { File(context.cacheDir, "ephemeral").deleteRecursively() }
        runCatching { File(context.cacheDir, "shared").deleteRecursively() }
        runCatching { File(context.noBackupFilesDir, "pending-config.sealed").delete() }
        runCatching { File(context.noBackupFilesDir, "core-crash.txt").delete() }
    }
}
