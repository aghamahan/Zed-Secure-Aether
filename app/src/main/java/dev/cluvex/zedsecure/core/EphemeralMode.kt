package dev.cluvex.zedsecure.core

import android.content.Context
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
        runCatching { File(context.cacheDir, "ephemeral").deleteRecursively() }
        runCatching { File(context.cacheDir, "shared").deleteRecursively() }
        runCatching { File(context.noBackupFilesDir, "pending-config.sealed").delete() }
        runCatching { File(context.noBackupFilesDir, "core-crash.txt").delete() }
    }
}
