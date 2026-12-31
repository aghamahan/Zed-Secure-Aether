package dev.cluvex.zedsecure.core

import android.content.Context
import dev.cluvex.zedsecure.core.AppLog as Log
import libv2ray.Libv2ray
import java.io.File

internal object CoreCrashLog {
    private const val TAG = "CoreCrash"
    private const val FILE = "core-crash.txt"
    private const val LAST = "core-crash-last.txt"
    private const val SHOWN = 8 * 1024

    fun install(context: Context) {
        val dir = context.noBackupFilesDir
        val problem = runCatching { Libv2ray.setCrashFile(File(dir, FILE).absolutePath) }
            .getOrElse { it.message ?: it.javaClass.simpleName }
        if (problem.isNotEmpty()) Log.w(TAG, "crash file unavailable: $problem")

        val previous = File(dir, "$FILE.prev")
        if (!previous.isFile || previous.length() == 0L) return
        val text = runCatching { previous.readText() }.getOrNull().orEmpty()
        // Rust-first (3.4.54, op extra12b_core_crash_log): metadata
        // only, crash text never crosses. Null/malformed wire or
        // fallback_kotlin keeps the Kotlin decision below. Every
        // retained copy is deleted either way (Rust deleteCount is
        // not used to limit deletion).
        val rust = RustBrain.brainCall(
            "extra12b_core_crash_log",
            "prevExists=1\nprevChars=${text.length}\ntextBlank=${if (text.isBlank()) 1 else 0}",
        )?.let { out ->
            val map = out.lineSequence().mapNotNull { line ->
                val i = line.indexOf('=')
                if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
            }.toMap()
            val shown = map["shownChars"]?.toIntOrNull()
            val decision = map["decision"]
            if (map["fallback_kotlin"] == "1" || shown == null ||
                shown != minOf(text.length, SHOWN) ||
                (decision == "delete_only" && text.isNotBlank()) ||
                (decision == "show_once_redacted_then_delete" && text.isBlank()) ||
                (decision != "delete_only" && decision != "show_once_redacted_then_delete")
            ) {
                null
            } else {
                decision to shown
            }
        }
        // Crash text can carry core metadata: show it once through
        // the redacting logger, then delete every retained copy.
        runCatching {
            previous.delete()
            File(dir, LAST).delete()
            File(context.filesDir, LAST).delete()
            File(context.filesDir, FILE).delete()
            File(context.filesDir, "$FILE.prev").delete()
        }
        val kotlinShow = text.isNotBlank()
        val shownChars = rust?.second ?: SHOWN
        // Rust-first (3.4.56, op x20_crash_recovery): flags only,
        // crash text never crosses. A blank file counts as
        // already shown (nothing to show); was_connected is
        // unknown for the previous run, so the expected action
        // is stay_idle with no restart and never a direct
        // fallback. Show is AND-gated with Kotlin (fail-closed);
        // deletion above already happened either way. Null
        // brain, malformed wire, or any disagreement falls back
        // to the Kotlin show decision.
        val recoveryShow = RustBrain.brainCall(
            "x20_crash_recovery",
            "attempts_in_window=0\nmax_attempts=3\nwas_connected=0\n" +
                "crash_file_present=1\n" +
                "crash_file_shown=${if (kotlinShow) 0 else 1}\nuser_stopped=0",
        )?.let { out ->
            val map = out.lineSequence().mapNotNull { line ->
                val i = line.indexOf('=')
                if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
            }.toMap()
            if (out.split('\n').size != map.size ||
                map.keys != setOf(
                    "action", "backoff_ms", "show_crash_once",
                    "clear_crash_file", "fallback_direct",
                ) ||
                map["action"] != "stay_idle" || map["backoff_ms"] != "0" ||
                map["fallback_direct"] != "0"
            ) {
                null
            } else {
                when (map["show_crash_once"]) {
                    "1" -> true
                    "0" -> false
                    else -> null
                }
            }
        }
        val show = kotlinShow && (recoveryShow ?: true)
        if (!show) return
        // Rust-first (3.4.56, op final8_crash_breadcrumb_redact):
        // only the already-redacted shown text crosses (LogBus
        // clean ran first, so no secret rides the wire), with
        // length/flags in the head and config/settings inclusion
        // denied. The Rust body is shown only on exact equality
        // with the Kotlin redacted text; null brain, malformed
        // wire, dropped/truncated lines, or any disagreement
        // falls back to that Kotlin text.
        val kotlinBody = LogBus.clean(text.take(shownChars))
        val rustBody = RustBrain.brainCall(
            "final8_crash_breadcrumb_redact",
            "previous_exists=1\nprevious_len=${text.length}\n" +
                "format_version=1\ninclude_config=0\ninclude_settings=0\n" +
                "---\n$kotlinBody",
        )?.let { out ->
            val sep = out.indexOf("\n---\n")
            if (sep < 0) return@let null
            val head = out.substring(0, sep)
            val body = out.substring(sep + 5)
            val map = head.lineSequence().mapNotNull { line ->
                val i = line.indexOf('=')
                if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
            }.toMap()
            val lineCount = if (kotlinBody.isEmpty()) 0 else kotlinBody.count { it == '\n' } + 1
            if (head.split('\n').size != map.size ||
                map["stage"] != "breadcrumb" || map["execute_kotlin"] != "1" ||
                map["include_config"] != "0" || map["include_settings"] != "0" ||
                map["config_request_denied"] != "0" || map["show_once"] != "1" ||
                map["dropped_lines"] != "0" || map["truncated"] != "0" ||
                map["lines_in"] != lineCount.toString() ||
                map["lines_out"] != lineCount.toString() ||
                body != kotlinBody
            ) {
                null
            } else {
                body
            }
        }
        Log.e(TAG, "the core failed during the last run:\n" + (rustBody ?: kotlinBody))
    }
}
