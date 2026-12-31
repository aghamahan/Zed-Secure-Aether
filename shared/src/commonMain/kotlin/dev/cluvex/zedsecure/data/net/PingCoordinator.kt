package dev.cluvex.zedsecure.data.net

import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

object PingCoordinator {
    data class Progress(val done: Int, val total: Int, val real: Boolean)

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _progress = MutableStateFlow<Progress?>(null)

    val progress: StateFlow<Progress?> = _progress.asStateFlow()

    private var job: Job? = null

    private var generation = 0

    fun start(
        profiles: List<VpnProfile>,
        useRealDelay: Boolean,
        concurrency: Int,
        delayUrl: String,
        chainConfig: (VpnProfile) -> String?,
        clearPings: (List<String>) -> Unit,
        detectCountry: Boolean = false,
        onResult: (id: String, ms: Int?, countryCode: String?) -> Unit,
        flush: () -> Unit,

        onFinished: () -> Unit = {},
    ) {
        job?.cancel()
        val mine = ++generation
        _progress.value = Progress(0, profiles.size, useRealDelay)
        job = scope.launch {
            try {
                clearPings(profiles.map { it.id })
                PingService.measureAll(
                    profiles = profiles,
                    useRealDelay = useRealDelay,
                    concurrency = concurrency,
                    delayUrl = delayUrl,
                    chainConfig = chainConfig,
                    detectCountry = detectCountry,
                    onProgress = { done, total ->
                        if (publishProgress(mine, done, total, finished = false)) {
                            _progress.value = Progress(done, total, useRealDelay)
                        }
                    },
                    onResult = onResult,
                )
            } finally {
                flush()
                if (publishProgress(mine, done = 0, total = profiles.size, finished = true)) {
                    _progress.value = null
                    onFinished()
                }
            }
        }
    }

    // Rust-first (3.4.54, op extra12_server_rank): progress mode
    // only; a stale generation never publishes. Null or malformed
    // wire falls back to the Kotlin generation check.
    private fun publishProgress(mine: Int, done: Int, total: Int, finished: Boolean): Boolean {
        val rust = rustBrainCall(
            "extra12_server_rank",
            "mode=progress\ngeneration=$generation\nmine=$mine\ndone=$done\ntotal=$total" +
                "\nfinished=${if (finished) 1 else 0}",
        )?.let { out ->
            val map = out.lineSequence().mapNotNull { line ->
                val i = line.indexOf('=')
                if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
            }.toMap()
            val publish = when (map["publish"]) { "1" -> true; "0" -> false; else -> null }
            val finishedOut = when (map["finished"]) { "1" -> true; "0" -> false; else -> null }
            if (publish == null || finishedOut == null) {
                null
            } else if (publish && (map["done"]?.toIntOrNull() != done ||
                    map["total"]?.toIntOrNull() != total || finishedOut != finished)
            ) {
                null
            } else if (!publish && finishedOut) {
                null
            } else {
                publish
            }
        }
        return rust ?: (mine == generation)
    }

    fun cancel() {
        generation++
        job?.cancel()
        job = null
        _progress.value = null
    }
}
