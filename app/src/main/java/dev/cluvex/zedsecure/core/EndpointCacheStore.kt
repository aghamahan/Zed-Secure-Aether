package dev.cluvex.zedsecure.core

import android.content.Context
import dev.cluvex.zedsecure.platform.AndroidKeyValueStore
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json

/**
 * Synchronized persistence for the per-network endpoint cache.
 * Read-modify-write happens from the quality thread and the
 * pin-failure path, so every operation is locked on this object.
 * Corrupt JSON is ignored (empty cache), never a crash.
 */
object EndpointCacheStore {
    private const val KEY = "entries"
    private val json = Json { ignoreUnknownKeys = true }
    private val serializer = MapSerializer(String.serializer(), EndpointEntry.serializer())

    @Synchronized
    fun get(context: Context, kind: String): EndpointEntry? = load(context)[kind]

    @Synchronized
    fun put(context: Context, kind: String, entry: EndpointEntry?) {
        val map = load(context).toMutableMap()
        if (entry == null) map.remove(kind) else map[kind] = entry
        store(context).putString(KEY, json.encodeToString(serializer, map))
    }

    /** Merge a measured entry for [kind]; returns the stored entry. */
    @Synchronized
    fun mergeMeasured(context: Context, kind: String, measured: EndpointEntry): EndpointEntry {
        val incumbent = load(context)[kind]
        val merged = EndpointCache.merge(incumbent, measured, measured.measuredAtMs)
        put(context, kind, merged)
        return merged
    }

    private fun store(context: Context) =
        AndroidKeyValueStore(context.applicationContext, "endpoint_cache")

    private fun load(context: Context): Map<String, EndpointEntry> {
        val raw = store(context).getString(KEY) ?: return emptyMap()
        return runCatching { json.decodeFromString(serializer, raw) }.getOrDefault(emptyMap())
    }
}
