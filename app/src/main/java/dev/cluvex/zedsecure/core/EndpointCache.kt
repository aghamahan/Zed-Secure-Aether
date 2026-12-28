package dev.cluvex.zedsecure.core

import kotlinx.serialization.Serializable

/**
 * Per-network Aether endpoint cache (item 3).
 *
 * The core already keeps a lastconn cache, but it holds one peer for
 * every network and ranks by RTT only. This app-side cache adds the
 * two missing pieces: keying by network kind and ranking by measured
 * loss first, then ping. The key is the NetworkKind value only
 * ("wifi", "cellular", ...): NetworkKind exposes no SSID/carrier
 * identity, so all Wi-Fi networks share one entry and all cellular
 * share one. A finer key needs a new identity API (permissions and
 * privacy review), deliberately out of scope.
 */
@Serializable
data class EndpointEntry(
    val endpoint: String, // ip:port as learned from the core log
    val protocol: String,
    val transport: String,
    val lossRatio: Double, // 0.0..1.0 over the quality probes
    val medianPingMs: Long,
    val measuredAtMs: Long,
    val pinFailures: Int = 0,
)

object EndpointCache {
    const val TTL_MS = 24L * 60 * 60 * 1000
    const val MAX_PIN_FAILURES = 2

    fun isFresh(e: EndpointEntry, nowMs: Long): Boolean =
        nowMs - e.measuredAtMs in 0..TTL_MS && e.pinFailures < MAX_PIN_FAILURES

    /** Lower loss first, then lower ping; tie keeps incumbent. */
    fun better(candidate: EndpointEntry, incumbent: EndpointEntry?): Boolean {
        if (incumbent == null) return true
        if (candidate.lossRatio < incumbent.lossRatio - 0.1) return true
        if (candidate.lossRatio > incumbent.lossRatio + 0.1) return false
        // Loss within one probe step (10 probes): ping decides,
        // but only on a clear win to avoid churn.
        return candidate.medianPingMs < incumbent.medianPingMs * 0.9
    }

    fun merge(
        incumbent: EndpointEntry?,
        measured: EndpointEntry,
        nowMs: Long,
    ): EndpointEntry =
        if (incumbent == null || !isFresh(incumbent, nowMs) ||
            measured.endpoint == incumbent.endpoint ||
            better(measured, incumbent)
        ) measured.copy(pinFailures = 0)
        else incumbent

    /**
     * One pin failure keeps the entry for the next connect; the
     * second invalidates it (null) so the next connect rescans.
     * A single failure alone never triggers a fresh scan of the
     * cache entry itself.
     */
    fun onPinFailure(e: EndpointEntry): EndpointEntry? =
        e.copy(pinFailures = e.pinFailures + 1)
            .takeIf { it.pinFailures < MAX_PIN_FAILURES }
}
