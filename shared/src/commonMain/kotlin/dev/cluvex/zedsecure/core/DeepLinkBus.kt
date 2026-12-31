package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.domain.config.DeepLinkRequest
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

object DeepLinkBus {
    class Pending(val request: DeepLinkRequest)

    private val _pending = MutableStateFlow<Pending?>(null)
    val pending: StateFlow<Pending?> = _pending.asStateFlow()

    // FIX: a second request never silently overwrites the first.
    fun request(request: DeepLinkRequest) {
        // Rust-first (3.4.56, op x20_deep_link_route): kind and
        // pending flag only, never the link itself (a secret).
        // The host always asks the user to confirm and never
        // auto-imports, so the Kotlin route is drop when a
        // request is already pending and confirm otherwise. Null
        // brain, malformed wire, auto_import=1, or a route
        // disagreeing with Kotlin falls back to Kotlin; the CAS
        // below stays the atomic guard either way.
        val kind = when (request) {
            is DeepLinkRequest.Subscription -> "sub"
            is DeepLinkRequest.ConfigText -> "config"
        }
        val pendingBefore = _pending.value != null
        val kotlinRoute = if (pendingBefore) "drop" else "confirm"
        val route = rustBrainCall(
            "x20_deep_link_route",
            "kind=$kind\npending=${if (pendingBefore) 1 else 0}\napp_locked=0\nforeground=1",
        )?.let { out ->
            val fields = HashMap<String, String>()
            for (line in out.split('\n')) {
                val i = line.indexOf('=')
                if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                    return@let null
                }
            }
            if (fields.keys != setOf("route", "reason", "auto_import") ||
                fields["auto_import"] != "0"
            ) {
                null
            } else {
                fields["route"]?.takeIf { it == kotlinRoute }
            }
        } ?: kotlinRoute
        if (route == "drop") return
        _pending.compareAndSet(null, Pending(request))
    }

    fun clear() {
        _pending.value = null
    }
}
