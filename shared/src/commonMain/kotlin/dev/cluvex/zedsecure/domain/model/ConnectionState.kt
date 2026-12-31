package dev.cluvex.zedsecure.domain.model

import dev.cluvex.zedsecure.platform.rustBrainCall

enum class ConnectionState {
    Idle,
    Connecting,
    Connected,
    Reconnecting,
    Disconnecting,
    Error;

    // Rust-first (3.4.55, op connection_flags): isActive /
    // isTransitioning come from the Rust flags for this state,
    // cached per state so composition never crosses JNI twice
    // for the same state. Null or malformed wire falls back to
    // the Kotlin expressions below, unchanged. No server name
    // exists at this site, so hasServerName is sent as 0 and
    // dockRowVisible / serverActionKey are validated, not used.
    val isActive: Boolean
        get() = flags().first

    val isTransitioning: Boolean
        get() = flags().second

    private var cachedFlags: Pair<Boolean, Boolean>? = null

    private fun flags(): Pair<Boolean, Boolean> {
        synchronized(flagsLock) { cachedFlags?.let { return it } }
        val fallback =
            (this == Connecting || this == Connected || this == Reconnecting) to
                (this == Connecting || this == Reconnecting || this == Disconnecting)
        val resolved = rustBrainCall(
            "connection_flags",
            "state=$name\nhasServerName=0",
        )?.let { out ->
            val fields = mutableMapOf<String, String>()
            for (line in out.split('\n')) {
                val i = line.indexOf('=')
                if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                    return@let null
                }
            }
            val boolFields = listOf(
                "isActive", "isTransitioning", "on", "busy", "locked",
                "error", "acceptsTap", "dockRowVisible",
            )
            if (fields.keys != setOf(
                    "state", "labelKey", "actionKey", "containerKind",
                    "serverActionKey",
                ) + boolFields ||
                fields["state"] != name ||
                boolFields.any { fields[it] !in setOf("0", "1") } ||
                fields["labelKey"] !in setOf(
                    "state_idle", "state_connecting", "state_connected",
                    "state_reconnecting", "state_disconnecting", "state_error",
                ) ||
                fields["actionKey"] !in setOf(
                    "action_connect", "action_disconnect",
                    "action_cancel", "state_disconnecting",
                ) ||
                fields["containerKind"] !in setOf("idle", "active", "error") ||
                fields["serverActionKey"] !in setOf(
                    "noir_servers_use", "noir_servers_switch",
                )
            ) {
                null
            } else {
                (fields.getValue("isActive") == "1") to
                    (fields.getValue("isTransitioning") == "1")
            }
        } ?: fallback
        synchronized(flagsLock) { cachedFlags = resolved }
        return resolved
    }

    private companion object {
        val flagsLock = Any()
    }
}
