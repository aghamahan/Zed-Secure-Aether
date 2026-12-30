package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.platform.rustBrainField

/**
 * Auto-fallback chain (3.4.0): Aether -> Psiphon -> Geph,
 * on by default, fail-closed between engines and never to
 * direct traffic. Stage 1 is the existing chain escalation
 * (Psiphon carrier + Aether exit). Stage 2 (Geph) only runs
 * when a Geph profile exists and the user has not stopped;
 * Geph registration/broker traffic is direct by design, so
 * stage 2 requires the kill-switch holding TUN to be up first
 * and is never started while another tunnel is established.
 * See SECURITY.md for what is proven and what needs the phone.
 */
enum class FallbackStage { AETHER, PSIPHON_CHAIN, GEPH, GIVE_UP }

object AutoFallback {
    // Rust-first (3.4.36, op auto_fallback). Null brain is
    // GIVE_UP: never direct, never an unproven escalation.
    fun next(
        current: FallbackStage,
        autoFallbackEnabled: Boolean,
        userStopped: Boolean,
        establishedOnce: Boolean,
        psiphonPairingAvailable: Boolean,
        gephProfileAvailable: Boolean,
        killSwitchHolding: Boolean,
    ): FallbackStage {
        fun b(v: Boolean) = if (v) 1 else 0
        val next = rustBrainField(
            "auto_fallback",
            "current=${current.name}\nautoFallbackEnabled=${b(autoFallbackEnabled)}\n" +
                "userStopped=${b(userStopped)}\nestablishedOnce=${b(establishedOnce)}\n" +
                "psiphonPairingAvailable=${b(psiphonPairingAvailable)}\n" +
                "gephProfileAvailable=${b(gephProfileAvailable)}\nkillSwitchHolding=${b(killSwitchHolding)}",
            "next",
        )
        return FallbackStage.entries.firstOrNull { it.name == next } ?: FallbackStage.GIVE_UP
    }
}
