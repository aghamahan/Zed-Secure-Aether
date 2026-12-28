package dev.cluvex.zedsecure.core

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
    fun next(
        current: FallbackStage,
        autoFallbackEnabled: Boolean,
        userStopped: Boolean,
        establishedOnce: Boolean,
        psiphonPairingAvailable: Boolean,
        gephProfileAvailable: Boolean,
        killSwitchHolding: Boolean,
    ): FallbackStage {
        if (!autoFallbackEnabled || userStopped || establishedOnce) return FallbackStage.GIVE_UP
        return when (current) {
            FallbackStage.AETHER ->
                if (psiphonPairingAvailable) FallbackStage.PSIPHON_CHAIN
                else if (gephProfileAvailable && killSwitchHolding) FallbackStage.GEPH
                else FallbackStage.GIVE_UP
            FallbackStage.PSIPHON_CHAIN ->
                if (gephProfileAvailable && killSwitchHolding) FallbackStage.GEPH
                else FallbackStage.GIVE_UP
            FallbackStage.GEPH, FallbackStage.GIVE_UP -> FallbackStage.GIVE_UP
        }
    }
}
