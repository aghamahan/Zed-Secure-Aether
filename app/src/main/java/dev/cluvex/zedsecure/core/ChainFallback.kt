package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.platform.rustBrainField

enum class ChainFallbackDecision { ESCALATE, SURFACE_ERROR }

/**
 * Chain-as-fallback only (item 3): the default stays single-tunnel.
 * Exactly one escalation to a Psiphon-carrier + Aether-exit chain is
 * allowed, and only when the user enabled it, the profile is not an
 * explicit cross-chain, this session has not escalated or established
 * yet, the user did not stop, the session is still current, and an
 * unambiguous Psiphon+Aether pairing exists. Every other case
 * surfaces the original error; chain failure never re-escalates.
 */
object ChainFallback {
    // Rust-first (3.4.36, op chain_fallback). Null brain surfaces
    // the original error; it never escalates unproven.
    fun decide(
        userEnabledChainFallback: Boolean,
        explicitCrossChainProfile: Boolean,
        alreadyEscalated: Boolean,
        userStopped: Boolean,
        sessionCurrent: Boolean,
        establishedOnce: Boolean,
        pairingAvailable: Boolean,
    ): ChainFallbackDecision {
        fun b(v: Boolean) = if (v) 1 else 0
        val decision = rustBrainField(
            "chain_fallback",
            "userEnabledChainFallback=${b(userEnabledChainFallback)}\n" +
                "explicitCrossChainProfile=${b(explicitCrossChainProfile)}\n" +
                "alreadyEscalated=${b(alreadyEscalated)}\nuserStopped=${b(userStopped)}\n" +
                "sessionCurrent=${b(sessionCurrent)}\nestablishedOnce=${b(establishedOnce)}\n" +
                "pairingAvailable=${b(pairingAvailable)}",
            "decision",
        )
        return if (decision == "ESCALATE") ChainFallbackDecision.ESCALATE
        else ChainFallbackDecision.SURFACE_ERROR
    }
}
