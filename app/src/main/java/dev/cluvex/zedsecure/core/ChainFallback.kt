package dev.cluvex.zedsecure.core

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
    fun decide(
        userEnabledChainFallback: Boolean,
        explicitCrossChainProfile: Boolean,
        alreadyEscalated: Boolean,
        userStopped: Boolean,
        sessionCurrent: Boolean,
        establishedOnce: Boolean,
        pairingAvailable: Boolean,
    ): ChainFallbackDecision =
        if (userEnabledChainFallback && !explicitCrossChainProfile &&
            !alreadyEscalated && !userStopped && sessionCurrent &&
            !establishedOnce && pairingAvailable
        ) ChainFallbackDecision.ESCALATE
        else ChainFallbackDecision.SURFACE_ERROR
}
