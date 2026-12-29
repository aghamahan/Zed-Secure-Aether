package dev.cluvex.zedsecure.core

/**
 * 3.4.34 single-core accounting (user order 2026-12-30): only the
 * engaged core may be up. Aether config -> Aether only, Psiphon ->
 * Psiphon only, Geph -> Geph only; never two cores at once except
 * an explicit chain, and then exactly carrier + final exit.
 *
 * Two pieces are bridges, not second cores, and are counted
 * explicitly instead of hidden:
 *  - the Xray routing front (FrontCore, same libgojni) that gives
 *    SOCKS-only engines TUN routing, split rules, DNS handling and
 *    the authenticated local proxy;
 *  - the TUN bridge (hev / zeptun) that moves packets between the
 *    Android TUN fd and the local SOCKS front.
 * Engines with their own TUN/DNS/routing (sing-box, OpenConnect,
 * IKEv2, Xray itself) get no front and no TUN bridge beyond what
 * their own path already uses.
 *
 * Pure decision logic: no Android types, unit-tested per engine.
 */
object EngagedCores {
    const val FRONT_BRIDGE = "xray-front-bridge"
    const val TUN_BRIDGE = "tun-bridge"

    /** SOCKS-only engines: no TUN/routing/DNS of their own. */
    val SOCKS_ENGINES = setOf(
        VpnManager.KIND_AETHER,
        VpnManager.KIND_PSIPHON,
        VpnManager.KIND_GEPH,
        VpnManager.KIND_TOR,
        VpnManager.KIND_DNS_TUNNEL,
        VpnManager.KIND_MASTERDNS,
        VpnManager.KIND_SSH,
    )

    data class Accounting(
        /** Every core/bridge allowed up for this connection. */
        val engaged: List<String>,
        /** Chain only: the member that carries the other's handshake/traffic. */
        val carrier: String? = null,
        /** Chain only: the member whose exit the user sees. */
        val exit: String? = null,
    ) {
        fun logLine(): String = buildString {
            append("cores engaged=").append(engaged.joinToString("+"))
            carrier?.let { append(" carrier=").append(it) }
            exit?.let { append(" exit=").append(it) }
        }
    }

    /**
     * The exact set allowed up for one non-chain connection.
     * [proxyOnly] drops the TUN bridge (no TUN exists); the routing
     * front stays for SOCKS engines because the authenticated local
     * proxy and routing rules live there.
     */
    fun forKind(kind: String, proxyOnly: Boolean = false): Accounting = when {
        kind in SOCKS_ENGINES -> Accounting(
            engaged = listOfNotNull(kind, FRONT_BRIDGE, TUN_BRIDGE.takeUnless { proxyOnly }),
        )
        kind == VpnManager.KIND_SNISPOOF -> Accounting(
            engaged = listOfNotNull(
                VpnManager.KIND_XRAY, VpnManager.KIND_SNISPOOF,
                TUN_BRIDGE.takeUnless { proxyOnly },
            ),
        )
        // xray / sing-box / openconnect / ikev2 carry their own
        // TUN (or the system does); xray still uses the TUN bridge
        // to reach its SOCKS inbound in VPN mode.
        kind == VpnManager.KIND_XRAY -> Accounting(
            engaged = listOfNotNull(kind, TUN_BRIDGE.takeUnless { proxyOnly }),
        )
        else -> Accounting(engaged = listOf(kind))
    }

    /**
     * Explicit chain: exactly two members. [outerKind] is the
     * carrier (it dials first, the inner handshake rides it),
     * [innerKind] is the final exit. The routing front is counted
     * when the inner is a SOCKS engine (bridgeEngine path) or when
     * an Xray carrier runs on the front controller; it is the same
     * libgojni already engaged, never a third core. Geph is never
     * a chain member (direct only, enforced by the planner).
     */
    fun forChain(innerKind: String, outerKind: String): Accounting {
        val engaged = mutableListOf(outerKind, innerKind)
        if (innerKind in SOCKS_ENGINES || innerKind == VpnManager.KIND_DNS_TUNNEL) {
            engaged += FRONT_BRIDGE
        }
        engaged += TUN_BRIDGE
        return Accounting(
            engaged = engaged.distinct(),
            carrier = outerKind,
            exit = innerKind,
        )
    }

    /** Cores that must be stopped before [accounting] may start. */
    fun stopSet(running: Collection<String>, accounting: Accounting): Set<String> =
        running.toSet() - accounting.engaged.toSet()
}
