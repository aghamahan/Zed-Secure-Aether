package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.rustBrainCall

/**
 * US city/state pairs that host a well-known Cloudflare colo, for
 * the Aether exit-state preference. Atlanta is a city in the state
 * of Georgia, Chicago a city in Illinois, Dallas a city in Texas;
 * labels always read "City — State (XX)" so city and state are
 * never confused (3.4.18, device feedback).
 *
 * Best effort by construction: the core's exit-loc policy knows
 * countries, not states. The app reads loc+colo from Cloudflare's
 * trace through the finished tunnel. A matching colo means
 * Cloudflare served the tunnel from that city; the egress IP's
 * registered location can still differ, so no city/state is ever
 * guaranteed. A healthy US exit in another state is accepted
 * (see [UsStateExitPolicy]) instead of killing the connection.
 */
object UsStates {
    data class State(
        val code: String,
        val stateName: String,
        val city: String,
        val colos: Set<String>,
    ) {
        /** "Atlanta — Georgia" (city — state). */
        val name: String get() = "$city — $stateName"
    }

    val STATES: List<State> = listOf(
        State("AK", "Alaska", "Anchorage", setOf("ANC")),
        State("AL", "Alabama", "Birmingham", setOf("BHM")),
        State("AR", "Arkansas", "Little Rock", setOf("LIT")),
        State("AZ", "Arizona", "Phoenix", setOf("PHX")),
        State("CA", "California", "Los Angeles", setOf("LAX", "SFO", "SJC", "SAN")),
        State("CO", "Colorado", "Denver", setOf("DEN")),
        State("FL", "Florida", "Miami", setOf("MIA", "MCO", "TPA", "JAX")),
        State("GA", "Georgia", "Atlanta", setOf("ATL")),
        State("HI", "Hawaii", "Honolulu", setOf("HNL")),
        State("IA", "Iowa", "Des Moines", setOf("DSM")),
        State("ID", "Idaho", "Boise", setOf("BOI")),
        State("IL", "Illinois", "Chicago", setOf("ORD")),
        State("IN", "Indiana", "Indianapolis", setOf("IND")),
        State("KS", "Kansas", "Wichita", setOf("ICT")),
        State("KY", "Kentucky", "Louisville", setOf("SDF")),
        State("LA", "Louisiana", "New Orleans", setOf("MSY")),
        State("MA", "Massachusetts", "Boston", setOf("BOS")),
        State("MD", "Maryland", "Baltimore", setOf("BWI")),
        State("MI", "Michigan", "Detroit", setOf("DTW")),
        State("MN", "Minnesota", "Minneapolis", setOf("MSP")),
        State("MO", "Missouri", "Kansas City", setOf("MCI", "STL")),
        State("MS", "Mississippi", "Jackson", setOf("JAN")),
        State("NC", "North Carolina", "Charlotte", setOf("CLT")),
        State("NE", "Nebraska", "Omaha", setOf("OMA")),
        State("NJ", "New Jersey", "Newark", setOf("EWR")),
        State("NM", "New Mexico", "Albuquerque", setOf("ABQ")),
        State("NV", "Nevada", "Las Vegas", setOf("LAS", "RNO")),
        State("NY", "New York", "New York", setOf("JFK", "LGA")),
        State("OH", "Ohio", "Columbus", setOf("CMH")),
        State("OK", "Oklahoma", "Oklahoma City", setOf("OKC", "TUL")),
        State("OR", "Oregon", "Portland", setOf("PDX")),
        State("PA", "Pennsylvania", "Philadelphia", setOf("PHL", "PIT")),
        State("SC", "South Carolina", "Charleston", setOf("CHS")),
        State("TN", "Tennessee", "Nashville", setOf("BNA", "MEM")),
        State("TX", "Texas", "Dallas", setOf("DFW", "IAH", "AUS", "HOU")),
        State("UT", "Utah", "Salt Lake City", setOf("SLC")),
        State("VA", "Virginia", "Ashburn", setOf("IAD", "DCA", "RIC")),
        State("WA", "Washington", "Seattle", setOf("SEA")),
        State("WI", "Wisconsin", "Milwaukee", setOf("MKE")),
    )

    /** Colo code to its city, for labelling the actual exit. */
    private val COLO_CITY: Map<String, String> = mapOf(
        "ANC" to "Anchorage", "BHM" to "Birmingham", "LIT" to "Little Rock",
        "PHX" to "Phoenix", "LAX" to "Los Angeles", "SFO" to "San Francisco",
        "SJC" to "San Jose", "SAN" to "San Diego", "DEN" to "Denver",
        "MIA" to "Miami", "MCO" to "Orlando", "TPA" to "Tampa",
        "JAX" to "Jacksonville", "ATL" to "Atlanta", "HNL" to "Honolulu",
        "DSM" to "Des Moines", "BOI" to "Boise", "ORD" to "Chicago",
        "IND" to "Indianapolis", "ICT" to "Wichita", "SDF" to "Louisville",
        "MSY" to "New Orleans", "BOS" to "Boston", "BWI" to "Baltimore",
        "DTW" to "Detroit", "MSP" to "Minneapolis", "MCI" to "Kansas City",
        "STL" to "St. Louis", "JAN" to "Jackson", "CLT" to "Charlotte",
        "OMA" to "Omaha", "EWR" to "Newark", "ABQ" to "Albuquerque",
        "LAS" to "Las Vegas", "RNO" to "Reno", "JFK" to "New York",
        "LGA" to "New York", "CMH" to "Columbus", "OKC" to "Oklahoma City",
        "TUL" to "Tulsa", "PDX" to "Portland", "PHL" to "Philadelphia",
        "PIT" to "Pittsburgh", "CHS" to "Charleston", "BNA" to "Nashville",
        "MEM" to "Memphis", "DFW" to "Dallas", "IAH" to "Houston",
        "AUS" to "Austin", "HOU" to "Houston", "SLC" to "Salt Lake City",
        "IAD" to "Ashburn", "DCA" to "Washington", "RIC" to "Richmond",
        "SEA" to "Seattle", "MKE" to "Milwaukee",
    )

    fun byCode(code: String): State? =
        STATES.firstOrNull { it.code.equals(code.trim(), ignoreCase = true) }

    fun stateOfColo(colo: String?): State? {
        val c = colo?.trim()?.uppercase().orEmpty()
        if (c.isEmpty()) return null
        return STATES.firstOrNull { c in it.colos }
    }

    /** True when [colo] is a known Cloudflare colo inside [stateCode]. */
    fun coloInState(stateCode: String, colo: String?): Boolean {
        val state = byCode(stateCode) ?: return false
        val c = colo?.trim()?.uppercase().orEmpty()
        return c.isNotEmpty() && c in state.colos
    }

    /**
     * Human label of an actual exit colo: "Chicago — Illinois (ORD)".
     * Unknown colos stay as the bare code; never invent a city.
     */
    fun coloLabel(colo: String?): String {
        val c = colo?.trim()?.uppercase().orEmpty()
        if (c.isEmpty()) return "?"
        val city = COLO_CITY[c] ?: return c
        val state = stateOfColo(c) ?: return "$city ($c)"
        return "$city — ${state.stateName} ($c)"
    }
}

/**
 * 3.4.18 decision for a US-state preference, pure and unit-tested.
 *
 * Device log (3.4.17): gool+nat64 landed on ORD (Chicago, US)
 * twice, the app killed the healthy US tunnel each time hunting
 * Atlanta and ended with no connection. A state is a preference,
 * never a reason to drop a proven US exit:
 * - loc != US (incl. IR): reject, fail closed, never accept.
 * - loc == US, colo in wanted state: accept (match).
 * - loc == US, other colo: one bounded retry for the wanted
 *   state; if another US colo comes again (or attempts run out)
 *   accept the healthy US exit and report it as-is.
 * - probe unreadable (loc null): re-probe the same tunnel; the
 *   caller bounds that, it is not a state miss.
 */
object UsStateExitPolicy {
    enum class Decision {
        ACCEPT_MATCH, ACCEPT_OTHER_US, RETRY_STATE,
        REJECT_NON_US, REJECT_STATE_STRICT, PROBE_AGAIN,
    }

    const val MAX_ATTEMPTS = 3

    fun decide(
        stateCode: String,
        loc: String?,
        colo: String?,
        attempt: Int,
        otherUsSeen: Int,
        maxAttempts: Int = MAX_ATTEMPTS,
        strict: Boolean = false,
    ): Decision {
        val kotlin = kotlinDecide(
            stateCode, loc, colo, attempt, otherUsSeen, maxAttempts, strict,
        )
        // Rust-first (op us_state_exit_policy): state code and
        // the proven loc/colo only. The Rust decision is used
        // only on exact equality with Kotlin (decision, action,
        // colo label/in-state, wanted name/known); its message
        // field is shape-checked but never consumed -- the
        // caller's Kotlin message stands. Null/malformed/
        // mismatched wire, or a field the key=value wire cannot
        // carry, falls back to the Kotlin decision unchanged.
        val wireState = stateCode.trim().uppercase()
        val wireLoc = loc?.trim()?.uppercase().orEmpty()
        val wireColo = colo?.trim()?.uppercase().orEmpty()
        if (listOf(wireState, wireLoc, wireColo).any { value ->
                value.any { it == '\n' || it == '\r' }
            }
        ) {
            return kotlin
        }
        val out = rustBrainCall(
            "us_state_exit_policy",
            buildString {
                appendLine("stateCode=$wireState")
                appendLine("loc=$wireLoc")
                appendLine("colo=$wireColo")
                appendLine("attempt=$attempt")
                appendLine("otherUsSeen=$otherUsSeen")
                appendLine("maxAttempts=$maxAttempts")
                appendLine("strict=${if (strict) 1 else 0}")
            },
        ) ?: return kotlin
        val fields = mutableMapOf<String, String>()
        for (line in out.split('\n')) {
            if (line.isEmpty()) continue
            val i = line.indexOf('=')
            if (i <= 0 ||
                fields.put(line.substring(0, i), line.substring(i + 1)) != null
            ) {
                return kotlin
            }
        }
        val expectedAction = when (kotlin) {
            Decision.ACCEPT_MATCH, Decision.ACCEPT_OTHER_US -> "accept"
            Decision.REJECT_NON_US, Decision.REJECT_STATE_STRICT -> "reject"
            Decision.RETRY_STATE -> "retry"
            Decision.PROBE_AGAIN ->
                if (attempt < maxAttempts) "retry" else "reject"
        }
        if (fields.keys != setOf(
                "decision", "action", "message", "coloLabel",
                "coloInState", "wantedName", "stateKnown",
            ) ||
            fields["decision"] != kotlin.name ||
            fields["action"] != expectedAction ||
            fields["coloLabel"] != UsStates.coloLabel(colo) ||
            fields["coloInState"] != if (
                UsStates.coloInState(stateCode, colo)
            ) {
                "1"
            } else {
                "0"
            } ||
            fields["wantedName"] != (UsStates.byCode(stateCode)?.name ?: "") ||
            fields["stateKnown"] != if (
                UsStates.byCode(stateCode) != null
            ) {
                "1"
            } else {
                "0"
            }
        ) {
            return kotlin
        }
        return Decision.entries.firstOrNull {
            it.name == fields["decision"]
        } ?: kotlin
    }

    private fun kotlinDecide(
        stateCode: String,
        loc: String?,
        colo: String?,
        attempt: Int,
        otherUsSeen: Int,
        maxAttempts: Int = MAX_ATTEMPTS,
        strict: Boolean = false,
    ): Decision {
        val l = loc?.trim()?.uppercase().orEmpty()
        if (l.isEmpty()) return Decision.PROBE_AGAIN
        if (l != "US") return Decision.REJECT_NON_US
        if (UsStates.coloInState(stateCode, colo)) return Decision.ACCEPT_MATCH
        // Healthy US exit, wrong state. Default (preference):
        // retry once for the wanted state; a second other-US colo
        // proves the colo is stable on this network, so keep the
        // connection instead of killing it again. Strict opt-in
        // (user really wants that state): bounded retries, then
        // fail closed with a clear message, never silently accept
        // another state and never label it as the wanted one.
        if (strict) {
            return if (attempt >= maxAttempts) {
                Decision.REJECT_STATE_STRICT
            } else {
                Decision.RETRY_STATE
            }
        }
        return if (otherUsSeen >= 1 || attempt >= maxAttempts) {
            Decision.ACCEPT_OTHER_US
        } else {
            Decision.RETRY_STATE
        }
    }
}
