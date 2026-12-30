package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.rustBrainCall

object AutoSelectTags {
    const val GROUP = "proxy"

    private const val PREFIX = "proxy@"

    fun member(index: Int): String = "$PREFIX$index"

    fun isMember(tag: String): Boolean =
        tag.length > PREFIX.length && tag.startsWith(PREFIX) && tag.substring(PREFIX.length).all { it.isDigit() }
}

object AutoSelectIds {
    const val ALL = "auto:all"
    const val MANUAL = "auto:manual"
    private const val SUBSCRIPTION = "auto:sub:"

    // Rust-first (3.4.36, op auto_select_id): one coarse crossing
    // per decision; the Kotlin bodies are deleted. Null brain is
    // fail-closed: of() yields ALL only for a null scope, isAuto()
    // is false, subscriptionOf() throws exactly like before.
    private fun call(scopeKind: String, subscriptionId: String, checkId: String): Map<String, String>? {
        val out = rustBrainCall(
            "auto_select_id",
            "scopeKind=$scopeKind\nsubscriptionId=$subscriptionId\ncheckId=$checkId",
        ) ?: return null
        val map = HashMap<String, String>(4)
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i > 0) map[line.substring(0, i)] = line.substring(i + 1)
        }
        return map
    }

    fun of(subscriptionId: String?): String {
        val kind = when (subscriptionId) {
            null -> "all"
            "" -> "manual"
            else -> "sub"
        }
        return call(kind, subscriptionId ?: "", "")?.get("id")
            ?: when (subscriptionId) {
                null -> ALL
                "" -> MANUAL
                else -> ALL
            }
    }

    fun isAuto(id: String?): Boolean =
        id != null && call("all", "", id)?.get("isAuto") == "1"

    fun subscriptionOf(id: String): String? {
        val m = call("all", "", id)
        return when (m?.get("subscriptionKind")) {
            "all" -> null
            "manual" -> ""
            "sub" -> m["subscriptionId"] ?: ""
            else -> throw IllegalArgumentException("not an auto-select id: $id")
        }
    }
}

sealed interface AutoMember {
    val profileId: String

    data class Server(override val profileId: String, val server: ServerConfig) : AutoMember

    data class Custom(override val profileId: String, val rawJson: String) : AutoMember

    data class SingBox(override val profileId: String, val fragment: String, val carrier: String?) : AutoMember
}

data class AutoSelectTuning(
    val probeUrl: String = "",
    val probeTimeoutSec: Int = 5,

    val activeIntervalSec: Int = 30,

    val sweepIntervalMin: Int = 10,

    val switchMarginPercent: Int = 30,

    val retry: Boolean = true,

    val initialProfileId: String? = null,

    val excludedCountries: Set<String> = emptySet(),
)

data class RuleGroup(
    val members: List<AutoMember>,

    val initialProfileId: String? = null,
)

data class AutoSelectBuild(
    val json: String,

    val memberProfiles: Map<String, String>,

    val skipped: List<String>,
)

class AutoSelectNoMembersException(val skipped: Int, val excluded: Int = 0) :
    Exception(
        if (excluded > 0) "every server in this group is in a country you excluded from auto-select"
        else "auto-select has no usable server ($skipped skipped)",
    )
