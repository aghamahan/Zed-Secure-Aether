package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.domain.model.RulesetItem
import dev.cluvex.zedsecure.platform.rustBrainCall

data class GeoCodes(val site: Set<String>, val ip: Set<String>) {
    fun hasSite(code: String): Boolean = code.uppercase() in site

    fun hasIp(code: String): Boolean = code.uppercase() in ip

    // Csv wire forms for the Rust geo ops, built once. Codes the
    // csv wire cannot represent exactly (blank, untrimmed, or
    // containing a separator) keep every gate in Kotlin.
    internal val siteCsv: String by lazy { site.joinToString(",") }
    internal val ipCsv: String by lazy { ip.joinToString(",") }
    internal val codesWireSafe: Boolean by lazy {
        fun wireSafe(values: Collection<String>) = values.none {
            it.isBlank() || it != it.trim() ||
                ',' in it || '\t' in it || '\n' in it || '\r' in it
        }
        wireSafe(site) && wireSafe(ip)
    }

    private fun kotlinAllowsDomain(entry: String): Boolean {
        val e = entry.trim()
        if (!e.startsWith("geosite:")) return true
        return hasSite(e.removePrefix("geosite:").substringBefore('@').trim())
    }

    private fun kotlinAllowsIp(entry: String): Boolean {
        val bare = entry.trim().trimStart('!')
        if (!bare.startsWith("geoip:")) return true
        return hasIp(bare.removePrefix("geoip:").trimStart('!').trim())
    }

    // Rust-first (3.4.55, op m15_geo_code_gate): only geosite: /
    // geoip: entries are gated, by uppercased code. Non-geo
    // entries stay in Kotlin (Rust allows them unconditionally).
    // Null brain, wire-unsafe codes/entry, or a reply
    // disagreeing with the Kotlin gate falls back to Kotlin.
    private fun rustGate(entry: String): Pair<Boolean, Boolean>? {
        if (!codesWireSafe || entry.any { it == '\n' || it == '\r' }) return null
        val out = rustBrainCall(
            "m15_geo_code_gate",
            "entry=$entry\nhasCodes=1\nsiteCodes=$siteCsv\nipCodes=$ipCsv",
        ) ?: return null
        val fields = HashMap<String, String>()
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) return null
        }
        if (fields.keys != setOf("allowsDomain", "allowsIp")) return null
        val domain = when (fields["allowsDomain"]) {
            "1" -> true
            "0" -> false
            else -> return null
        }
        val ipAllowed = when (fields["allowsIp"]) {
            "1" -> true
            "0" -> false
            else -> return null
        }
        return if (domain == kotlinAllowsDomain(entry) && ipAllowed == kotlinAllowsIp(entry)) {
            domain to ipAllowed
        } else {
            null
        }
    }

    fun allowsDomain(entry: String): Boolean {
        if (!entry.trim().startsWith("geosite:")) return true
        return rustGate(entry)?.first ?: kotlinAllowsDomain(entry)
    }

    fun allowsIp(entry: String): Boolean {
        if (!entry.trim().trimStart('!').startsWith("geoip:")) return true
        return rustGate(entry)?.second ?: kotlinAllowsIp(entry)
    }

    fun missingIn(rulesets: List<RulesetItem>): List<String> {
        // Rust-first (3.4.54, op m15_missing_geo_codes); entries or
        // codes the csv/tab wire cannot represent exactly (and a
        // blank code, which Rust's code set drops) stay in Kotlin.
        fun wireSafe(values: Collection<String>) = values.none {
            it.isBlank() || it != it.trim() ||
                ',' in it || '\t' in it || '\n' in it || '\r' in it
        }
        val entries = rulesets.flatMap { it.domain + it.ip }
        if (wireSafe(site) && wireSafe(ip) &&
            entries.none { ',' in it || '\t' in it || '\n' in it || '\r' in it }
        ) {
            val input = buildString {
                appendLine("siteCodes=${site.joinToString(",")}")
                appendLine("ipCodes=${ip.joinToString(",")}")
                for (rule in rulesets) {
                    appendLine(
                        "rule=${if (rule.enabled) 1 else 0}\t" +
                            "${rule.domain.joinToString(",")}\t${rule.ip.joinToString(",")}",
                    )
                }
            }
            val out = rustBrainCall("m15_missing_geo_codes", input)
            if (out != null) {
                if (out.isEmpty()) return emptyList()
                val enabledEntries = rulesets.filter { it.enabled }
                    .flatMap { it.domain + it.ip }.map { it.trim() }.toSet()
                val missing = out.split('\n').map { line ->
                    line.removePrefix("missing=").takeIf { it != line }
                }
                if (missing.all { it != null && it.isNotEmpty() && it in enabledEntries } &&
                    missing.distinct().size == missing.size
                ) return missing.filterNotNull()
            }
        }
        return rulesets
            .filter { it.enabled }
            .flatMap { r -> r.domain.filterNot { allowsDomain(it) } + r.ip.filterNot { allowsIp(it) } }
            .map { it.trim() }
            .distinct()
    }
}
