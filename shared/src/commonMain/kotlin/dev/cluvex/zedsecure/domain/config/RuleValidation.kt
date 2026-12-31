package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.rustBrainBool
import dev.cluvex.zedsecure.platform.rustBrainCall

object RuleValidation {
    private val DOMAIN_GEO_PREFIXES = listOf("geosite:", "ext:", "ext-domain:", "ext-site:")

    private val IP_GEO_PREFIXES = listOf("geoip:", "ext:", "ext-ip:")

    private val DOMAIN_LITERAL_PREFIXES =
        listOf("regexp:", "domain:", "full:", "keyword:", "dotless:")

    fun isGeoDomain(entry: String): Boolean =
        rustBrainBool("is_geo_domain", entry) ?: DOMAIN_GEO_PREFIXES.any { entry.startsWith(it) }

    fun isGeoIp(entry: String): Boolean {
        rustBrainBool("is_geo_ip", entry)?.let { return it }
        val bare = entry.trimStart('!')
        return IP_GEO_PREFIXES.any { bare.startsWith(it) }
    }

    enum class Problem {
        GeoIpInDomainField,

        GeoSiteInIpField,

        NegationInDomainField,

        DotlessWithDot,

        NotAnAddress,

        BadRegex,
    }

    fun checkDomainEntry(entry: String): Problem? {
        rustBrainCall("rule_domain", entry)?.let { return it.takeIf { n -> n.isNotEmpty() }?.let(Problem::valueOf) }
        val e = entry.trim()
        if (e.isEmpty()) return null
        if (e.startsWith("!")) return Problem.NegationInDomainField
        if (e.startsWith("geoip:") || e.startsWith("ext-ip:")) return Problem.GeoIpInDomainField
        if (e.startsWith("dotless:")) {
            val substr = e.removePrefix("dotless:")
            if (substr.contains(".")) return Problem.DotlessWithDot
        }
        if (e.startsWith("regexp:")) {
            val pattern = e.removePrefix("regexp:")
            val ok = runCatching { Regex(pattern) }.isSuccess
            if (!ok) return Problem.BadRegex
        }
        return null
    }

    fun checkIpEntry(entry: String): Problem? {
        rustBrainCall("rule_ip", entry)?.let { return it.takeIf { n -> n.isNotEmpty() }?.let(Problem::valueOf) }
        val e = entry.trim()
        if (e.isEmpty()) return null
        val bare = e.trimStart('!')
        if (bare.startsWith("geosite:") || bare.startsWith("ext-site:") || bare.startsWith("ext-domain:")) {
            return Problem.GeoSiteInIpField
        }
        if (IP_GEO_PREFIXES.any { bare.startsWith(it) }) return null
        if (bare.startsWith("domain:") || bare.startsWith("full:") || bare.startsWith("regexp:")) {
            return Problem.NotAnAddress
        }
        return if (isAddressOrCidr(bare)) null else Problem.NotAnAddress
    }

    fun isAddressOrCidr(value: String): Boolean {
        rustBrainBool("address_cidr", value)?.let { return it }
        val (addr, maskPart) = value.split("/", limit = 2).let {
            it[0] to it.getOrNull(1)
        }
        if (maskPart != null) {
            val mask = maskPart.toIntOrNull() ?: return false
            val max = if (addr.contains(":")) 128 else 32
            if (mask !in 0..max) return false
        }
        if (addr.contains(":")) {
            return addr.isNotEmpty() && addr.all { it.isDigit() || it in "abcdefABCDEF:." }
        }
        val parts = addr.split(".")
        if (parts.size != 4) return false
        return parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all(Char::isDigit) && p.toInt() in 0..255 }
    }

    fun isValidPort(port: String): Boolean {
        rustBrainBool("valid_port", port)?.let { return it }
        val p = port.trim()
        if (p.isEmpty()) return true
        return p.split(",").all { part ->
            val t = part.trim()
            when {
                t.isEmpty() -> false
                t.startsWith("env:") -> true
                t.contains("-") -> {
                    val (from, to) = t.split("-", limit = 2)
                    val f = from.trim().toIntOrNull()
                    val e = to.trim().toIntOrNull()
                    f != null && e != null && f in 0..65535 && e in 0..65535 && f <= e
                }
                else -> t.toIntOrNull()?.let { it in 0..65535 } == true
            }
        }
    }

    fun usableDomains(domains: List<String>, geoAssetsAvailable: Boolean, codes: GeoCodes? = null): List<String> {
        val problems = domains.map { checkDomainEntry(it) != null }
        val kotlin = domains.filterIndexed { i, e ->
            !problems[i] && (geoAssetsAvailable || !isGeoDomain(e)) && codes?.allowsDomain(e) != false
        }
        return rustUsable(domains, problems, domain = true, geoAssetsAvailable, codes, kotlin) ?: kotlin
    }

    fun usableIps(ips: List<String>, geoAssetsAvailable: Boolean, codes: GeoCodes? = null): List<String> {
        val problems = ips.map { checkIpEntry(it) != null }
        val kotlin = ips.filterIndexed { i, e ->
            !problems[i] && (geoAssetsAvailable || !isGeoIp(e)) && codes?.allowsIp(e) != false
        }
        return rustUsable(ips, problems, domain = false, geoAssetsAvailable, codes, kotlin) ?: kotlin
    }

    // Rust-first (3.4.55, op m15_usable_rules): geo entries drop
    // when geo assets are absent, code-gated entries drop when
    // the code is missing; entry validity rides as the problem
    // flag (checkDomainEntry/checkIpEntry already ran). Null
    // brain, wire-unsafe entries/codes, or a reply that is not
    // exactly the Kotlin-filtered list falls back to Kotlin.
    private fun rustUsable(
        entries: List<String>,
        problems: List<Boolean>,
        domain: Boolean,
        geoAssetsAvailable: Boolean,
        codes: GeoCodes?,
        kotlin: List<String>,
    ): List<String>? {
        if (codes != null && !codes.codesWireSafe) return null
        if (entries.any { e -> e.any { it == '\t' || it == '\n' || it == '\r' } }) return null
        val key = if (domain) "domain" else "ip"
        val input = buildString {
            append("geoAssetsAvailable=").append(if (geoAssetsAvailable) 1 else 0)
            append("\nhasCodes=").append(if (codes != null) 1 else 0)
            append("\nsiteCodes=").append(codes?.siteCsv.orEmpty())
            append("\nipCodes=").append(codes?.ipCsv.orEmpty())
            entries.forEachIndexed { i, e ->
                append('\n').append(key).append('=').append(e)
                    .append('\t').append(if (problems[i]) 1 else 0)
            }
        }
        val out = rustBrainCall("m15_usable_rules", input) ?: return null
        if (out.isEmpty()) return kotlin.takeIf { it.isEmpty() }
        val rust = out.split('\n').map { line ->
            line.removePrefix("$key=").takeIf { it != line } ?: return null
        }
        return rust.takeIf { it == kotlin }
    }
}
