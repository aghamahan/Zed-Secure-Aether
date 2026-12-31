package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.domain.model.GeoFilesSource
import dev.cluvex.zedsecure.domain.model.RoutingPresetType
import dev.cluvex.zedsecure.domain.model.RoutingPresets
import dev.cluvex.zedsecure.domain.model.RulesetItem
import dev.cluvex.zedsecure.platform.rustBrainCall

object RoutingMigration {
    // Rust-first (3.4.55, op m15_routing_migration); flags and
    // region/country codes only. Null/malformed wire, wire-breaking
    // codes, or a reply disagreeing with the Kotlin conditions
    // falls back to Kotlin at each site, so a bad reply cannot
    // change routing or the geo/DNS source.
    private fun routingMigrationDecision(
        settings: AppSettings,
        region: String?,
        country: String?,
    ): Map<String, String>? {
        val codes = listOf(region.orEmpty(), country.orEmpty(), settings.regionCode)
        if (codes.any { code -> code.any { it == '\n' || it == '\r' } }) return null
        fun flag(value: Boolean) = if (value) 1 else 0
        val out = rustBrainCall(
            "m15_routing_migration",
            "routingMigrated=${flag(settings.routingMigrated)}\n" +
                "rulesetsEmpty=${flag(settings.rulesets.isEmpty())}\n" +
                "routingSeeded=${flag(settings.routingSeeded)}\n" +
                "region=${region.orEmpty()}\n" +
                "customProxyBlank=${flag(settings.customProxyRules.isBlank())}\n" +
                "customDirectBlank=${flag(settings.customDirectRules.isBlank())}\n" +
                "customBlockBlank=${flag(settings.customBlockRules.isBlank())}\n" +
                "geoSourceMatched=${flag(settings.geoSourceMatched)}\n" +
                "geoFilesSource=${settings.geoFilesSource.name}\n" +
                "regionCode=${settings.regionCode}\n" +
                "country=${country.orEmpty()}",
        ) ?: return null
        val fields = mutableMapOf<String, String>()
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) return null
        }
        if (fields.keys != setOf(
                "effectiveRulesets", "seed", "seedPreset", "routingSeededAfter",
                "routingMigratedAfter", "geoFilesSourceAfter", "geoSourceMatchedAfter",
            )
        ) return null
        if (fields.getValue("effectiveRulesets") !in setOf("stored", "legacy")) return null
        if (fields.getValue("seed") !in setOf("none", "seed_preset", "mark_seeded_only")) return null
        if (RoutingPresetType.entries.none { it.name == fields.getValue("seedPreset") }) return null
        if (listOf("routingSeededAfter", "routingMigratedAfter", "geoSourceMatchedAfter")
                .any { fields.getValue(it) !in setOf("0", "1") }
        ) return null
        val geoAfter = fields.getValue("geoFilesSourceAfter")
        if (geoAfter.isNotEmpty() && GeoFilesSource.entries.none { it.name == geoAfter }) return null
        return fields
    }

    fun effectiveRulesets(settings: AppSettings): List<RulesetItem> {
        val stored = settings.routingMigrated || settings.rulesets.isNotEmpty()
        val decision = routingMigrationDecision(settings, region = null, country = null)
        val useStored = if (decision != null &&
            (decision.getValue("effectiveRulesets") == "stored") == stored
        ) {
            decision.getValue("effectiveRulesets") == "stored"
        } else {
            stored
        }
        return if (useStored) settings.rulesets else fromLegacy(settings)
    }

    fun seedIfFresh(settings: AppSettings, region: String? = null): AppSettings? {
        if (settings.routingSeeded) return null
        val preset = when (region?.trim()?.uppercase()) {
            "CN" -> RoutingPresetType.ChinaWhitelist
            "RU" -> RoutingPresetType.RussiaWhitelist
            else -> RoutingPresetType.IranWhitelist
        }
        val untouched = settings.rulesets.isEmpty() &&
            settings.customProxyRules.isBlank() &&
            settings.customDirectRules.isBlank() &&
            settings.customBlockRules.isBlank()
        val decision = routingMigrationDecision(settings, region, country = null)
        val rustPreset = decision?.takeIf {
            it.getValue("seed") == (if (untouched) "seed_preset" else "mark_seeded_only") &&
                it.getValue("seedPreset") == preset.name &&
                it.getValue("routingSeededAfter") == "1" &&
                it.getValue("routingMigratedAfter") ==
                if (untouched || settings.routingMigrated) "1" else "0"
        }?.let { RoutingPresetType.valueOf(it.getValue("seedPreset")) }
        return settings.copy(
            rulesets = if (untouched) RoutingPresets.rules(rustPreset ?: preset)
            else settings.rulesets,

            routingSeeded = true,
            routingMigrated = if (untouched) true else settings.routingMigrated,
        )
    }

    fun matchGeoSource(settings: AppSettings, country: String? = null): AppSettings? {
        if (settings.geoSourceMatched) return null
        val source = if (settings.geoFilesSource == GeoFilesSource.Runetfreedom) settings.geoFilesSource
        else GeoFilesSource.forCountry(settings.regionCode.ifBlank { country.orEmpty() })
        val decision = routingMigrationDecision(settings, region = null, country)
        val rustSource = decision?.takeIf {
            it.getValue("geoFilesSourceAfter") == source.name &&
                it.getValue("geoSourceMatchedAfter") == "1"
        }?.let { GeoFilesSource.valueOf(it.getValue("geoFilesSourceAfter")) }
        return settings.copy(geoFilesSource = rustSource ?: source, geoSourceMatched = true)
    }

    fun fromLegacy(settings: AppSettings): List<RulesetItem> {
        // Rust-first (3.4.54, op m15_routing_from_legacy); "@@"
        // must not occur inside a section, or the "\n@@\n"
        // separators cannot tell the three raw texts apart.
        val sections = listOf(
            settings.customBlockRules,
            settings.customDirectRules,
            settings.customProxyRules,
        )
        if (sections.none { "@@" in it }) {
            val out = rustBrainCall(
                "m15_routing_from_legacy",
                sections.joinToString("\n@@\n"),
            )
            val hasEntries = sections.any { raw ->
                raw.split('\n', ',').any {
                    val entry = it.trim()
                    entry.isNotEmpty() && !entry.startsWith("#")
                }
            }
            if (out != null && (out.isNotEmpty() || !hasEntries)) {
                if (out.isEmpty()) return emptyList()
                val expected = mapOf(
                    "legacy-block-domain" to ("Custom block" to RulesetItem.OUTBOUND_BLOCK),
                    "legacy-block-ip" to ("Custom block" to RulesetItem.OUTBOUND_BLOCK),
                    "legacy-direct-domain" to ("Custom direct" to RulesetItem.OUTBOUND_DIRECT),
                    "legacy-direct-ip" to ("Custom direct" to RulesetItem.OUTBOUND_DIRECT),
                    "legacy-proxy-domain" to ("Custom proxy" to RulesetItem.OUTBOUND_PROXY),
                    "legacy-proxy-ip" to ("Custom proxy" to RulesetItem.OUTBOUND_PROXY),
                )
                val rules = mutableListOf<RulesetItem>()
                val seen = mutableSetOf<String>()
                var malformed = false
                for (line in out.split('\n')) {
                    val fields = line.removePrefix("rule=")
                        .takeIf { it != line }?.split('\t')
                    val id = fields?.getOrNull(0)
                    val remarks = fields?.getOrNull(1)
                    val tag = fields?.getOrNull(2)
                    val domainCsv = fields?.getOrNull(3)
                    val ipCsv = fields?.getOrNull(4)
                    val want = id?.let { expected[it] }
                    if (fields?.size != 5 || id == null || remarks == null || tag == null ||
                        domainCsv == null || ipCsv == null || want == null || !seen.add(id) ||
                        tag != want.second ||
                        (remarks != want.first &&
                            !(id.endsWith("-ip") && remarks == "${want.first} (IPs)")) ||
                        (domainCsv.isEmpty() == ipCsv.isEmpty()) ||
                        (id.endsWith("-domain") != ipCsv.isEmpty())
                    ) {
                        malformed = true
                        break
                    }
                    rules += RulesetItem(
                        id = id,
                        remarks = remarks,
                        outboundTag = tag,
                        domain = if (domainCsv.isEmpty()) emptyList() else domainCsv.split(','),
                        ip = if (ipCsv.isEmpty()) emptyList() else ipCsv.split(','),
                    )
                }
                if (!malformed) return rules
            }
        }
        return buildList {
            addAll(rulesFrom(settings.customBlockRules, RulesetItem.OUTBOUND_BLOCK, "Custom block"))
            addAll(rulesFrom(settings.customDirectRules, RulesetItem.OUTBOUND_DIRECT, "Custom direct"))
            addAll(rulesFrom(settings.customProxyRules, RulesetItem.OUTBOUND_PROXY, "Custom proxy"))
        }
    }

    private fun rulesFrom(raw: String, tag: String, remarks: String): List<RulesetItem> {
        val entries = raw.split('\n', ',').map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
        if (entries.isEmpty()) return emptyList()
        val (ips, domains) = entries.partition { looksLikeAddress(it) }
        return buildList {
            if (domains.isNotEmpty()) add(
                RulesetItem(
                    id = "legacy-$tag-domain",
                    remarks = remarks,
                    outboundTag = tag,
                    domain = domains,
                ),
            )
            if (ips.isNotEmpty()) add(
                RulesetItem(
                    id = "legacy-$tag-ip",
                    remarks = if (domains.isEmpty()) remarks else "$remarks (IPs)",
                    outboundTag = tag,
                    ip = ips,
                ),
            )
        }
    }

    fun looksLikeAddress(entry: String): Boolean {
        // Rust-first (3.4.54, op m15_looks_like_address); the wire
        // trims the entry and Rust digits are ASCII-only, while
        // Kotlin's isDigit also accepts non-ASCII digits.
        if (entry == entry.trim() &&
            entry.none { it.isDigit() && it !in '0'..'9' }
        ) {
            when (rustBrainCall("m15_looks_like_address", entry)) {
                "1" -> return true
                "0" -> return false
            }
        }
        if (entry.startsWith("geoip:")) return true
        if (entry.startsWith("geosite:") || entry.startsWith("domain:")) return false
        val host = entry.substringBefore('/')
        val v4 = host.count { it == '.' } == 3 && host.all { it.isDigit() || it == '.' }
        val v6 = host.contains(':') && host.all { it.isDigit() || it == ':' || it in 'a'..'f' || it in 'A'..'F' }
        return v4 || v6
    }
}
