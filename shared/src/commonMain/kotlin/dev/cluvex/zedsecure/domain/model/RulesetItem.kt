package dev.cluvex.zedsecure.domain.model

import kotlinx.serialization.Serializable
import dev.cluvex.zedsecure.platform.rustBrainCall

@Serializable
data class RulesetItem(
    val id: String,
    val remarks: String = "",
    val outboundTag: String = OUTBOUND_PROXY,
    val domain: List<String> = emptyList(),
    val ip: List<String> = emptyList(),
    val port: String = "",
    val network: String = "",
    val protocol: List<String> = emptyList(),
    val networkType: List<String> = emptyList(),
    val enabled: Boolean = true,

    val locked: Boolean = false,
) {
    companion object {
        const val NETWORK_WIFI = "wifi"
        const val NETWORK_CELLULAR = "cellular"
        const val NETWORK_ETHERNET = "ethernet"
        const val NETWORK_OTHER = "other"

        val NETWORK_TYPES = listOf(NETWORK_WIFI, NETWORK_CELLULAR, NETWORK_ETHERNET, NETWORK_OTHER)

        const val OUTBOUND_PROXY = "proxy"
        const val OUTBOUND_DIRECT = "direct"
        const val OUTBOUND_BLOCK = "block"

        val OUTBOUND_TAGS = listOf(OUTBOUND_PROXY, OUTBOUND_DIRECT, OUTBOUND_BLOCK)

        const val OUTBOUND_PROFILE_PREFIX = "profile:"

        // Rust-first (3.4.54, op m15_ruleset_item); null/malformed
        // wire falls back to the current Kotlin logic at each site.
        private fun rulesetItemDecision(input: String): Map<String, String>? {
            val out = rustBrainCall("m15_ruleset_item", input) ?: return null
            val fields = mutableMapOf<String, String>()
            for (line in out.split('\n')) {
                val i = line.indexOf('=')
                if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) return null
            }
            if (fields.keys != setOf(
                    "profileId", "profileTag", "isEmpty", "appliesOn",
                    "networkTypeFiltered", "transferKeep",
                )
            ) return null
            val booleans = listOf("isEmpty", "appliesOn", "transferKeep").map { fields.getValue(it) }
            if (booleans.any { it != "0" && it != "1" }) return null
            if ((fields.getValue("transferKeep") == "1") == (fields.getValue("isEmpty") == "1")) return null
            val filtered = fields.getValue("networkTypeFiltered")
            if (filtered.isNotEmpty() && filtered.split(',').any { it !in NETWORK_TYPES }) return null
            return fields
        }

        fun profileTag(profileId: String): String {
            // The kv wire trims values, so ids it cannot represent
            // exactly stay on the Kotlin path; Rust also returns an
            // empty tag for an empty id, unlike Kotlin's "profile:".
            if (profileId.isNotEmpty() && profileId == profileId.trim() &&
                '\n' !in profileId && '\r' !in profileId
            ) {
                val tag = rulesetItemDecision("profileId=$profileId")?.getValue("profileTag")
                if (tag != null && (tag.isEmpty() == profileId.isEmpty()) &&
                    (tag.isEmpty() || tag.startsWith(OUTBOUND_PROFILE_PREFIX))
                ) return tag
            }
            return "$OUTBOUND_PROFILE_PREFIX$profileId"
        }

        fun profileIdOf(outboundTag: String): String? {
            if (outboundTag == outboundTag.trim() && '\n' !in outboundTag && '\r' !in outboundTag) {
                val id = rulesetItemDecision("outboundTag=$outboundTag")?.getValue("profileId")
                if (id != null) return id.ifEmpty { null }
            }
            return outboundTag.removePrefix(OUTBOUND_PROFILE_PREFIX)
                .takeIf { it != outboundTag && it.isNotBlank() }
        }

        fun filteredNetworkTypes(types: List<String>): List<String> {
            val csv = types.joinToString(",")
            if (csv == csv.trim() && types.none { ',' in it || '\n' in it || '\r' in it }) {
                val filtered = rulesetItemDecision("networkType=$csv")
                    ?.getValue("networkTypeFiltered")
                if (filtered != null) {
                    return if (filtered.isEmpty()) emptyList() else filtered.split(',')
                }
            }
            return types.filter { it in NETWORK_TYPES }
        }

        private var seq = 0

        fun newId(): String {
            seq += 1
            return "rule-${kotlin.random.Random.nextLong().toULong().toString(16)}-$seq"
        }
    }

    val isEmpty: Boolean
        get() {
            // Rust-first (3.4.54, op m15_ruleset_item); presence
            // markers keep rule contents off the wire, since this
            // decision only depends on emptiness/blankness.
            fun marker(present: Boolean) = if (present) "x" else ""
            val decision = rulesetItemDecision(
                "domain=${marker(domain.isNotEmpty())}\n" +
                    "ip=${marker(ip.isNotEmpty())}\n" +
                    "port=${marker(port.isNotBlank())}\n" +
                    "network=${marker(network.isNotBlank())}\n" +
                    "protocol=${marker(protocol.isNotEmpty())}\n" +
                    "networkType=${marker(networkType.isNotEmpty())}",
            )
            if (decision != null) return decision.getValue("isEmpty") == "1"
            return domain.isEmpty() && ip.isEmpty() && port.isBlank() &&
                network.isBlank() && protocol.isEmpty() && networkType.isEmpty()
        }

    fun appliesOn(currentNetworkType: String?): Boolean {
        // Rust-first (3.4.54, op m15_ruleset_item); empty-string
        // type tokens are not representable in the csv wire.
        val csv = networkType.joinToString(",")
        val current = currentNetworkType.orEmpty()
        if (networkType.none { it.isEmpty() || ',' in it || '\n' in it || '\r' in it } &&
            csv == csv.trim() && current == current.trim() &&
            '\n' !in current && '\r' !in current
        ) {
            val decision = rulesetItemDecision(
                "networkType=$csv\ncurrentNetworkType=$current",
            )
            if (decision != null) return decision.getValue("appliesOn") == "1"
        }
        return networkType.isEmpty() ||
            (currentNetworkType != null && currentNetworkType in networkType)
    }
}

class RulesetPreset(val label: String, private val make: () -> List<RulesetItem>) {
    fun rules(): List<RulesetItem> = make()
}

object RulesetPresets {
    fun blockAds() = listOf(
        RulesetItem(
            id = RulesetItem.newId(),
            remarks = "Block ads",
            outboundTag = RulesetItem.OUTBOUND_BLOCK,
            domain = listOf("geosite:category-ads-all"),
        ),
    )

    fun bypassLan() = listOf(
        RulesetItem(
            id = RulesetItem.newId(),
            remarks = "Bypass LAN",
            outboundTag = RulesetItem.OUTBOUND_DIRECT,
            ip = listOf("geoip:private"),
        ),
    )

    fun bypassPrivate() = listOf(
        RulesetItem(
            id = RulesetItem.newId(),
            remarks = "Bypass private (no geo assets)",
            outboundTag = RulesetItem.OUTBOUND_DIRECT,
            ip = PRIVATE_RANGES,
        ),
    )

    fun bypassMainlandIran() = listOf(
        RulesetItem(
            id = RulesetItem.newId(),
            remarks = "Bypass Iran (domains)",
            outboundTag = RulesetItem.OUTBOUND_DIRECT,
            domain = listOf("geosite:category-ir"),
        ),
        RulesetItem(
            id = RulesetItem.newId(),
            remarks = "Bypass Iran (IPs)",
            outboundTag = RulesetItem.OUTBOUND_DIRECT,
            ip = listOf("geoip:ir"),
        ),
    )

    fun bypassMainlandChina() = listOf(
        RulesetItem(
            id = RulesetItem.newId(),
            remarks = "Bypass China (domains)",
            outboundTag = RulesetItem.OUTBOUND_DIRECT,
            domain = listOf("geosite:cn"),
        ),
        RulesetItem(
            id = RulesetItem.newId(),
            remarks = "Bypass China (IPs)",
            outboundTag = RulesetItem.OUTBOUND_DIRECT,
            ip = listOf("geoip:cn"),
        ),
    )

    fun blockBittorrent() = listOf(
        RulesetItem(
            id = RulesetItem.newId(),
            remarks = "Block BitTorrent",
            outboundTag = RulesetItem.OUTBOUND_BLOCK,
            protocol = listOf("bittorrent"),
        ),
    )

    val PRIVATE_RANGES = listOf(
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
        "::1/128", "fc00::/7", "fe80::/10",
    )

    fun all(): List<RulesetPreset> = listOf(
        RulesetPreset("Block ads", ::blockAds),
        RulesetPreset("Bypass LAN", ::bypassLan),
        RulesetPreset("Bypass private (no geo assets)", ::bypassPrivate),
        RulesetPreset("Bypass Iran", ::bypassMainlandIran),
        RulesetPreset("Bypass China", ::bypassMainlandChina),
        RulesetPreset("Block BitTorrent", ::blockBittorrent),
    )
}

enum class RoutingPresetType(val country: String? = null) {
    IranWhitelist("IR"),
    ChinaWhitelist("CN"),
    ChinaBlacklist("CN"),
    Global,
    RussiaWhitelist("RU"),
}

object RoutingPresets {
    fun apply(existing: List<RulesetItem>, incoming: List<RulesetItem>): List<RulesetItem> {
        // Rust-first (3.4.54, op m15_routing_preset_apply); indices
        // cross the wire instead of ids so duplicate/odd ids in
        // stored rules cannot alias two different rules.
        val input = buildString {
            existing.forEachIndexed { index, rule ->
                appendLine("existing=$index\t${if (rule.locked) 1 else 0}")
            }
            incoming.indices.forEach { index ->
                appendLine("incoming=${existing.size + index}")
            }
        }
        val out = rustBrainCall("m15_routing_preset_apply", input)
        if (out != null) {
            val all = existing + incoming
            val kept = mutableListOf<RulesetItem>()
            val seen = mutableSetOf<Int>()
            var malformed = false
            if (out.isNotEmpty()) {
                for (line in out.split('\n')) {
                    val index = line.removePrefix("keep=")
                        .takeIf { it != line }?.toIntOrNull()
                    if (index == null || index !in all.indices || !seen.add(index) ||
                        (index < existing.size && !existing[index].locked)
                    ) {
                        malformed = true
                        break
                    }
                    kept += all[index]
                }
            }
            // Locked existing and every incoming rule must survive.
            if (!malformed &&
                existing.indices.all { !existing[it].locked || it in seen } &&
                incoming.indices.all { existing.size + it in seen }
            ) return kept
        }
        return existing.filter { it.locked } + incoming
    }

    fun rules(type: RoutingPresetType): List<RulesetItem> {
        val kotlinRules = when (type) {
            RoutingPresetType.IranWhitelist -> iranWhitelist()
            RoutingPresetType.ChinaWhitelist -> chinaWhitelist()
            RoutingPresetType.ChinaBlacklist -> chinaBlacklist()
            RoutingPresetType.Global -> global()
            RoutingPresetType.RussiaWhitelist -> russiaWhitelist()
        }
        // Rust-first (3.4.56, op m15_routing_preset_rules): preset
        // name only. Null brain, malformed wire, or rules
        // disagreeing with the Kotlin list fall back to Kotlin,
        // so a bad reply cannot change direct/proxy/block routing.
        // (The Rust RussiaWhitelist currently adds a Block ads
        // rule Kotlin does not have; equality keeps Kotlin there.)
        val out = rustBrainCall("m15_routing_preset_rules", type.name) ?: return kotlinRules
        if (out.isEmpty()) return kotlinRules
        val rustRules = mutableListOf<RulesetItem>()
        for (line in out.split('\n')) {
            val fields = line.removePrefix("rule=").takeIf { it != line }?.split('\t')
            if (fields?.size != 7) return kotlinRules
            if (fields[0].isEmpty() || fields[1] !in RulesetItem.OUTBOUND_TAGS) return kotlinRules
            fun csv(value: String) = if (value.isEmpty()) emptyList() else value.split(',')
            rustRules += rule(fields[0], fields[1], csv(fields[2]), csv(fields[3]),
                fields[4], fields[5], csv(fields[6]))
        }
        fun shape(rules: List<RulesetItem>) = rules.map {
            listOf(it.remarks, it.outboundTag, it.domain.joinToString(","),
                it.ip.joinToString(","), it.port, it.network, it.protocol.joinToString(","))
        }
        return if (shape(rustRules) == shape(kotlinRules)) rustRules else kotlinRules
    }

    private fun rule(
        remarks: String,
        outboundTag: String,
        domain: List<String> = emptyList(),
        ip: List<String> = emptyList(),
        port: String = "",
        network: String = "",
        protocol: List<String> = emptyList(),
    ) = RulesetItem(
        id = RulesetItem.newId(),
        remarks = remarks,
        outboundTag = outboundTag,
        domain = domain,
        ip = ip,
        port = port,
        network = network,
        protocol = protocol,
    )

    private val blockUdp443 = { rule("Block UDP 443 (QUIC)", RulesetItem.OUTBOUND_BLOCK, port = "443", network = "udp") }
    private val directLanIp = { rule("Direct LAN IP", RulesetItem.OUTBOUND_DIRECT, ip = listOf("geoip:private")) }
    private val directLanDomain = { rule("Direct LAN domains", RulesetItem.OUTBOUND_DIRECT, domain = listOf("geosite:private")) }

    data class RegionOptions(
        val directLocal: Boolean = true,
        val blockAds: Boolean = true,
        val blockQuic: Boolean = true,
        val directTorrent: Boolean = true,
        val proxyAll: Boolean = false,
    )

    data class RegionDns(val name: String, val address: String)

    // Rust-first (3.4.55, op extra12_geo_ruleset, mode=region_dns);
    // region code only. Null/malformed wire or a name/address pair
    // that is not the known pair for the code falls back to op
    // m15_region_direct_dns below; null brain means no override.
    fun regionDirectDns(code: String): RegionDns? {
        if ('\n' !in code && '\r' !in code) {
            val rust = rustBrainCall(
                "extra12_geo_ruleset",
                "mode=region_dns\ncode=$code",
            )?.let { wire ->
                val f = mutableMapOf<String, String>()
                for (line in wire.split('\n')) {
                    val i = line.indexOf('=')
                    if (i <= 0 || f.put(line.substring(0, i), line.substring(i + 1)) != null) {
                        return@let null
                    }
                }
                if (f.keys != setOf("name", "address")) return@let null
                val expected = when (code.trim().uppercase()) {
                    "IR" -> "Shecan" to "178.22.122.100"
                    "CN" -> "AliDNS" to "223.5.5.5"
                    "RU" -> "Yandex" to "77.88.8.8"
                    else -> "" to ""
                }
                if (f.getValue("name") == expected.first &&
                    f.getValue("address") == expected.second
                ) {
                    expected
                } else {
                    null
                }
            }
            if (rust != null) {
                return if (rust.first.isEmpty()) null else RegionDns(rust.first, rust.second)
            }
        }
        val out = rustBrainCall("m15_region_direct_dns", code) ?: return null
        var name = ""
        var address = ""
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i <= 0) continue
            when (line.substring(0, i)) {
                "name" -> name = line.substring(i + 1)
                "address" -> address = line.substring(i + 1)
            }
        }
        return if (name.isEmpty() || address.isEmpty()) null else RegionDns(name, address)
    }

    fun forRegion(code: String, options: RegionOptions = RegionOptions()): List<RulesetItem> {
        val cc = code.trim().lowercase().takeIf { it.length == 2 && it.all { ch -> ch in 'a'..'z' } }
        val kotlinRules = buildList {
            if (options.directTorrent && !options.proxyAll) add(rule("Bypass BitTorrent", RulesetItem.OUTBOUND_DIRECT, protocol = listOf("bittorrent")))
            if (options.blockQuic) add(blockUdp443())
            if (options.blockAds) add(rule("Block ads", RulesetItem.OUTBOUND_BLOCK, domain = listOf("geosite:category-ads-all")))
            add(directLanIp())
            add(directLanDomain())
            if (options.proxyAll || cc == null) {
                add(rule("Proxy everything else", RulesetItem.OUTBOUND_PROXY, port = "0-65535"))
                return@buildList
            }
            if (!options.directLocal) return@buildList
            when (cc) {
                "ir" -> {
                    add(rule("Bypass Iran domains", RulesetItem.OUTBOUND_DIRECT, domain = listOf("domain:ir", "geosite:category-ir")))
                    add(rule("Bypass Iran IP", RulesetItem.OUTBOUND_DIRECT, ip = listOf("geoip:ir")))
                }
                "cn" -> {
                    add(rule("Proxy Google", RulesetItem.OUTBOUND_PROXY, domain = listOf("geosite:google")))
                    add(rule("Bypass Chinese public DNS IP", RulesetItem.OUTBOUND_DIRECT, ip = CN_PUBLIC_DNS_IP))
                    add(rule("Bypass Chinese public DNS domains", RulesetItem.OUTBOUND_DIRECT, domain = CN_PUBLIC_DNS_DOMAIN))
                    add(rule("Bypass China IP", RulesetItem.OUTBOUND_DIRECT, ip = listOf("geoip:cn")))
                    add(rule("Bypass China domains", RulesetItem.OUTBOUND_DIRECT, domain = listOf("geosite:cn")))
                }
                "ru" -> {
                    add(rule("Bypass Russia domains", RulesetItem.OUTBOUND_DIRECT, domain = listOf("geosite:category-ru")))
                    add(rule("Bypass Russia IP", RulesetItem.OUTBOUND_DIRECT, ip = listOf("geoip:ru")))
                }
                else -> {
                    val name = cc.uppercase()
                    add(rule("Bypass $name domains", RulesetItem.OUTBOUND_DIRECT, domain = listOf("domain:$cc")))
                    add(rule("Bypass $name IP", RulesetItem.OUTBOUND_DIRECT, ip = listOf("geoip:$cc")))
                }
            }
        }
        // Rust-first (3.4.55, op m15_routing_for_region); region
        // code and option flags only. Null/malformed wire, a
        // wire-breaking code, or rules disagreeing with the Kotlin
        // list fall back to Kotlin, so a bad reply cannot change
        // direct/proxy/block routing or the DNS rules.
        if (code.any { it == '\n' || it == '\r' }) return kotlinRules
        fun flag(value: Boolean) = if (value) 1 else 0
        val out = rustBrainCall(
            "m15_routing_for_region",
            "code=$code\n" +
                "directLocal=${flag(options.directLocal)}\n" +
                "blockAds=${flag(options.blockAds)}\n" +
                "blockQuic=${flag(options.blockQuic)}\n" +
                "directTorrent=${flag(options.directTorrent)}\n" +
                "proxyAll=${flag(options.proxyAll)}",
        ) ?: return kotlinRules
        if (out.isEmpty()) return kotlinRules
        val rustRules = mutableListOf<RulesetItem>()
        for (line in out.split('\n')) {
            val fields = line.removePrefix("rule=").takeIf { it != line }?.split('\t')
            if (fields?.size != 7) return kotlinRules
            if (fields[0].isEmpty() || fields[1] !in RulesetItem.OUTBOUND_TAGS) return kotlinRules
            fun csv(value: String) = if (value.isEmpty()) emptyList() else value.split(',')
            rustRules += rule(fields[0], fields[1], csv(fields[2]), csv(fields[3]),
                fields[4], fields[5], csv(fields[6]))
        }
        fun shape(rules: List<RulesetItem>) = rules.map {
            listOf(it.remarks, it.outboundTag, it.domain.joinToString(","), it.ip.joinToString(","),
                it.port, it.network, it.protocol.joinToString(","))
        }
        return if (shape(rustRules) == shape(kotlinRules)) rustRules else kotlinRules
    }

    private fun iranWhitelist() = listOf(
        rule("Bypass BitTorrent", RulesetItem.OUTBOUND_DIRECT, protocol = listOf("bittorrent")),
        blockUdp443(),
        rule("Block ads", RulesetItem.OUTBOUND_BLOCK, domain = listOf("geosite:category-ads-all")),
        directLanIp(),
        directLanDomain(),
        rule("Bypass Iran domains", RulesetItem.OUTBOUND_DIRECT, domain = listOf("domain:ir", "geosite:category-ir")),
        rule("Bypass Iran IP", RulesetItem.OUTBOUND_DIRECT, ip = listOf("geoip:ir")),
    )

    private fun russiaWhitelist() = listOf(
        rule("Bypass BitTorrent", RulesetItem.OUTBOUND_DIRECT, protocol = listOf("bittorrent")),
        blockUdp443(),
        directLanIp(),
        directLanDomain(),
        rule("Bypass Russia domains", RulesetItem.OUTBOUND_DIRECT, domain = listOf("geosite:category-ru")),
        rule("Bypass Russia IP", RulesetItem.OUTBOUND_DIRECT, ip = listOf("geoip:ru")),
    )

    private fun global() = listOf(
        blockUdp443(),
        directLanIp(),
        directLanDomain(),
        rule("Proxy everything else", RulesetItem.OUTBOUND_PROXY, port = "0-65535"),
    )

    private fun chinaWhitelist() = listOf(
        blockUdp443(),
        rule("Proxy Google", RulesetItem.OUTBOUND_PROXY, domain = listOf("geosite:google")),
        directLanIp(),
        directLanDomain(),
        rule("Bypass Chinese public DNS IP", RulesetItem.OUTBOUND_DIRECT, ip = CN_PUBLIC_DNS_IP),
        rule("Bypass Chinese public DNS domains", RulesetItem.OUTBOUND_DIRECT, domain = CN_PUBLIC_DNS_DOMAIN),
        rule("Bypass China IP", RulesetItem.OUTBOUND_DIRECT, ip = listOf("geoip:cn")),
        rule("Bypass China domains", RulesetItem.OUTBOUND_DIRECT, domain = listOf("geosite:cn")),
    )

    private fun chinaBlacklist() = listOf(
        rule("Bypass BitTorrent", RulesetItem.OUTBOUND_DIRECT, protocol = listOf("bittorrent")),
        blockUdp443(),
        rule("Proxy Google", RulesetItem.OUTBOUND_PROXY, domain = listOf("geosite:google")),
        directLanIp(),
        directLanDomain(),
        rule("Proxy overseas public DNS IP", RulesetItem.OUTBOUND_PROXY, ip = OVERSEAS_DNS_IP),
        rule("Proxy overseas public DNS domains", RulesetItem.OUTBOUND_PROXY, domain = OVERSEAS_DNS_DOMAIN),
        rule(
            "Proxy blocked services IP", RulesetItem.OUTBOUND_PROXY,
            ip = listOf("geoip:facebook", "geoip:fastly", "geoip:google", "geoip:netflix", "geoip:telegram", "geoip:twitter"),
        ),
        rule("Proxy GFW list", RulesetItem.OUTBOUND_PROXY, domain = listOf("geosite:gfw", "geosite:greatfire")),
        rule("Everything else direct", RulesetItem.OUTBOUND_DIRECT, port = "0-65535"),
    )

    private val CN_PUBLIC_DNS_IP = listOf(
        "223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200:baba::1",
        "119.29.29.29", "1.12.12.12", "120.53.53.53", "2402:4e00::", "2402:4e00:1::",
        "180.76.76.76", "2400:da00::6666",
        "114.114.114.114", "114.114.115.115", "114.114.114.119", "114.114.115.119",
        "114.114.114.110", "114.114.115.110",
        "180.184.1.1", "180.184.2.2", "101.226.4.6", "218.30.118.6", "123.125.81.6",
        "140.207.198.6", "1.2.4.8", "210.2.4.8", "52.80.66.66",
        "117.50.22.22", "2400:7fc0:849e:200::4", "2404:c2c0:85d8:901::4",
        "117.50.10.10", "52.80.52.52", "2400:7fc0:849e:200::8", "2404:c2c0:85d8:901::8",
        "117.50.60.30", "52.80.60.30",
    )

    private val CN_PUBLIC_DNS_DOMAIN = listOf(
        "domain:alidns.com", "domain:doh.pub", "domain:dot.pub", "domain:360.cn", "domain:onedns.net",
    )

    private val OVERSEAS_DNS_IP = listOf(
        "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
        "1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002",
        "1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003",
        "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
        "94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
        "94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff",
        "94.140.14.140", "94.140.14.141", "2a10:50c0::1:ff", "2a10:50c0::2:ff",
        "208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53",
        "208.67.222.123", "208.67.220.123", "2620:119:35::123", "2620:119:53::123",
        "9.9.9.9", "149.112.112.112", "2620:fe::9", "2620:fe::fe",
        "9.9.9.11", "149.112.112.11", "2620:fe::11", "2620:fe::fe:11",
        "9.9.9.10", "149.112.112.10", "2620:fe::10", "2620:fe::fe:10",
        "77.88.8.8", "77.88.8.1", "2a02:6b8::feed:0ff", "2a02:6b8:0:1::feed:0ff",
        "77.88.8.88", "77.88.8.2", "2a02:6b8::feed:bad", "2a02:6b8:0:1::feed:bad",
        "77.88.8.7", "77.88.8.3", "2a02:6b8::feed:a11", "2a02:6b8:0:1::feed:a11",
    )

    private val OVERSEAS_DNS_DOMAIN = listOf(
        "domain:cloudflare-dns.com", "domain:one.one.one.one", "domain:dns.google",
        "domain:adguard-dns.com", "domain:opendns.com", "domain:umbrella.com",
        "domain:quad9.net", "domain:yandex.net",
    )
}
