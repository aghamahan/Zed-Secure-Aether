@file:OptIn(kotlin.io.encoding.ExperimentalEncodingApi::class)

package dev.cluvex.zedsecure.data.config

import dev.cluvex.zedsecure.core.LogBus
import dev.cluvex.zedsecure.platform.AppInfo
import dev.cluvex.zedsecure.platform.rustBrainCall
import dev.cluvex.zedsecure.platform.rustBrainField
import dev.cluvex.zedsecure.platform.KeyValueStore
import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.HttpTextResponse
import dev.cluvex.zedsecure.platform.httpGetResponse
import dev.cluvex.zedsecure.platform.newId
import dev.cluvex.zedsecure.crypto.ZsxCrypto
import dev.cluvex.zedsecure.crypto.ZsxExpiredException
import dev.cluvex.zedsecure.crypto.ZsxMetadata
import dev.cluvex.zedsecure.crypto.ZsxSealRequest
import dev.cluvex.zedsecure.domain.config.AmneziaLink
import dev.cluvex.zedsecure.domain.config.AutoMember
import dev.cluvex.zedsecure.domain.config.AutoSelectNoMembersException
import dev.cluvex.zedsecure.domain.config.AutoSelectBuild
import dev.cluvex.zedsecure.domain.config.AutoSelectIds
import dev.cluvex.zedsecure.domain.config.AutoSelectTuning
import dev.cluvex.zedsecure.domain.config.RuleGroup
import dev.cluvex.zedsecure.domain.config.SniSpoofLink
import dev.cluvex.zedsecure.domain.config.ZedLink
import dev.cluvex.zedsecure.domain.config.ConfigParser
import dev.cluvex.zedsecure.domain.config.AwgConfig
import dev.cluvex.zedsecure.domain.config.ShareLink
import dev.cluvex.zedsecure.domain.config.CustomConfig
import dev.cluvex.zedsecure.domain.config.ConfigParseException
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.OvpnConfig
import dev.cluvex.zedsecure.domain.config.Protocol
import dev.cluvex.zedsecure.domain.config.ServerConfig
import dev.cluvex.zedsecure.domain.config.SsdLink
import dev.cluvex.zedsecure.domain.config.SshLink
import dev.cluvex.zedsecure.domain.config.SingBoxJson
import dev.cluvex.zedsecure.domain.config.SingBoxLinks
import dev.cluvex.zedsecure.domain.config.ServerIdentity
import dev.cluvex.zedsecure.domain.config.ClashYaml
import dev.cluvex.zedsecure.domain.config.SingBoxOnlyServers
import dev.cluvex.zedsecure.domain.config.SubscriptionPreset
import dev.cluvex.zedsecure.domain.config.Subscription
import dev.cluvex.zedsecure.domain.config.GephProfile
import dev.cluvex.zedsecure.domain.config.Ikev2Profile
import dev.cluvex.zedsecure.domain.config.SubscriptionHeaders
import dev.cluvex.zedsecure.domain.config.SubscriptionMeta
import dev.cluvex.zedsecure.domain.config.SubscriptionParser
import dev.cluvex.zedsecure.domain.config.SubscriptionSchedule
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import kotlin.io.encoding.Base64
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject

class ProxyChainMemberMissingException(val missing: List<String>) :
    Exception("Proxy chain is missing ${missing.size} member(s): ${missing.joinToString(", ")}")

class CrossChainUnsupportedException(val reason: String, val engine: String) :
    Exception("Cross chain unsupported ($reason): $engine") {
    companion object {
        const val CARRIER = "carrier"
        const val DIALER = "dialer"
    }
}

class CrossChainUdpUnsupportedException(val protocol: String, val carrier: String) :
    Exception("$protocol needs UDP, which $carrier cannot relay")

class ConfigRepository(private val store: KeyValueStore) {
    private val json = Json { ignoreUnknownKeys = true }
    private val lenientJson = Json { ignoreUnknownKeys = true; isLenient = true }
    private val prettyJson = Json { prettyPrint = true }

    private val writer = CoroutineScope(SupervisorJob() + Dispatchers.Default.limitedParallelism(1))
    private val profileWrites = Channel<List<VpnProfile>>(Channel.CONFLATED)
    private val subscriptionWrites = Channel<List<Subscription>>(Channel.CONFLATED)

    init {
        writer.launch {
            for (snapshot in profileWrites) runCatching { store.putString(KEY_PROFILES, json.encodeToString(snapshot)) }
                .onFailure { LogBus.append("E/Servers profile save failed: ${it.javaClass.simpleName}") }
        }
        writer.launch {
            for (snapshot in subscriptionWrites) runCatching { store.putString(KEY_SUBS, json.encodeToString(snapshot)) }
                .onFailure { LogBus.append("E/Servers subscription save failed: ${it.javaClass.simpleName}") }
        }
    }

    private val _profiles = MutableStateFlow(loadProfiles())
    val profiles: StateFlow<List<VpnProfile>> = _profiles.asStateFlow()

    private val _subscriptions = MutableStateFlow(loadSubscriptions())
    val subscriptions: StateFlow<List<Subscription>> = _subscriptions.asStateFlow()

    private val _activeId = MutableStateFlow(store.getString(KEY_ACTIVE))
    val activeId: StateFlow<String?> = _activeId.asStateFlow()

    fun activeProfile(): VpnProfile? = _activeId.value?.let { profile(it) }

    fun profile(id: String): VpnProfile? =
        _profiles.value.firstOrNull { it.id == id } ?: autoSelectProfile(id)

    private fun activeExists(): Boolean = _activeId.value?.let { profile(it) } != null

    fun importText(text: String, subscriptionId: String = ""): Result<Int> = runCatching {
        val trimmed = text.trim()
        require(trimmed.isNotEmpty()) { "empty" }

        val sshLines = trimmed.lines().map { it.trim() }.filter { SshLink.isSshLink(it) }
        // Rust-first (3.4.56, op m15_classify_import): the import
        // text is a secret and never crosses; Kotlin decides the
        // route with the existing predicates (in the existing
        // order, OVPN before WireGuard/Clash) and only a synthetic
        // text for that route rides the wire. Null brain,
        // malformed wire, or a route disagreeing with Kotlin
        // falls back to the Kotlin route, so no import form can
        // be rerouted by a bad reply.
        var decodedBody: String? = null
        val kotlinRoute = when {
            sshLines.isNotEmpty() -> "ssh_lines"
            ZedLink.isZedLink(trimmed) -> "zed_link"
            SniSpoofLink.isSniSpoofLink(trimmed) -> "snispoof_link"
            SsdLink.isSsdLink(trimmed) -> "ssd_subscription"
            AmneziaLink.isAmneziaLink(trimmed) || AmneziaLink.isAmneziaJson(trimmed) ||
                AmneziaLink.isAmneziaBlob(trimmed) -> "amnezia"
            OvpnConfig.looksLikeOvpn(trimmed) -> "links_or_ovpn_candidate"
            ConfigParser.looksLikeWireguardConf(trimmed) -> "wireguard_conf"
            ClashYaml.looksLike(trimmed) -> "clash_yaml"
            else -> {
                decodedBody = runCatching { ConfigParser.decodeBase64Utf8(trimmed) }
                    .getOrNull()?.trim()?.takeIf { it.isNotEmpty() }
                when {
                    trimmed.startsWith('{') || trimmed.startsWith('[') -> "json_body"
                    trimmed.length >= 8 && decodedBody != null && trimmed.all {
                        it.isLetterOrDigit() && it.code < 128 || it in "-_+/="
                    } -> "base64_body"
                    else -> "links_or_ovpn_candidate"
                }
            }
        }
        val route = classifyImportRoute(kotlinRoute)
        if (route == "ssh_lines") {
            var added = 0
            sshLines.forEach { line ->
                SshLink.parse(line)?.let { (nm, prof) -> addSsh(prof, nm); added++ }
            }
            if (added > 0) return@runCatching added
            throw IllegalArgumentException("no usable ssh:// config found")
        }

        if (route == "zed_link") return@runCatching importZedLink(trimmed)

        if (route == "snispoof_link") {
            val (nm, prof) = SniSpoofLink.parse(trimmed)
                ?: throw IllegalArgumentException("invalid snispoof:// link")
            addSniSpoof(prof, nm)
            return@runCatching 1
        }

        if (route == "ssd_subscription") {
            val links = SsdLink.parse(trimmed)
            require(links.isNotEmpty()) { "no servers in this ssd:// subscription" }
            return@runCatching importText(links.joinToString("\n"), subscriptionId).getOrThrow()
        }

        if (route == "amnezia") {
            when (val payload = AmneziaLink.parse(trimmed)) {
                is AmneziaLink.Payload.Configs -> {
                    var added = 0
                    var lastError: Throwable? = null
                    payload.items.forEach { item ->

                        importText(item.text, subscriptionId)
                            .onSuccess { added += it }
                            .onFailure { lastError = it }
                    }
                    if (added == 0) {
                        throw IllegalArgumentException(
                            lastError?.message?.takeIf { it.isNotBlank() } ?: "unsupported vpn:// config",
                        )
                    }
                    return@runCatching added
                }

                AmneziaLink.Payload.Backup -> throw AmneziaLink.UnsupportedException(
                    AmneziaLink.Reason.Backup,
                    "this is an Amnezia backup - restore it, don't import it",
                )
                AmneziaLink.Payload.Subscription -> throw AmneziaLink.UnsupportedException(
                    AmneziaLink.Reason.Subscription,
                    "Amnezia Free/Premium subscriptions need Amnezia's own servers",
                )
                is AmneziaLink.Payload.Unusable -> throw AmneziaLink.UnsupportedException(
                    AmneziaLink.Reason.NoRunnableContainer,
                    "no runnable protocol in this Amnezia config (${payload.reason})",
                )
                AmneziaLink.Payload.Unsupported ->
                    throw IllegalArgumentException("unsupported vpn:// config")
            }
        }

        if (route == "links_or_ovpn_candidate" && OvpnConfig.looksLikeOvpn(trimmed)) {
            addOvpn(trimmed, subscriptionId = subscriptionId).getOrThrow()
            return@runCatching 1
        }

        if (route == "wireguard_conf") {
            val link = ShareLink.build(ConfigParser.parseWireguardConf(trimmed))
            return@runCatching importText(link, subscriptionId).getOrThrow()
        }

        if (route == "clash_yaml") {
            val items = ClashYaml.parse(trimmed)
            if (items.isEmpty()) throw IllegalArgumentException("no supported proxies in this Clash config")
            return@runCatching importClash(items, subscriptionId)
        }

        // Rust-first (3.4.56, op m15_import_bodies): decoded body
        // first, then the trimmed text, de-duplicated. Both are
        // secrets and never cross; only placeholder tokens for
        // presence/equality ride the wire, and the Rust plan is
        // mapped back to the real bodies in Kotlin. Null brain,
        // malformed wire, or a plan disagreeing with the Kotlin
        // bodies/order falls back to Kotlin.
        val kotlinBodies = buildList {
            decodedBody?.let { add(it) }
            add(trimmed)
        }.distinct()
        val decodedToken = when {
            decodedBody == null -> ""
            decodedBody == trimmed -> "T"
            else -> "D"
        }
        val bodies = rustBrainCall(
            "m15_import_bodies",
            "trimmed=T\ndecoded=$decodedToken",
        )?.let { out ->
            val fields = brainKv(out)
            val count = fields["count"]?.toIntOrNull()
            if (out.split('\n').size != fields.size || count == null ||
                fields["order"] != "singbox_json,custom_json,links" ||
                fields.keys != (setOf("count", "order") + (0 until count).map { "body$it" })
            ) {
                null
            } else {
                (0 until count).map { index ->
                    when (fields["body$index"]) {
                        "T" -> trimmed
                        "D" -> decodedBody
                        else -> null
                    }
                }.takeIf { mapped -> mapped.none { it == null } && mapped == kotlinBodies }
                    ?.filterNotNull()
            }
        } ?: kotlinBodies

        bodies.forEach { body ->

            importSingBoxJson(body, subscriptionId)?.let { return@runCatching it }
        }

        bodies.forEach { body ->
            val custom = importCustomJson(body, subscriptionId)
            if (custom > 0) return@runCatching custom
        }

        val links = bodies.map { SubscriptionParser.extractLinks(it) }
            .firstOrNull { it.isNotEmpty() }
            ?: throw IllegalArgumentException("no supported links found")

        val current = _profiles.value
        val fresh = mutableListOf<VpnProfile>()
        var duplicates = 0
        val preset = presetFor(subscriptionId)
        links.map { preset?.apply(it) ?: it }.forEach { link ->
            runCatching {
                VpnProfile.fromAnyLink(
                    link = link,
                    id = newId(),
                    addedAt = currentTimeMillis(),
                    subscriptionId = subscriptionId,
                )
            }.onSuccess { profile ->
                val duplicate = (current + fresh).any {
                    it.rawPayload() == link && it.subscriptionId == subscriptionId
                }
                if (duplicate) duplicates++ else fresh += profile
            }
        }

        lastImportDuplicates = duplicates

        val (freshFirst, adoptActive) = importPlacement(subscriptionId)
        _profiles.value = if (freshFirst) fresh + current else current + fresh
        persistProfiles()
        if (adoptActive) setActive(_profiles.value.firstOrNull()?.id)
        fresh.size
    }

    private var lastImportDuplicates: Int = 0

    private fun brainKv(out: String): Map<String, String> =
        out.lineSequence().mapNotNull { line ->
            val i = line.indexOf('=')
            if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
        }.toMap()

    // m15_classify_import helper (see importText): synthetic text
    // per Kotlin route; the real import text never crosses.
    private fun classifyImportRoute(kotlinRoute: String): String {
        val synthetic = when (kotlinRoute) {
            "ssh_lines" -> "ssh://x"
            "zed_link" -> "zedsecure://x"
            "snispoof_link" -> "snispoof://x"
            "ssd_subscription" -> "ssd://x"
            "amnezia" -> "vpn://x"
            "wireguard_conf" -> "[Interface]\n[Peer]"
            "clash_yaml" -> "proxies:\n"
            "json_body" -> "{}"
            "base64_body" -> "aGVsbG8gd29ybGQh"
            else -> "vless://x"
        }
        val out = rustBrainCall("m15_classify_import", synthetic) ?: return kotlinRoute
        val fields = brainKv(out)
        if (out.split('\n').size != fields.size || fields.keys != setOf("route")) {
            return kotlinRoute
        }
        return fields.getValue("route").takeIf { it == kotlinRoute } ?: kotlinRoute
    }

    // Rust-first (3.4.54, op m15_import_placement): manual imports
    // prepend, feed imports append, active adopts only if unset.
    // Null/malformed brain reply, wire-breaking ids, or a decision
    // disagreeing with the Kotlin conditions falls back to Kotlin.
    private fun importPlacement(subscriptionId: String): Pair<Boolean, Boolean> {
        val kotlin = subscriptionId.isBlank() to (_activeId.value == null)
        val activeId = _activeId.value.orEmpty()
        if (subscriptionId.any { it == '\n' || it == '\r' } ||
            activeId.any { it == '\n' || it == '\r' }
        ) {
            return kotlin
        }
        val out = rustBrainCall(
            "m15_import_placement",
            "subscriptionId=$subscriptionId\nactiveId=$activeId",
        ) ?: return kotlin
        val fields = brainKv(out)
        val freshFirst = when (fields["placement"]) {
            "fresh_before_current" -> true
            "current_before_fresh" -> false
            else -> return kotlin
        }
        val adoptActive = when (fields["adoptActiveIfUnset"]) {
            "1" -> true
            "0" -> false
            else -> return kotlin
        }
        return if (freshFirst == kotlin.first && adoptActive == kotlin.second) {
            freshFirst to adoptActive
        } else {
            kotlin
        }
    }

    private fun presetFor(subscriptionId: String): SubscriptionPreset? = subscriptionId.takeIf { it.isNotBlank() }
        ?.let { id -> _subscriptions.value.firstOrNull { it.id == (rustBrainCall("m15_preset_subscription_id", id) ?: id) }?.preset }
        ?.takeUnless { it.isEmpty }

    private fun importClash(items: List<ClashYaml.Item>, subscriptionId: String): Int {
        val current = _profiles.value
        val fresh = mutableListOf<VpnProfile>()
        var duplicates = 0
        val preset = presetFor(subscriptionId)
        items.forEach { item ->
            runCatching {
                when (item) {
                    is ClashYaml.Link -> VpnProfile.fromAnyLink(
                        link = preset?.apply(item.link) ?: item.link,
                        id = newId(),
                        addedAt = currentTimeMillis(),
                        subscriptionId = subscriptionId,
                    )
                    is ClashYaml.SingBox -> VpnProfile.fromSingBox(
                        server = SingBoxJson.servers(item.fragment).first(),
                        id = newId(),
                        addedAt = currentTimeMillis(),
                        subscriptionId = subscriptionId,
                        name = item.name,
                    )
                }
            }.onSuccess { profile ->
                val payload = profile.rawPayload()
                val duplicate = (current + fresh).any { it.subscriptionId == subscriptionId && it.rawPayload() == payload }
                if (duplicate) duplicates++ else fresh += profile
            }
        }
        lastImportDuplicates = duplicates
        if (fresh.isEmpty()) {
            if (duplicates > 0) return 0
            throw IllegalArgumentException("no supported proxies in this Clash config")
        }
        val (freshFirst, adoptActive) = importPlacement(subscriptionId)
        _profiles.value = if (freshFirst) fresh + current else current + fresh
        persistProfiles()
        if (adoptActive) setActive(_profiles.value.firstOrNull()?.id)
        return fresh.size
    }

    private fun importSingBoxJson(body: String, subscriptionId: String): Int? {
        val shape = SingBoxJson.shapeOf(body)
        if (shape == SingBoxJson.Shape.None) return null
        if (shape == SingBoxJson.Shape.FullConfig && subscriptionId.isBlank()) {
            addSingBoxConfig(body).getOrThrow()
            return 1
        }
        val servers = SingBoxJson.servers(body)
        if (servers.isEmpty()) throw IllegalArgumentException("no sing-box servers found")
        val current = _profiles.value
        val fresh = mutableListOf<VpnProfile>()
        var duplicates = 0
        servers.forEach { server ->
            val profile = VpnProfile.fromSingBox(
                server = server,
                id = newId(),
                addedAt = currentTimeMillis(),
                subscriptionId = subscriptionId,
            )
            val duplicate = (current + fresh).any {
                it.subscriptionId == subscriptionId && (it.source as? ProfileSource.SingBox)?.json == server.fragment
            }
            if (duplicate) duplicates++ else fresh += profile
        }
        lastImportDuplicates = duplicates
        val (freshFirst, adoptActive) = importPlacement(subscriptionId)
        _profiles.value = if (freshFirst) fresh + current else current + fresh
        persistProfiles()
        if (adoptActive) setActive(_profiles.value.firstOrNull()?.id)
        return fresh.size
    }

    fun addOvpn(
        text: String,
        name: String? = null,
        username: String? = null,
        password: String? = null,
        subscriptionId: String = "",
    ): Result<VpnProfile> = runCatching {
        val fragment = OvpnConfig.toSingBoxFragment(text, name = name, username = username, password = password)
        val server = SingBoxJson.servers(fragment).firstOrNull()
            ?: throw IllegalArgumentException("no OpenVPN server in the profile")
        val profile = VpnProfile.fromSingBox(
            server = server,
            id = newId(),
            addedAt = currentTimeMillis(),
            subscriptionId = subscriptionId,
            name = name,
        )
        profile.toXrayConfigJson()
        val (freshFirst, adoptActive) = importPlacement(subscriptionId)
        _profiles.value =
            if (freshFirst) listOf(profile) + _profiles.value else _profiles.value + profile
        persistProfiles()
        if (adoptActive) setActive(profile.id)
        profile
    }

    fun addSingBoxConfig(json: String, name: String? = null, subscriptionId: String = ""): Result<VpnProfile> = runCatching {
        require(SingBoxJson.shapeOf(json) != SingBoxJson.Shape.None) { "not a sing-box config" }
        val profile = VpnProfile.fromSingBoxConfig(
            json = json,
            id = newId(),
            addedAt = currentTimeMillis(),
            name = name,
            subscriptionId = subscriptionId,
        )
        val (freshFirst, adoptActive) = importPlacement(subscriptionId)
        _profiles.value = if (freshFirst) listOf(profile) + _profiles.value else _profiles.value + profile
        persistProfiles()
        if (adoptActive) setActive(profile.id)
        profile
    }

    fun updateSingBox(id: String, json: String): Result<VpnProfile> = runCatching {
        val existing = profile(id) ?: throw IllegalArgumentException("unknown profile")
        val rebuilt = when (existing.source) {
            is ProfileSource.SingBox -> {
                val server = SingBoxJson.servers(json).firstOrNull()
                    ?: throw IllegalArgumentException("no sing-box server in the JSON")
                VpnProfile.fromSingBox(server, existing.id, existing.addedAt, existing.subscriptionId, existing.name)
            }
            is ProfileSource.SingBoxConfig -> {
                require(SingBoxJson.shapeOf(json) != SingBoxJson.Shape.None) { "not a sing-box config" }
                VpnProfile.fromSingBoxConfig(json, existing.id, existing.addedAt, existing.name, existing.subscriptionId)
            }
            else -> throw IllegalArgumentException("not a sing-box profile")
        }.copy(lastPingMs = existing.lastPingMs, countryCode = existing.countryCode)
        _profiles.update { it.map { if (it.id == id) rebuilt else it } }
        persistProfiles()
        rebuilt
    }

    private fun importCustomJson(body: String, subscriptionId: String): Int {
        if (!CustomConfig.looksLikeCustomJson(body)) return 0

        val clean = dev.cluvex.zedsecure.domain.config.Jsonc.strip(body)
        val element = runCatching { lenientJson.parseToJsonElement(clean) }.getOrNull() ?: return 0

        val objects: List<JsonObject> = when (element) {
            is JsonArray -> element.mapNotNull { it as? JsonObject }
            is JsonObject -> listOf(element)
            else -> emptyList()
        }
        if (objects.isEmpty()) return 0

        var added = 0
        objects.forEach { obj ->
            val raw = prettyJson.encodeToString(JsonObject.serializer(), obj)
            runCatching { addRawJson(raw, subscriptionId = subscriptionId).getOrThrow() }
                .onSuccess { added++ }
        }
        return added
    }

    fun addRawJson(
        rawJson: String,
        name: String? = null,
        subscriptionId: String = "",
    ): Result<VpnProfile> = runCatching {
        val profile = VpnProfile.fromRawJson(
            rawJson = rawJson,
            id = newId(),
            addedAt = currentTimeMillis(),
            fallbackName = name,
            subscriptionId = subscriptionId,
        )

        profile.toXrayConfigJson()

        val (freshFirst, adoptActive) = importPlacement(subscriptionId)
        _profiles.value =
            if (freshFirst) listOf(profile) + _profiles.value
            else _profiles.value + profile
        persistProfiles()
        if (adoptActive) setActive(profile.id)
        profile
    }

    fun updateRawJson(id: String, rawJson: String): Result<VpnProfile> = runCatching {
        val existing = profile(id) ?: throw IllegalArgumentException("unknown profile")
        val rebuilt = VpnProfile.fromRawJson(
            rawJson = rawJson,
            id = existing.id,
            addedAt = existing.addedAt,
            fallbackName = existing.name,
            subscriptionId = existing.subscriptionId,
        ).copy(lastPingMs = existing.lastPingMs, countryCode = existing.countryCode)
        rebuilt.toXrayConfigJson()
        _profiles.update { it.map { if (it.id == id) rebuilt else it } }
        persistProfiles()
        rebuilt
    }

    private fun carryOver(existing: VpnProfile?, built: VpnProfile): VpnProfile =
        if (existing == null) built else built.copy(
            subscriptionId = existing.subscriptionId,
            lastPingMs = existing.lastPingMs,
            countryCode = existing.countryCode,
            bytesDown = existing.bytesDown,
            bytesUp = existing.bytesUp,
        )

    fun addPsiphon(
        settings: dev.cluvex.zedsecure.domain.config.PsiphonProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromPsiphon(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addAether(
        settings: dev.cluvex.zedsecure.domain.config.AetherProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromAether(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    // ── Geph account ─────────────────────────────────────────────────
    // One profile (exit pin only) under a KIND_GEPH subscription; the
    // account secret is sealed in the store keyed by sub id and only
    // the Android planner unseals it into the engine config. Direct
    // only: the geph5 core has no upstream-proxy setting.

    private fun gephSecretKey(subId: String) = "geph_secret_$subId"

    private fun gephSubId(subId: String?): String? =
        subId?.takeIf { it.isNotBlank() }
            ?: _subscriptions.value.firstOrNull { it.isGeph }?.id

    /** Saved Geph account secret for [subId] (or the Geph sub). */
    fun storedGephSecret(subId: String?): String? {
        val id = gephSubId(subId) ?: return null
        val raw = store.getString(gephSecretKey(id)) ?: return null
        // Never use a plaintext value: this app only ever writes the
        // sealed form, so anything else is not ours to trust.
        if (!raw.startsWith(Ikev2Profile.SEALED_PREFIX)) return null
        return Ikev2Profile.openSecret(raw).takeIf { it.isNotBlank() }
    }

    /** Drop the saved Geph secret (account removed / replaced). */
    fun clearGephSecret(subId: String?) {
        val id = gephSubId(subId) ?: return
        store.remove(gephSecretKey(id))
    }

    /**
     * Install or refresh the Geph account: one profile carrying the
     * exit pin from [settings] (its secret field is ignored here and
     * stripped from the profile). [secret] null/blank keeps the
     * stored secret (pin change / refresh); a fresh secret replaces
     * it. Throws when neither exists — a Geph profile without an
     * account must never be installed — and when sealing fails:
     * [Ikev2Profile.sealSecret] falls back to plaintext on error, and
     * a plaintext account secret must never be stored, so a sealed
     * value without the zsx: prefix rejects the whole install
     * before anything is mutated.
     */
    fun installGephSubscription(
        settings: GephProfile,
        secret: String? = null,
        existingSubId: String? = null,
    ): Subscription {
        val existing = existingSubId?.let { id -> _subscriptions.value.firstOrNull { it.id == id } }
            ?: _subscriptions.value.firstOrNull { it.isGeph }
        val subId = existing?.id ?: newId()
        val effectiveSecret = secret?.trim()?.takeIf { it.isNotBlank() }
            ?: storedGephSecret(existing?.id)
            ?: throw IllegalStateException("geph subscription: no account secret")
        val sealed = Ikev2Profile.sealSecret(effectiveSecret)
        if (!sealed.startsWith(Ikev2Profile.SEALED_PREFIX)) {
            throw IllegalStateException("geph subscription: secret could not be sealed")
        }
        val previous = _profiles.value.filter { it.subscriptionId == subId }
        val previousActive = previous.firstOrNull { it.id == _activeId.value }
        val old = previous.firstOrNull()
        val now = currentTimeMillis()
        val built = VpnProfile.fromGeph(
            settings = settings,
            id = old?.id ?: newId(),
            addedAt = old?.addedAt ?: now,
            name = "Geph · ${settings.exitLabel}",
            subscriptionId = subId,
        ).copy(
            lastPingMs = old?.lastPingMs,
            bytesDown = old?.bytesDown ?: 0,
            bytesUp = old?.bytesUp ?: 0,
        )
        val anchor = _profiles.value.indexOfFirst { it.subscriptionId == subId }
        val rest = _profiles.value.filterNot { it.subscriptionId == subId }
        _profiles.value = if (anchor < 0) rest + built
            else rest.subList(0, anchor.coerceAtMost(rest.size)) + built +
                rest.subList(anchor.coerceAtMost(rest.size), rest.size)
        persistProfiles()
        val sub = (existing ?: Subscription(
            id = subId,
            name = "Geph",
            url = "geph://account",
        )).copy(
            name = "Geph",
            url = "geph://account",
            kind = Subscription.KIND_GEPH,
            lastUpdated = now,
            serverCount = 1,
        )
        _subscriptions.value = if (existing == null) _subscriptions.value + sub
            else _subscriptions.value.map { if (it.id == subId) sub else it }
        persistSubscriptions()
        store.putString(gephSecretKey(subId), sealed)
        if (previousActive != null && previousActive.id == built.id) {
            setActive(built.id)
        } else if (_activeId.value == null || profile(_activeId.value!!) == null) {
            setActive(built.id)
        }
        return sub
    }

    fun addDnsTunnel(
        settings: dev.cluvex.zedsecure.domain.config.DnsTunnelProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromDnsTunnel(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addMasterDns(
        settings: dev.cluvex.zedsecure.domain.config.MasterDnsProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromMasterDns(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addOpenConnect(
        settings: dev.cluvex.zedsecure.domain.config.OpenConnectProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromOpenConnect(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun rememberOpenConnectCert(id: String, pin: String): Boolean {
        val target = profile(id) ?: return false
        val settings = target.openConnectSettings() ?: return false
        if (pin.isBlank() || settings.serverCertSha256 == pin) return false
        addOpenConnect(settings.copy(serverCertSha256 = pin), target.name, target.id)
        return true
    }

    fun addIkev2(
        settings: dev.cluvex.zedsecure.domain.config.Ikev2Profile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromIkev2(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addProxyChain(memberIds: List<String>, name: String, id: String? = null): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromProxyChain(
            memberIds = memberIds,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { built ->

            if (existing == null) built else built.copy(
                lastPingMs = existing.lastPingMs,
                countryCode = existing.countryCode,
                bytesDown = existing.bytesDown,
                bytesUp = existing.bytesUp,
                subscriptionId = existing.subscriptionId,
            )
        }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addCrossChain(
        innerId: String,
        outerId: String,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromCrossChain(
            innerId = innerId,
            outerId = outerId,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
            innerName = profile(innerId)?.name.orEmpty(),
            outerName = profile(outerId)?.name.orEmpty(),
        ).let { built ->
            if (existing == null) built else built.copy(
                lastPingMs = existing.lastPingMs,
                countryCode = existing.countryCode,
                bytesDown = existing.bytesDown,
                bytesUp = existing.bytesUp,
                subscriptionId = existing.subscriptionId,
            )
        }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun crossChainMembers(profile: VpnProfile): Pair<VpnProfile, VpnProfile> {
        val (innerId, outerId) = profile.crossChainSettings()
            ?: throw IllegalStateException("not a cross-chain profile")
        val missing = mutableListOf<String>()
        val inner = profile(innerId) ?: run { missing += innerId.take(8); null }
        val outer = profile(outerId) ?: run { missing += outerId.take(8); null }
        if (missing.isNotEmpty()) throw ProxyChainMemberMissingException(missing)
        inner!!; outer!!
        if (!outer.canCarryChain) {
            throw CrossChainUnsupportedException(CrossChainUnsupportedException.CARRIER, outer.name)
        }
        if (!inner.canDialThroughProxy) {
            throw CrossChainUnsupportedException(CrossChainUnsupportedException.DIALER, inner.name)
        }
        udpMismatch(inner, outer)?.let { throw it }
        return inner.runnable() to outer.runnable()
    }

    fun udpMismatch(inner: VpnProfile, outer: VpnProfile): CrossChainUdpUnsupportedException? {
        if (outer.carrierRelaysUdp) return null
        val offending = udpProtocolsOf(inner) ?: return null
        return CrossChainUdpUnsupportedException(offending, outer.name)
    }

    private val SEALED_UNKNOWN = "locked config"

    private fun udpProtocolsOf(profile: VpnProfile): String? {
        fun offending(c: ServerConfig): String? {
            val udpProtocol = c.protocol.isUdpBased
            val udpTransport = c.transport.network.lowercase() in setOf("kcp", "mkcp")
            return when {
                udpProtocol -> c.protocol.label
                udpTransport -> c.transport.network.uppercase()
                else -> null
            }
        }
        profile.proxyChainSettings()?.let { ids ->
            return ids.asSequence()
                .mapNotNull { profile(it)?.rawPayload() }
                .mapNotNull { runCatching { ConfigParser.parse(it) }.getOrNull() }
                .mapNotNull { offending(it) }
                .firstOrNull()
        }

        if (profile.source is ProfileSource.Sealed) return SEALED_UNKNOWN

        (profile.runnable().source as? ProfileSource.SingBox)?.let { src ->
            val server = SingBoxJson.servers(src.json).firstOrNull() ?: return null
            return server.label.takeIf { server.udp }
        }
        val payload = profile.rawPayload() ?: return null
        runCatching { ConfigParser.parse(payload) }.getOrNull()?.let { return offending(it) }

        val lower = payload.lowercase()
        return when {
            "\"protocol\": \"wireguard\"" in lower || "\"protocol\":\"wireguard\"" in lower -> "WireGuard"
            "\"protocol\": \"hysteria\"" in lower || "\"protocol\":\"hysteria\"" in lower -> "Hysteria2"
            "\"network\": \"kcp\"" in lower || "\"network\":\"kcp\"" in lower -> "mKCP"
            else -> null
        }
    }

    fun buildChainConfig(
        profile: VpnProfile,
        options: XrayJsonBuilder.BuildOptions,
        forSpeedtest: Boolean = false,
    ): String {
        val ids = profile.proxyChainSettings()
            ?: throw IllegalStateException("not a proxy-chain profile")
        val missing = mutableListOf<String>()
        val servers = ids.mapNotNull { memberId ->
            val member = profile(memberId)
            if (member == null) {
                missing += memberId.take(8)
                return@mapNotNull null
            }

            (member.runnable().source as? ProfileSource.SingBox)?.let { src ->
                val server = SingBoxJson.servers(src.json).firstOrNull()
                    ?: run { missing += member.name; return@mapNotNull null }
                return@mapNotNull XrayJsonBuilder.ChainHop.SingBox(src.json, src.carrier, server)
            }
            (member.source as? ProfileSource.RawJson)?.takeIf { member.isServerless }?.let { src ->
                return@mapNotNull XrayJsonBuilder.ChainHop.Serverless(src.json)
            }
            val payload = member.rawPayload()
            if (payload == null) {
                missing += member.name
                return@mapNotNull null
            }
            if (SingBoxLinks.handles(payload)) {
                val parsed = runCatching { SingBoxLinks.parse(payload) }.getOrNull()
                val server = parsed?.let { SingBoxJson.servers(it.fragment).firstOrNull() }
                    ?: run { missing += member.name; return@mapNotNull null }
                return@mapNotNull XrayJsonBuilder.ChainHop.SingBox(parsed.fragment, parsed.name, server)
            }
            runCatching { ConfigParser.parse(payload) }.getOrNull()?.let { XrayJsonBuilder.ChainHop.Xray(it) }
                ?: run { missing += member.name; null }
        }
        if (missing.isNotEmpty()) throw ProxyChainMemberMissingException(missing)
        require(servers.isNotEmpty()) { "proxy chain has no usable members" }
        return XrayJsonBuilder.buildChainHops(servers, options = options, forSpeedtest = forSpeedtest)
    }

    fun chainProbeConfig(profile: VpnProfile): String? {
        if (!profile.isProxyChain) return null
        return runCatching {
            buildChainConfig(profile, XrayJsonBuilder.BuildOptions(), forSpeedtest = true)
        }.getOrNull()
    }

    fun resolveRuleOutbounds(
        rulesets: List<dev.cluvex.zedsecure.domain.model.RulesetItem>,
    ): Map<String, ServerConfig> = rulesets
        .asSequence()
        .filter { it.enabled }
        .mapNotNull { rule ->
            val id = dev.cluvex.zedsecure.domain.model.RulesetItem.profileIdOf(rule.outboundTag)
                ?: return@mapNotNull null
            profile(id)?.linkServer?.let { rule.outboundTag to it }
        }
        .toMap()

    fun plainWireguardAmong(ids: Collection<String>): List<String> =
        _profiles.value.filter { p ->
            p.id in ids && p.protocol == Protocol.WIREGUARD.name &&
                runCatching { ConfigParser.parse(p.rawPayload().orEmpty()).awg.isEmpty }
                    .getOrDefault(false)
        }.map { it.id }

    fun enableWireguardObfuscation(ids: Collection<String>): Int {
        var changed = 0
        _profiles.value = _profiles.value.map { p ->
            if (p.id !in ids) return@map p
            val link = p.rawPayload() ?: return@map p
            val parsed = runCatching { ConfigParser.parse(link) }.getOrNull() ?: return@map p
            if (parsed.protocol != Protocol.WIREGUARD || !parsed.awg.isEmpty) return@map p
            val obfuscated = parsed.copy(
                protocol = Protocol.AMNEZIAWG,
                awg = AwgConfig.amneziaDefaults(),
                runOnSingBox = false,
            )
            changed++
            p.copy(
                protocol = Protocol.AMNEZIAWG.name,
                transportLabel = obfuscated.transportLabel,
                source = ProfileSource.Link(ShareLink.build(obfuscated)),
            )
        }
        if (changed > 0) persistProfiles()
        return changed
    }

    fun shareLinkOf(profile: VpnProfile): String? {
        val src = profile.source
        val memberIds = when (src) {
            is ProfileSource.ProxyChain -> src.memberIds
            is ProfileSource.CrossChain -> listOf(src.innerId, src.outerId)
            else -> return profile.rawPayload()
        }
        val byId = _profiles.value.associateBy { it.id }
        val members = memberIds.map { id ->
            val member = byId[id] ?: return null

            shareLinkOf(member) ?: return null
        }
        return ZedLink.build(profile.name, src, members)
    }

    private fun importZedLink(text: String): Int {
        val payload = ZedLink.parse(text)
            ?: throw IllegalArgumentException("invalid zedsecure:// link")
        val name = payload.name
        return when (val src = payload.source) {
            is ProfileSource.Psiphon -> { addPsiphon(src.settings, name); 1 }
            is ProfileSource.Aether -> { addAether(src.settings, name); 1 }
            is ProfileSource.DnsTunnel -> { addDnsTunnel(src.settings, name); 1 }
            is ProfileSource.Tor -> { addTor(name); 1 }
            is ProfileSource.Ssh -> { addSsh(src.settings, name); 1 }
            is ProfileSource.MasterDns -> { addMasterDns(src.settings, name); 1 }
            is ProfileSource.OpenConnect -> { addOpenConnect(src.settings, name); 1 }
            is ProfileSource.Ikev2 -> { addIkev2(src.settings, name); 1 }
            is ProfileSource.ProxyChain, is ProfileSource.CrossChain -> {
                val wanted = if (src is ProfileSource.CrossChain) 2 else payload.members.size
                require(payload.members.size == wanted && wanted >= 2) { "this chain link is missing its servers" }
                val created = mutableListOf<String>()
                val ids = try {
                    payload.members.map { link -> importChainMember(link, created) }
                } catch (e: Throwable) {
                    created.forEach { remove(it) }
                    throw e
                }
                if (src is ProfileSource.ProxyChain) addProxyChain(ids, name)
                else addCrossChain(ids[0], ids[1], name)
                lastImportDuplicates = 0
                1
            }
            else -> throw IllegalArgumentException("unsupported zedsecure:// payload")
        }
    }

    private fun importChainMember(link: String, created: MutableList<String>): String {
        val before = _profiles.value.map { it.id }.toSet()
        importText(link).getOrThrow()
        _profiles.value.firstOrNull { it.id !in before }?.let { fresh ->
            created += fresh.id
            return fresh.id
        }
        return existingMemberId(link) ?: throw IllegalArgumentException("chain member did not import")
    }

    private fun existingMemberId(link: String): String? {
        val trimmed = link.trim()
        val payloads = buildSet {
            add(trimmed)
            runCatching { VpnProfile.fromAnyLink(link = trimmed, id = "", addedAt = 0L) }
                .getOrNull()?.rawPayload()?.let { add(it) }
        }
        val matches = _profiles.value.filter { it.rawPayload() in payloads }
        return (matches.firstOrNull { it.subscriptionId.isBlank() } ?: matches.firstOrNull())?.id
    }

    fun autoSelectProfile(id: String): VpnProfile? {
        if (!AutoSelectIds.isAuto(id)) return null
        val subscriptionId = AutoSelectIds.subscriptionOf(id)
        val groupName = when (subscriptionId) {
            null, "" -> ""
            else -> _subscriptions.value.firstOrNull { it.id == subscriptionId }?.name ?: return null
        }
        return VpnProfile.fromAutoSelect(subscriptionId, groupName, autoSelectMembers(subscriptionId).size)
    }

    fun autoSelectMembers(subscriptionId: String?, excluded: Set<String> = emptySet()): List<VpnProfile> = _profiles.value.filter { p ->
        !p.isLocked &&
            (subscriptionId == null || p.subscriptionId == subscriptionId) &&
            (p.source is ProfileSource.Link || p.source is ProfileSource.RawJson || p.source is ProfileSource.SingBox || p.ikev2OnSingBox) &&
            (excluded.isEmpty() || dev.cluvex.zedsecure.domain.config.ProfileCountry.of(p) !in excluded)
    }

    private fun autoMembersOf(members: List<VpnProfile>): List<AutoMember> = members.mapNotNull { p ->
        when (val src = p.runnable().source) {
            is ProfileSource.Link -> if (SingBoxLinks.handles(src.link)) {
                runCatching { SingBoxLinks.parse(src.link) }.getOrNull()
                    ?.let { AutoMember.SingBox(p.id, it.fragment, it.name) }
            } else {
                runCatching { ConfigParser.parse(src.link) }.getOrNull()
                    ?.let { AutoMember.Server(p.id, it) }
            }
            is ProfileSource.RawJson -> AutoMember.Custom(p.id, src.json)
            is ProfileSource.SingBox -> AutoMember.SingBox(p.id, src.json, src.carrier)
            else -> null
        }
    }

    private fun fastestOf(members: List<VpnProfile>): String? {
        val kotlin = members.filter { (it.lastPingMs ?: -1) > 0 }
            .minByOrNull { it.lastPingMs!! }?.id
        // Rust-first (3.4.56, op autoselect_best): index tags and
        // ping numbers only, never profile text or secrets. A
        // tested member is alive with score=delay=ping, an
        // untested/failed one is dead; zero-padded tags make the
        // Rust tie-break match Kotlin's first-minimum. Null
        // brain, an oversized group, or a pick disagreeing with
        // Kotlin (including no tested member) falls back to
        // Kotlin.
        if (members.isEmpty() || members.size > 999_999) return kotlin
        val input = members.mapIndexed { index, profile ->
            val ping = profile.lastPingMs ?: -1
            val tag = index.toString().padStart(6, '0')
            if (ping > 0) "$tag|alive|$ping|$ping|0" else "$tag|dead|-1|-1|0"
        }.joinToString("\n")
        val rustIndex = rustBrainCall("autoselect_best", input)
            ?.takeIf { it.length == 6 }?.toIntOrNull()
            ?.takeIf { it in members.indices }
        val rust = rustIndex?.let { members[it].id }
        return if (rust != null && rust == kotlin) rust else kotlin
    }

    fun resolveRuleGroups(
        rulesets: List<dev.cluvex.zedsecure.domain.model.RulesetItem>,
        excluded: Set<String> = emptySet(),
    ): Map<String, RuleGroup> = rulesets
        .asSequence()
        .filter { it.enabled && AutoSelectIds.isAuto(it.outboundTag) }
        .map { it.outboundTag }
        .distinct()
        .mapNotNull { tag ->
            val subscriptionId = AutoSelectIds.subscriptionOf(tag)
            if (!subscriptionId.isNullOrEmpty() && _subscriptions.value.none { it.id == subscriptionId }) return@mapNotNull null
            val members = autoSelectMembers(subscriptionId, excluded)
            val built = autoMembersOf(members)
            if (built.isEmpty()) return@mapNotNull null
            tag to RuleGroup(built, fastestOf(members))
        }
        .toMap()

    fun buildAutoSelectConfig(
        profile: VpnProfile,
        options: XrayJsonBuilder.BuildOptions,
        tuning: AutoSelectTuning,
    ): AutoSelectBuild {
        val group = profile.autoSelectSettings() ?: throw IllegalStateException("not an auto-select profile")
        val members = autoSelectMembers(group.subscriptionId, tuning.excludedCountries)
        if (members.isEmpty() && tuning.excludedCountries.isNotEmpty()) {
            val all = autoSelectMembers(group.subscriptionId).size
            if (all > 0) throw AutoSelectNoMembersException(skipped = 0, excluded = all)
        }
        val built = autoMembersOf(members)
        val remembered = lastAutoSelectPick(profile.id)?.takeIf { id -> members.any { it.id == id } }
        val fastest = fastestOf(members)
        return XrayJsonBuilder.buildAutoSelect(
            members = built,
            tuning = tuning.copy(initialProfileId = tuning.initialProfileId ?: remembered ?: fastest),
            options = options,
        )
    }

    fun rememberAutoSelectPick(autoId: String, memberProfileId: String) {
        if (lastAutoSelectPick(autoId) != memberProfileId) store.putString(KEY_AUTO_PICK + autoId, memberProfileId)
    }

    fun lastAutoSelectPick(autoId: String): String? = store.getString(KEY_AUTO_PICK + autoId)

    fun addSniSpoof(
        settings: dev.cluvex.zedsecure.domain.config.SniSpoofProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromSniSpoof(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }

        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addSsh(settings: dev.cluvex.zedsecure.domain.config.SshProfile, name: String): VpnProfile {
        val profile = VpnProfile.fromSsh(
            settings = settings,
            id = newId(),
            addedAt = currentTimeMillis(),
            name = name,
        )
        _profiles.value = listOf(profile) + _profiles.value
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addTor(name: String): VpnProfile {
        val profile = VpnProfile.fromTor(
            id = newId(),
            addedAt = currentTimeMillis(),
            name = name,
        )
        _profiles.value = listOf(profile) + _profiles.value
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun update(profile: VpnProfile) {
        _profiles.update { list -> list.map { if (it.id == profile.id) profile else it } }
        persistProfiles()
    }

    fun reorder(shownIdsInNewOrder: List<String>) {
        val current = _profiles.value
        val shownSet = shownIdsInNewOrder.toSet()
        val byId = current.associateBy { it.id }
        val kotlinOrder = run {
            val newShown = shownIdsInNewOrder.mapNotNull { byId[it] }.iterator()
            current.map { if (it.id in shownSet && newShown.hasNext()) newShown.next() else it }
        }
        // Rust-first (3.4.54, op m15_reorder): shown ids take the
        // shown slots, hidden rows keep their places. Null brain,
        // wire-breaking ids, or a reply that is not exactly that
        // permutation of the current ids falls back to Kotlin.
        val rustOrder = if ((current.map { it.id } + shownIdsInNewOrder)
                .any { id -> id.any { it == '\t' || it == '\n' || it == '\r' } }
        ) {
            null
        } else {
            val input = buildString {
                current.forEach { append("profile=").append(it.id).append('\n') }
                shownIdsInNewOrder.forEach { append("shown=").append(it).append('\n') }
            }
            rustBrainCall("m15_reorder", input)?.let { out ->
                val ids = out.lineSequence()
                    .filter { it.startsWith("id=") }
                    .map { it.substring(3) }
                    .toList()
                val shownInOrder = shownIdsInNewOrder.filter { it in byId }
                var shownIndex = 0
                val valid = ids.size == current.size &&
                    ids.sorted() == current.map { it.id }.sorted() &&
                    current.indices.all { i ->
                        if (current[i].id in shownSet) {
                            shownIndex < shownInOrder.size && ids[i] == shownInOrder[shownIndex++]
                        } else {
                            ids[i] == current[i].id
                        }
                    } && shownIndex == shownInOrder.size
                if (valid) ids.mapNotNull { byId[it] }.takeIf { it.size == current.size } else null
            }
        }
        _profiles.value = rustOrder ?: kotlinOrder
        persistProfiles()
    }

    fun rename(id: String, newName: String) {
        profile(id)?.let { update(it.copy(name = newName)) }
    }

    fun remove(id: String) {
        _profiles.update { it.filterNot { it.id == id } }

        scrubChainMember(id)
        if (_activeId.value == id) setActive(_profiles.value.firstOrNull()?.id)
        persistProfiles()
    }

    private fun scrubChainMember(memberId: String) {
        val affected = _profiles.value.filter {
            it.proxyChainSettings()?.contains(memberId) == true
        }
        if (affected.isEmpty()) return
        val doomed = mutableSetOf<String>()
        _profiles.update { list ->
            list.mapNotNull { p ->
                val ids = p.proxyChainSettings() ?: return@mapNotNull p
                if (memberId !in ids) return@mapNotNull p
                val kept = ids.filterNot { it == memberId }
                if (kept.size < 2) {
                    doomed += p.id
                    null
                } else {
                    VpnProfile.fromProxyChain(
                        memberIds = kept,
                        id = p.id,
                        addedAt = p.addedAt,
                        name = p.name,
                    ).copy(
                        lastPingMs = p.lastPingMs,
                        countryCode = p.countryCode,
                        bytesDown = p.bytesDown,
                        bytesUp = p.bytesUp,
                        subscriptionId = p.subscriptionId,
                    )
                }
            }
        }
        if (_activeId.value in doomed) setActive(_profiles.value.firstOrNull()?.id)
    }

    fun removeAll(predicate: (VpnProfile) -> Boolean) {
        _profiles.update { it.filterNot(predicate) }
        if (!activeExists()) {
            setActive(_profiles.value.firstOrNull()?.id)
        }
        persistProfiles()
    }

    // Rust-first (3.4.56, op x20_import_dedup): locked profiles
    // are always kept and never claim an identity; otherwise the
    // first wins, except the active profile displaces an earlier
    // keeper. Index ids and synthetic identity tokens only: the
    // identity key itself (which can carry credentials) never
    // crosses, only its equality class. Null brain, malformed
    // wire, or a kept list disagreeing with the Kotlin keeper
    // rule falls back to the previous m15_remove_duplicates
    // plan, and then to the Kotlin rule itself.
    fun removeDuplicates(): Int {
        val list = _profiles.value
        val activeIndex = list.indexOfFirst { it.id == _activeId.value }
        val identities = list.map { ServerIdentity.of(it) }
        val kotlinKeep = run {
            val keeper = HashMap<String, Int>()
            list.forEachIndexed { index, profile ->
                if (profile.isLocked) return@forEachIndexed
                val key = identities[index] ?: "id:${profile.id}"
                val held = keeper[key]
                if (held == null || (index == activeIndex && held != activeIndex)) {
                    keeper[key] = index
                }
            }
            list.indices.filter { index ->
                list[index].isLocked ||
                    keeper[identities[index] ?: "id:${list[index].id}"] == index
            }
        }
        val tokens = HashMap<String, String>()
        val dedupInput = buildString {
            append("active=").append(if (activeIndex >= 0) activeIndex.toString() else "")
            append("\n---")
            list.forEachIndexed { index, profile ->
                val identity = identities[index]
                val token = if (identity == null) {
                    ""
                } else {
                    tokens.getOrPut(identity) { "k${tokens.size}" }
                }
                append("\n").append(index).append('|').append(token)
                    .append('|').append(if (profile.isLocked) 1 else 0)
            }
        }
        val dedupKeep = rustBrainCall("x20_import_dedup", dedupInput)?.let { out ->
            val fields = brainKv(out)
            if (out.split('\n').size != fields.size ||
                fields.keys != setOf("kept", "removed")
            ) {
                null
            } else {
                val kept = fields.getValue("kept")
                    .takeIf { it.isNotEmpty() }?.split(',')
                    ?.map { it.toIntOrNull() ?: return@let null }
                    ?: emptyList()
                val removed = fields["removed"]?.toIntOrNull()
                if (removed != list.size - kotlinKeep.size || kept != kotlinKeep) {
                    null
                } else {
                    kept
                }
            }
        }
        val keep: Set<Int>
        val removed: Int
        if (dedupKeep != null) {
            keep = dedupKeep.toSet()
            removed = list.size - dedupKeep.size
        } else {
            // Previous plan (3.4.36, op m15_remove_duplicates):
            // index ids and base64 identity keys, as before.
            val input = buildString {
                append("activeId=").append(activeIndex)
                list.forEachIndexed { index, profile ->
                    val key = identities[index] ?: "id:${profile.id}"
                    append("\nprofile=").append(index).append('\t')
                        .append(kotlin.io.encoding.Base64.encode(key.encodeToByteArray()))
                        .append('\t').append(if (profile.isLocked) 1 else 0)
                }
            }
            val out = rustBrainCall("m15_remove_duplicates", input)
            val planKeep = HashSet<Int>()
            var planRemoved = 0
            if (out != null) {
                for (line in out.split('\n')) {
                    val i = line.indexOf('=')
                    if (i <= 0) continue
                    when (line.substring(0, i)) {
                        "keep" -> line.substring(i + 1).toIntOrNull()?.let { planKeep.add(it) }
                        "removed" -> planRemoved = line.substring(i + 1).toIntOrNull() ?: 0
                    }
                }
            }
            if (out != null && planKeep.size + planRemoved == list.size &&
                planKeep == kotlinKeep.toSet()
            ) {
                keep = planKeep
                removed = planRemoved
            } else {
                keep = kotlinKeep.toSet()
                removed = list.size - kotlinKeep.size
            }
        }
        val kept = list.filterIndexed { index, _ -> index in keep }
        if (removed > 0) {
            _profiles.value = kept
            if (!activeExists()) setActive(kept.firstOrNull()?.id)
            persistProfiles()
        }
        return removed
    }

    fun removeInvalid(): Int {
        val before = _profiles.value.size
        _profiles.update { it.filter { keepAsValid(it) } }
        val removed = before - _profiles.value.size
        if (removed > 0) {
            if (!activeExists()) {
                setActive(_profiles.value.firstOrNull()?.id)
            }
            persistProfiles()
        }
        return removed
    }

    fun invalidCount(): Int = _profiles.value.count { !keepAsValid(it) }

    private fun keepAsValid(profile: VpnProfile): Boolean {
        val locked = profile.isLocked || profile.isManagedTunnel || profile.isProxyChain
        val plainInvalid = !profile.isCustom && !profile.isSingBoxConfig &&
            (profile.address.isBlank() || profile.address == "-" || profile.port <= 0)
        val deadPing = profile.lastPingMs?.let { it < 0 } ?: false
        val configBuilds = if (!locked && !plainInvalid && !deadPing) {
            runCatching { profile.toXrayConfigJson() }.isSuccess
        } else {
            false
        }
        val kotlin = when {
            locked -> true
            plainInvalid -> false
            deadPing -> false
            else -> configBuilds
        }
        // Rust-first (3.4.55, op m15_keep_as_valid); the address
        // crosses as a blank/"-"/present marker, never the server
        // address itself. Null/malformed wire, or a reply
        // disagreeing with Kotlin, falls back to Kotlin.
        fun flag(value: Boolean) = if (value) 1 else 0
        val addressMarker = when {
            profile.address.isBlank() -> ""
            profile.address == "-" -> "-"
            else -> "x"
        }
        val out = rustBrainCall(
            "m15_keep_as_valid",
            "isLocked=${flag(profile.isLocked)}\n" +
                "isManagedTunnel=${flag(profile.isManagedTunnel)}\n" +
                "isProxyChain=${flag(profile.isProxyChain)}\n" +
                "isCustom=${flag(profile.isCustom)}\n" +
                "isSingBoxConfig=${flag(profile.isSingBoxConfig)}\n" +
                "address=$addressMarker\n" +
                "port=${profile.port}\n" +
                "lastPingMs=${profile.lastPingMs ?: ""}\n" +
                "configBuilds=${flag(configBuilds)}",
        ) ?: return kotlin
        val fields = brainKv(out)
        if (out.split('\n').size != fields.size || fields.keys != setOf("keep")) return kotlin
        val keep = when (fields.getValue("keep")) {
            "1" -> true
            "0" -> false
            else -> return kotlin
        }
        return if (keep == kotlin) keep else kotlin
    }

    // Rust-first (3.4.36, op m15_sort_by_test_results): Rust
    // decides the order (index ids); null brain keeps the order.
    fun sortByTestResults() {
        val list = _profiles.value
        // Rust-first (3.4.55, op x20_config_search): sort=ping with
        // an empty query is exactly this ordering (unlocked first,
        // tested ping ascending, untested/0 last, stable). Index
        // ids only; name/proto stay empty so no profile text or
        // secret crosses the wire. Null/malformed wire, an
        // out-of-range ping, or a reply that is not a permutation
        // of the indices falls back to the previous path below.
        val searchRows = list.mapIndexed { index, profile ->
            "$index|||${profile.lastPingMs ?: -1}|1|${if (profile.isLocked) 1 else 0}"
        }.joinToString("\n")
        val searchOrder = rustBrainCall(
            "x20_config_search",
            "query=\nproto=\nenabled_only=0\nsort=ping\n---\n$searchRows",
        )?.let { out ->
            val fields = out.lineSequence().mapNotNull { line ->
                val i = line.indexOf('=')
                if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
            }.toMap()
            val ids = fields["ids"]?.takeIf { it.isNotEmpty() }
                ?.split(',')?.map { it.toIntOrNull() ?: return@let null }
                ?: if (list.isEmpty()) emptyList() else return@let null
            if (fields["count"]?.toIntOrNull() != list.size ||
                ids.size != list.size || ids.toSet() != list.indices.toSet()
            ) {
                null
            } else {
                ids
            }
        }
        if (searchOrder != null) {
            _profiles.value = searchOrder.map { list[it] }
            persistProfiles()
            return
        }
        val input = list.mapIndexed { index, profile ->
            "profile=$index\t${if (profile.isLocked) 1 else 0}\t${profile.lastPingMs ?: ""}"
        }.joinToString("\n")
        val out = rustBrainCall("m15_sort_by_test_results", input) ?: return
        val order = out.split('\n').mapNotNull { line ->
            if (line.startsWith("id=")) line.substring(3).toIntOrNull() else null
        }
        if (order.size != list.size || order.toSet().size != list.size) return
        _profiles.value = order.map { list[it] }
        persistProfiles()
    }

    fun exportAllPayloads(): String =
        _profiles.value.mapNotNull { it.rawPayload() }.joinToString("\n")

    data class RestoreResult(val subscriptions: Int, val servers: Int)

    fun restoreBackup(subscriptionsIn: List<Subscription>, profilesIn: List<VpnProfile>, activeId: String?): RestoreResult {
        // Geph accounts never restore from a backup: the sealed
        // secret is not in it, so the profile would be dead.
        val subscriptions = subscriptionsIn.filterNot { it.isGeph }
        val profiles = profilesIn.filterNot { it.isGeph }
        val subIds = _subscriptions.value.mapTo(HashSet()) { it.id }
        val subUrls = _subscriptions.value.mapNotNullTo(HashSet()) { it.url.trim().takeIf(String::isNotEmpty) }
        val presentFeeds = HashSet<String>()
        val addedSubs = ArrayList<Subscription>()
        subscriptions.forEach { sub ->
            val url = sub.url.trim()
            when {
                sub.id in subIds -> if (url.isNotEmpty()) presentFeeds += sub.id
                url.isNotEmpty() && url in subUrls -> presentFeeds += sub.id
                else -> {
                    addedSubs += sub
                    subIds += sub.id
                    if (url.isNotEmpty()) subUrls += url
                }
            }
        }
        val ids = _profiles.value.mapTo(HashSet()) { it.id }
        val payloads = _profiles.value.mapNotNullTo(HashSet()) { it.rawPayload() }
        val addedProfiles = ArrayList<VpnProfile>()
        profiles.forEach { p ->
            if (p.subscriptionId in presentFeeds || p.id in ids) return@forEach
            val payload = p.rawPayload()
            if (payload != null && !p.isLocked && payload in payloads) return@forEach
            addedProfiles += if (p.subscriptionId.isEmpty() || p.subscriptionId in subIds) p else p.copy(subscriptionId = "")
            ids += p.id
            if (payload != null) payloads += payload
        }
        if (addedSubs.isNotEmpty()) {
            _subscriptions.update { it + addedSubs }
            persistSubscriptions()
        }
        if (addedProfiles.isNotEmpty()) {
            _profiles.update { it + addedProfiles }
            persistProfiles()
        }
        if (activeId != null && !activeExists() && profile(activeId) != null) setActive(activeId)
        return RestoreResult(addedSubs.size, addedProfiles.size)
    }

    fun getExtra(key: String): String? = store.getString("extra:$key")

    fun putExtra(key: String, value: String?) = store.putString("extra:$key", value)

    fun dnsProfiles(): List<VpnProfile> = _profiles.value.filter {
        it.source is ProfileSource.DnsTunnel || it.source is ProfileSource.MasterDns
    }

    fun setResolvers(id: String, resolvers: List<String>): VpnProfile? {
        val profile = _profiles.value.firstOrNull { it.id == id } ?: return null
        val joined = resolvers.joinToString(",")
        val updated = when (val src = profile.source) {
            is ProfileSource.DnsTunnel -> profile.copy(source = ProfileSource.DnsTunnel(src.settings.copy(resolvers = joined)))
            is ProfileSource.MasterDns -> profile.copy(source = ProfileSource.MasterDns(src.settings.copy(resolvers = resolvers.joinToString("\n"))))
            else -> return null
        }
        update(updated)
        return updated
    }

    fun tunnelDomainOf(profile: VpnProfile): String = when (val src = profile.source) {
        is ProfileSource.DnsTunnel -> src.settings.domain
        is ProfileSource.MasterDns -> src.settings.domains.split(',', '\n').map { it.trim() }.firstOrNull { it.isNotEmpty() }.orEmpty()
        else -> ""
    }

    fun tunnelRecordTypeOf(profile: VpnProfile): String = when (val src = profile.source) {
        is ProfileSource.DnsTunnel -> src.settings.recordType.uppercase()
        else -> "TXT"
    }

    data class ArchiveImport(val added: Int, val duplicates: Int, val skipped: Int)

    fun importArchive(entries: List<ConfigArchive.Entry>): ArchiveImport {
        var added = 0
        var duplicates = 0
        var skipped = 0
        // Rust-first (3.4.55, op m15_archive_import_plan); entry
        // indices and kind flags only, never entry names or config
        // text (secrets). Null/malformed wire, or a plan
        // disagreeing with the Kotlin order, falls back to Kotlin.
        val looksWireguard = entries.map { entry ->
            !entry.isOvpn && ConfigParser.looksLikeWireguardConf(entry.text)
        }
        val looksOvpn = entries.mapIndexed { index, entry ->
            !looksWireguard[index] && !entry.isOvpn && OvpnConfig.looksLikeOvpn(entry.text)
        }
        val kotlinSteps = buildList {
            entries.indices.reversed().forEach { index ->
                if (!looksWireguard[index]) {
                    add("step=${if (entries[index].isOvpn || looksOvpn[index]) "ovpn" else "import_text"}\t$index")
                }
            }
            val wireguardIndices = entries.indices.filter { looksWireguard[it] }
            if (wireguardIndices.isNotEmpty()) {
                add("step=wireguard_batch\t${wireguardIndices.joinToString(",")}")
            }
            if (isEmpty()) add("step=none")
        }
        val rustSteps = rustBrainCall(
            "m15_archive_import_plan",
            entries.indices.joinToString("\n") { index ->
                "entry=$index\t${if (entries[index].isOvpn) 1 else 0}" +
                    "\t${if (looksWireguard[index]) 1 else 0}\t${if (looksOvpn[index]) 1 else 0}"
            },
        )?.split('\n')
        val steps = rustSteps?.takeIf { it == kotlinSteps } ?: kotlinSteps
        val wireguard = ArrayList<String>()
        entries.forEachIndexed { index, entry ->
            if (looksWireguard[index]) {
                val name = ConfigParser.wireguardConfName(entry.text).ifBlank { entry.baseName }
                runCatching { ShareLink.build(ConfigParser.parseWireguardConf(entry.text, remark = name)) }
                    .onSuccess { wireguard += it }
                    .onFailure { skipped++ }
            }
        }
        steps.mapNotNull { step ->
            val fields = step.removePrefix("step=").takeIf { it != step }?.split('\t')
            val index = fields?.getOrNull(1)?.toIntOrNull()
            if (fields?.size == 2 && fields[0] in setOf("ovpn", "import_text") &&
                index != null && index in entries.indices
            ) {
                entries[index]
            } else {
                null
            }
        }.forEach { entry ->
            val text = entry.text
            lastImportDuplicates = 0
            val outcome = runCatching {
                if (entry.isOvpn || OvpnConfig.looksLikeOvpn(text)) {
                    val info = OvpnConfig.inspect(text)
                    require(!info.needsCredentials || info.hasInlineCredentials) { "needs a username and password" }
                    addOvpn(text, name = entry.baseName.ifBlank { info.name }).getOrThrow()
                    1
                } else {
                    importText(text).getOrThrow()
                }
            }
            val dupes = lastImportDuplicates
            duplicates += dupes
            outcome.onSuccess { added += it }.onFailure { if (dupes == 0) skipped++ }
        }
        if (wireguard.isNotEmpty()) {
            lastImportDuplicates = 0
            importText(wireguard.joinToString("\n"))
                .onSuccess { added += it }
                .onFailure { skipped += wireguard.size }
            duplicates += lastImportDuplicates
        }
        return ArchiveImport(added, duplicates, skipped)
    }

    fun setActive(id: String?) {
        _activeId.value = id
        store.putString(KEY_ACTIVE, id)
    }

    fun addUsage(id: String, downDelta: Long, upDelta: Long, persist: Boolean) {
        if (downDelta <= 0 && upDelta <= 0 && !persist) return
        _profiles.update { list ->
            list.map {
                if (it.id == id) it.copy(bytesDown = it.bytesDown + downDelta, bytesUp = it.bytesUp + upDelta)
                else it
            }
        }
        if (persist) persistProfiles()
    }

    fun resetUsage(id: String) {
        profile(id)?.let { update(it.copy(bytesDown = 0, bytesUp = 0)) }
    }

    fun setPing(id: String, pingMs: Int?, countryCode: String? = null, persist: Boolean = true) {
        _profiles.update { list ->
            list.map {
                if (it.id == id) it.copy(lastPingMs = pingMs, countryCode = countryCode ?: it.countryCode)
                else it
            }
        }
        if (persist) persistProfiles()
    }

    fun flushProfiles() = persistProfiles()

    fun clearPings(ids: Collection<String>, persist: Boolean = true) {
        if (ids.isEmpty()) return
        val target = ids.toSet()
        _profiles.update { list ->
            list.map { if (it.id in target && it.lastPingMs != null) it.copy(lastPingMs = null) else it }
        }
        if (persist) persistProfiles()
    }

    // Rust-first (3.4.55, op m15_import_pasted); the pasted text
    // is the payload the existing subscription-url ops already
    // receive in-process and is never logged. Null/malformed
    // wire, or a route/url/keep flag disagreeing with Kotlin,
    // falls back to the Kotlin route.
    private fun importPastedDecision(
        text: String,
        importCount: Int,
        importDuplicates: Int,
    ): Map<String, String>? {
        val out = rustBrainCall(
            "m15_import_pasted",
            "$importCount,$importDuplicates\n$text",
        ) ?: return null
        val fields = brainKv(out)
        if (out.split('\n').size != fields.size) return null
        return when (fields["route"]) {
            "import_text_result" -> fields.takeIf { it.keys == setOf("route") }
            "subscription_url" -> fields.takeIf {
                it.keys == setOf("route", "url", "keepIfUnreachable") &&
                    it.getValue("url").isNotEmpty() &&
                    it.getValue("keepIfUnreachable") in setOf("0", "1")
            }
            else -> null
        }
    }

    suspend fun importPasted(text: String): Result<PastedImport> {
        val kotlinUrl = subscriptionUrlIn(text)
        if (kotlinUrl != null) {
            // The sole-https branch is decided before importText
            // counts exist; count=1 asks only for that branch.
            val decision = importPastedDecision(text, importCount = 1, importDuplicates = 0)
            val url = decision?.takeIf {
                it.getValue("route") == "subscription_url" &&
                    it.getValue("url") == kotlinUrl &&
                    it.getValue("keepIfUnreachable") == "1"
            }?.getValue("url") ?: kotlinUrl
            return importSubscriptionUrl(url, name = null)
        }
        val parsed = runCatching {
            lastImportDuplicates = 0
            val added = importText(text).getOrThrow()
            PastedImport(count = added, subscription = false, duplicates = lastImportDuplicates)
        }
        val result = parsed.getOrNull()
        if (result?.let { it.count > 0 || it.duplicates > 0 } == true) {
            importPastedDecision(text, result.count, result.duplicates)
            return parsed
        }
        val kotlinSoleUrl = soleUrlIn(text) ?: return parsed
        val decision = importPastedDecision(
            text,
            importCount = result?.count ?: 0,
            importDuplicates = result?.duplicates ?: 0,
        )
        val url = decision?.takeIf {
            it.getValue("route") == "subscription_url" &&
                it.getValue("url") == kotlinSoleUrl &&
                it.getValue("keepIfUnreachable") == "0"
        }?.getValue("url") ?: kotlinSoleUrl
        return importSubscriptionUrl(url, name = null, keepIfUnreachable = false)
    }

    suspend fun importSubscriptionUrl(
        url: String,
        name: String?,
        keepIfUnreachable: Boolean = true,
    ): Result<PastedImport> = runCatching {
        val kotlinExisting = _subscriptions.value.firstOrNull { it.url.equals(url, ignoreCase = true) }
        // Rust-first (3.4.54, op m15_subscription_existing_match):
        // url equals ignore-case. Null brain, wire-breaking
        // ids/urls, or a returned id that is not that match falls
        // back to Kotlin. The url is a secret: never logged.
        val existing = if ((listOf(url) + _subscriptions.value.flatMap { listOf(it.id, it.url) })
                .any { v -> v.any { it == '\t' || it == '\n' || it == '\r' } }
        ) {
            kotlinExisting
        } else {
            val input = buildString {
                append("url=").append(url)
                _subscriptions.value.forEach {
                    append("\nsub=").append(it.id).append('\t').append(it.url)
                }
            }
            val rustId = rustBrainCall("m15_subscription_existing_match", input)
                ?.let { brainKv(it)["existingId"] }
            when {
                rustId == null -> kotlinExisting
                rustId.isEmpty() -> if (kotlinExisting == null) null else kotlinExisting
                rustId == kotlinExisting?.id -> kotlinExisting
                else -> kotlinExisting
            }
        }
        val sub = existing ?: addSubscription(name = name?.trim().orEmpty(), url = url)
        val added = updateSubscription(sub.id).getOrElse { e ->
            val savedForLater = existing == null && keepIfUnreachable && e is SubscriptionUnreachableException
            if (existing == null && !savedForLater) removeSubscription(sub.id)
            throw SubscriptionNotFetchedException(
                name = _subscriptions.value.firstOrNull { it.id == sub.id }?.name ?: sub.name,
                savedForLater = savedForLater,
                cause = e,
            )
        }

        val finalName = _subscriptions.value.firstOrNull { it.id == sub.id }?.name ?: sub.name
        PastedImport(count = added, subscription = true, subscriptionName = finalName)
    }

    class SubscriptionUnreachableException(cause: Throwable) : Exception(cause.message, cause)

    class SubscriptionNotFetchedException(
        val name: String,
        val savedForLater: Boolean,
        cause: Throwable,
    ) : Exception(cause.message, cause)

    data class PastedImport(
        val count: Int,
        val subscription: Boolean,
        val subscriptionName: String = "",

        val duplicates: Int = 0,
    )

    // Rust-first (3.4.55, op m15_subscription_add_fields): name /
    // user-agent normalization for addSubscription and addGroup.
    // The subscription url is a secret and never crosses the
    // wire: an empty url field stands in for it (the blank-name
    // placeholder is the masked host, computed in Kotlin), and
    // the trimmed url itself stays Kotlin-side. Null brain,
    // wire-breaking fields, or a reply disagreeing with the
    // Kotlin rules returns null and the caller runs the original
    // Kotlin logic.
    private fun subscriptionAddFields(
        name: String,
        url: String,
        userAgent: String?,
        group: Boolean,
    ): Triple<String, String, String?>? {
        if (listOf(name, userAgent.orEmpty()).any { v -> v.any { it == '\n' || it == '\r' } }) {
            return null
        }
        val expectedName = if (group) {
            name.trim().ifBlank { "Group" }
        } else {
            name.ifBlank { maskedSubscriptionHost(url) }
        }
        val expectedUa = if (group) null else userAgent?.trim()?.takeIf { it.isNotBlank() }
        val input = buildString {
            append("group=").append(if (group) 1 else 0)
            append("\nname=").append(if (group) name else expectedName)
            append("\nurl=")
            append("\nuserAgent=").append(if (group) "" else userAgent.orEmpty())
        }
        val out = rustBrainCall("m15_subscription_add_fields", input) ?: return null
        val reply = brainKv(out)
        if (reply["name"] != expectedName || reply["url"] != "" ||
            reply["userAgent"] != expectedUa.orEmpty()
        ) {
            return null
        }
        return Triple(expectedName, if (group) "" else url.trim(), expectedUa)
    }

    fun addSubscription(name: String, url: String, userAgent: String? = null): Subscription {
        val rust = subscriptionAddFields(name, url, userAgent, group = false)
        val sub = if (rust != null) {
            Subscription(id = newId(), name = rust.first, url = rust.second, userAgent = rust.third)
        } else {
            Subscription(
                id = newId(),
                name = name.ifBlank { maskedSubscriptionHost(url) },
                url = url.trim(),
                userAgent = userAgent?.trim()?.takeIf { it.isNotBlank() },
            )
        }
        _subscriptions.value = _subscriptions.value + sub
        persistSubscriptions()
        return sub
    }

    fun addGroup(name: String): Subscription {
        val rust = subscriptionAddFields(name, url = "", userAgent = null, group = true)
        val group = if (rust != null) {
            Subscription(id = newId(), name = rust.first, url = rust.second)
        } else {
            Subscription(id = newId(), name = name.trim().ifBlank { "Group" }, url = "")
        }
        _subscriptions.value = _subscriptions.value + group
        persistSubscriptions()
        return group
    }

    fun moveToGroup(profileId: String, groupId: String) = moveToGroup(listOf(profileId), groupId)

    fun moveToGroup(profileIds: Collection<String>, groupId: String) {
        val ids = profileIds.toSet()
        if (ids.isEmpty()) return
        _profiles.value = _profiles.value.map {
            if (it.id in ids) it.copy(subscriptionId = groupId) else it
        }
        persistProfiles()
    }

    fun removeAll(ids: Collection<String>) {
        val doomed = ids.toSet()
        if (doomed.isEmpty()) return
        _profiles.update { it.filterNot { it.id in doomed } }
        doomed.forEach { scrubChainMember(it) }
        if (_activeId.value in doomed) setActive(_profiles.value.firstOrNull()?.id)
        persistProfiles()
    }

    private data class SubscriptionEditFields(
        val name: String,
        val url: String,
        val userAgent: String?,
        val presetIsNew: Boolean,
        val renameAccepted: Boolean,
    )

    // Rust-first (3.4.54, op m15_subscription_edit_fields): blank
    // name keeps the old one, a Geph placeholder url is never
    // rewritten, blank UA clears, absent preset keeps the stored
    // one (preset itself rides as a new/old marker; the object
    // stays Kotlin). Null brain, wire-breaking or verbatim-space
    // fields, or a reply disagreeing with those rules returns
    // null and the caller runs the original Kotlin logic. The
    // url is a secret: never logged.
    private fun subscriptionEditFields(
        target: Subscription,
        newName: String,
        userAgent: String?,
        newUrl: String?,
        hasPreset: Boolean,
    ): SubscriptionEditFields? {
        val fields = listOf(target.name, newName, target.url, newUrl.orEmpty(), userAgent.orEmpty())
        if (fields.any { v -> v.any { it == '\n' || it == '\r' } } ||
            target.name != target.name.trim() || target.url != target.url.trim()
        ) {
            return null
        }
        val input = buildString {
            append("name=").append(target.name)
            append("\nnewName=").append(newName)
            append("\nurl=").append(target.url)
            append("\nnewUrl=").append(newUrl.orEmpty())
            append("\nisGeph=").append(if (target.isGeph) 1 else 0)
            append("\nuserAgent=").append(userAgent.orEmpty())
            append("\nhasPreset=").append(if (hasPreset) 1 else 0)
            append("\npreset=new")
            append("\noldPreset=old")
        }
        val out = rustBrainCall("m15_subscription_edit_fields", input) ?: return null
        val reply = brainKv(out)
        val expectedName = newName.trim().ifEmpty { target.name }
        val expectedUrl = if (target.isGeph) {
            target.url
        } else {
            newUrl?.trim()?.takeIf { it.isNotBlank() } ?: target.url
        }
        val expectedUa = userAgent?.trim()?.takeIf { it.isNotBlank() }
        val expectedPreset = if (hasPreset) "new" else "old"
        val expectedRename = newName.trim().isNotEmpty()
        if (reply["name"] != expectedName || reply["url"] != expectedUrl ||
            reply["userAgent"] != expectedUa.orEmpty() ||
            reply["preset"] != expectedPreset ||
            reply["renameAccepted"] != if (expectedRename) "1" else "0"
        ) {
            return null
        }
        return SubscriptionEditFields(
            name = expectedName,
            url = expectedUrl,
            userAgent = expectedUa,
            presetIsNew = hasPreset,
            renameAccepted = expectedRename,
        )
    }

    fun renameSubscription(id: String, newName: String) {
        val target = _subscriptions.value.singleOrNull { it.id == id }
        val rust = target?.let {
            subscriptionEditFields(it, newName, it.userAgent, newUrl = null, hasPreset = false)
        }
        if (rust != null) {
            if (!rust.renameAccepted) return
            _subscriptions.value = _subscriptions.value.map {
                if (it.id == id) it.copy(name = rust.name) else it
            }
            persistSubscriptions()
            return
        }
        val trimmed = newName.trim()
        if (trimmed.isEmpty()) return
        _subscriptions.value = _subscriptions.value.map {
            if (it.id == id) it.copy(name = trimmed) else it
        }
        persistSubscriptions()
    }

    fun editSubscription(
        id: String,
        newName: String,
        userAgent: String?,
        newUrl: String? = null,
        preset: dev.cluvex.zedsecure.domain.config.SubscriptionPreset? = null,
    ) {
        val target = _subscriptions.value.singleOrNull { it.id == id }
        val rust = target?.let {
            subscriptionEditFields(it, newName, userAgent, newUrl, hasPreset = preset != null)
        }
        if (target != null && rust != null) {
            _subscriptions.value = _subscriptions.value.map {
                if (it.id != id) it
                else it.copy(
                    name = rust.name,
                    // A Geph account's url is a placeholder, not a
                    // feed: editing it must not turn the account
                    // into a fetch (Rust keeps it; checked above).
                    url = rust.url,
                    userAgent = rust.userAgent,
                    preset = if (rust.presetIsNew) preset ?: it.preset else it.preset,
                )
            }
            persistSubscriptions()
            return
        }
        val trimmedName = newName.trim()
        val trimmedUa = userAgent?.trim()?.takeIf { it.isNotBlank() }
        val trimmedUrl = newUrl?.trim()?.takeIf { it.isNotBlank() }
        _subscriptions.value = _subscriptions.value.map {
            if (it.id != id) it
            else it.copy(
                name = trimmedName.ifEmpty { it.name },
                // A Geph account's url is a placeholder, not a feed:
                // editing it must not turn the account into a fetch.
                url = if (it.isGeph) it.url else trimmedUrl ?: it.url,
                userAgent = trimmedUa,
                preset = preset ?: it.preset,
            )
        }
        persistSubscriptions()
    }

    fun looksLikeSubscriptionUrl(text: String): Boolean = subscriptionUrlIn(text) != null

    // Rust-first (3.4.36): plain-http subscriptions are never
    // fetched; null brain / empty reply means no URL (fail-closed).
    private fun subscriptionUrlIn(text: String): String? =
        rustBrainCall("m15_subscription_url_in", text)?.takeIf { it.isNotEmpty() }

    private fun soleUrlIn(text: String): String? =
        rustBrainCall("m15_sole_url_in", text)?.takeIf { it.isNotEmpty() }

    private fun reusedIdentities(
        fresh: List<VpnProfile>,
        previous: List<VpnProfile>,
        taken: MutableSet<String>,
    ): List<VpnProfile> {
        if (previous.isEmpty()) return fresh
        fun keys(p: VpnProfile) = listOf(
            p.rawPayload()?.let { "link:$it" },
            "ep:${p.name}|${p.address}|${p.port}",
            "name:${p.name}",
        )

        val byKey = HashMap<String, VpnProfile>()
        for (tier in 0..2) {
            previous.forEach { old ->
                val k = keys(old).getOrNull(tier) ?: return@forEach
                byKey.putIfAbsent(k, old)
            }
        }
        // Kotlin expected match per fresh profile, in order, with
        // each old id reused once (taken is only read here).
        val kotlinTaken = taken.toMutableSet()
        val kotlinMatches = fresh.map { p ->
            val old = keys(p).asSequence()
                .filterNotNull()
                .mapNotNull { byKey[it] }
                .firstOrNull { it.id !in kotlinTaken }
            if (old != null) kotlinTaken += old.id
            old
        }
        // Rust-first (3.4.56, op m15_reused_identities): tier keys
        // are link payload, then name|address|port, then name.
        // The payload is a secret and never crosses; name, address
        // and payload each ride as an equality token, so Rust key
        // equality is exactly Kotlin key equality. Null brain,
        // wire-breaking ids, malformed wire, or matches
        // disagreeing with Kotlin fall back to Kotlin.
        val wireSafe = (fresh + previous).all { profile ->
            profile.id.isNotEmpty() &&
                profile.id.none { it == '\t' || it == '\n' || it == '\r' || it == ',' }
        } && taken.none { id -> id.any { it == '\t' || it == '\n' || it == '\r' || it == ',' } }
        val rustMatches = if (!wireSafe) {
            null
        } else {
            val nameTokens = HashMap<String, String>()
            val addressTokens = HashMap<String, String>()
            val payloadTokens = HashMap<String, String>()
            fun record(kind: String, profile: VpnProfile): String {
                val payload = profile.rawPayload()
                val name = nameTokens.getOrPut(profile.name) { "n${nameTokens.size}" }
                val address = addressTokens.getOrPut(profile.address) { "a${addressTokens.size}" }
                val payloadField = if (payload == null) {
                    "0\t"
                } else {
                    "1\t" + payloadTokens.getOrPut(payload) { "p${payloadTokens.size}" }
                }
                return "$kind=${profile.id}\t$name\t$address\t${profile.port}\t$payloadField"
            }
            val input = buildString {
                previous.forEach { append(record("previous", it)).append('\n') }
                fresh.forEach { append(record("fresh", it)).append('\n') }
                append("takenIds=").append(taken.joinToString(","))
            }
            rustBrainCall("m15_reused_identities", input)?.let { out ->
                val lines = if (out.isEmpty()) emptyList() else out.split('\n')
                if (lines.size != fresh.size) return@let null
                val byId = previous.associateBy { it.id }
                val matches = ArrayList<VpnProfile?>(fresh.size)
                for ((index, line) in lines.withIndex()) {
                    val fields = line.removePrefix("match=")
                        .takeIf { it != line }?.split('\t')
                    if (fields?.size != 2 || fields[0] != fresh[index].id) return@let null
                    val old = if (fields[1].isEmpty()) null else byId[fields[1]]
                    if (fields[1].isNotEmpty() && old == null) return@let null
                    matches += old
                }
                matches.takeIf { it == kotlinMatches }
            }
        }
        val matches = rustMatches ?: kotlinMatches
        return fresh.mapIndexed { index, p ->
            val old = matches[index] ?: return@mapIndexed p
            taken += old.id
            p.copy(
                id = old.id,
                addedAt = old.addedAt,
                lastPingMs = p.lastPingMs ?: old.lastPingMs,
                countryCode = p.countryCode ?: old.countryCode,
                bytesDown = old.bytesDown,
                bytesUp = old.bytesUp,
            )
        }
    }

    private fun commitStaged(subscriptionId: String, staging: String, previous: List<VpnProfile>) {
        _profiles.update { list ->
            val fresh = list.filter { it.subscriptionId == staging }.map { it.copy(subscriptionId = subscriptionId) }
            val placed = reusedIdentities(fresh, previous, mutableSetOf())
            val anchor = list.indexOfFirst { it.subscriptionId == subscriptionId }
            val rest = list.filterNot { it.subscriptionId == subscriptionId || it.subscriptionId == staging }
            val kotlinAt = if (anchor < 0) {
                rest.size
            } else {
                list.subList(0, anchor).count { it.subscriptionId != staging }
            }
            // Rust-first (3.4.56, op m15_commit_staged): ids and
            // subscription ids only. Staged profiles replace the
            // old feed members at the first old member's position
            // (or append). The plan order is checked against the
            // pre-reuse fresh ids, since reusedIdentities may
            // restore old ids onto placed profiles. Null brain,
            // wire-breaking ids, malformed wire, or a plan
            // disagreeing with Kotlin falls back to Kotlin.
            val wireSafe = list.all { profile ->
                profile.id.isNotEmpty() &&
                    (profile.id + profile.subscriptionId).none {
                        it == '\t' || it == '\n' || it == '\r'
                    } &&
                    profile.id.trim() == profile.id &&
                    profile.subscriptionId.trim() == profile.subscriptionId
            } && subscriptionId.trim() == subscriptionId && staging.trim() == staging
            val rustAt = if (!wireSafe) {
                null
            } else {
                val input = buildString {
                    append("subscriptionId=").append(subscriptionId)
                    append("\nstagingId=").append(staging)
                    list.forEach { profile ->
                        append("\nprofile=").append(profile.id)
                            .append('\t').append(profile.subscriptionId)
                    }
                }
                rustBrainCall("m15_commit_staged", input)?.let { out ->
                    val lines = out.split('\n')
                    val at = lines.firstOrNull()
                        ?.takeIf { it.startsWith("at=") }
                        ?.substringAfter('=')?.toIntOrNull()
                    val placedCount = lines.getOrNull(1)
                        ?.takeIf { it.startsWith("placed=") }
                        ?.substringAfter('=')?.toIntOrNull()
                    val orderIds = lines.drop(2).map { line ->
                        line.takeIf { it.startsWith("id=") }?.substring(3)
                            ?: return@let null
                    }
                    val kotlinOrderIds = rest.subList(0, kotlinAt).map { it.id } +
                        fresh.map { it.id } +
                        rest.subList(kotlinAt, rest.size).map { it.id }
                    if (at == kotlinAt && placedCount == fresh.size &&
                        orderIds == kotlinOrderIds
                    ) {
                        at
                    } else {
                        null
                    }
                }
            }
            val at = rustAt ?: kotlinAt
            rest.subList(0, at) + placed + rest.subList(at, rest.size)
        }
        persistProfiles()
    }

    private fun reuseIdentities(subscriptionId: String, previous: List<VpnProfile>) {
        if (previous.isEmpty()) return
        val previousIds = previous.mapTo(HashSet()) { it.id }
        _profiles.update { list ->
            val fresh = list.filter { it.subscriptionId == subscriptionId && it.id !in previousIds }
            if (fresh.isEmpty()) return@update list
            val taken = list.mapNotNullTo(HashSet()) { p -> p.id.takeIf { it in previousIds } }
            val swapped = fresh.zip(reusedIdentities(fresh, previous, taken)).associate { (a, b) -> a.id to b }
            list.map { swapped[it.id] ?: it }
        }
        persistProfiles()
    }

    fun removeSubscription(id: String, alsoRemoveServers: Boolean = true) {
        _subscriptions.update { it.filterNot { it.id == id } }
        persistSubscriptions()
        // The sealed Geph account secret belongs to the subscription.
        store.remove(gephSecretKey(id))
        if (alsoRemoveServers) removeAll { it.subscriptionId == id }
    }

    fun moveSubscription(fromId: String, toId: String) {
        val list = _subscriptions.value.toMutableList()
        val from = list.indexOfFirst { it.id == fromId }
        val to = list.indexOfFirst { it.id == toId }
        if (from < 0 || to < 0 || from == to) return
        list.add(to, list.removeAt(from))
        _subscriptions.value = list
        persistSubscriptions()
    }

    fun setSubscriptionEnabled(id: String, enabled: Boolean) {
        _subscriptions.value = _subscriptions.value.map {
            if (it.id == id) it.copy(enabled = enabled) else it
        }
        persistSubscriptions()
    }

    suspend fun updateSubscription(id: String): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            val found = _subscriptions.value.firstOrNull { it.id == id }
            val foundIsGeph = found?.isGeph ?: false
            val kotlinAction = when {
                found == null -> "error_unknown_subscription"
                foundIsGeph -> "geph_reinstall"
                found.url.isBlank() -> "noop_zero"
                !found.url.startsWith("https://", ignoreCase = true) -> "error_https_required"
                else -> "fetch"
            }
            // Rust-first (3.4.54, op m15_subscription_update_precheck):
            // unknown/Geph/blank/non-https/fetch decision only; the
            // fetch itself stays Kotlin. Null brain, a wire-breaking
            // url, or an action disagreeing with Kotlin falls back
            // to the Kotlin action. The url is never logged.
            val action = if (found?.url?.any { it == '\n' || it == '\r' } == true) {
                kotlinAction
            } else {
                rustBrainCall(
                    "m15_subscription_update_precheck",
                    "exists=${if (found != null) 1 else 0}\n" +
                        "isGeph=${if (foundIsGeph) 1 else 0}\n" +
                        "url=${found?.url.orEmpty()}",
                )?.let { brainKv(it)["action"] }
                    ?.takeIf { it == kotlinAction }
                    ?: kotlinAction
            }
            val sub = found ?: throw IllegalArgumentException("unknown subscription")

            if (action == "geph_reinstall") {
                // No server list to re-fetch: the core fetches exits
                // itself. Refresh just proves the sealed secret is
                // still there and reinstalls the pin. The placeholder
                // url is never fetched.
                val profile = _profiles.value.firstOrNull { it.subscriptionId == sub.id }
                val settings = profile?.gephSettings() ?: GephProfile()
                return@runCatching installGephSubscription(settings, existingSubId = sub.id).serverCount
            }
            if (action == "noop_zero") return@runCatching 0
            // SECURITY FIX: legacy plain-http subscriptions fail closed.
            require(action == "fetch") { "subscription URL must use https" }
            val primaryUa = resolveUa(sub.userAgent)
            val response = runCatching { fetch(sub.url, primaryUa) }
                .getOrElse { throw SubscriptionUnreachableException(it) }
            val body = response.body
            var meta = SubscriptionHeaders.parse(response.headers)

            val previous = _profiles.value.filter { it.subscriptionId == id }

            val previousActive = _activeId.value

            val staging = STAGING + id
            val first = importText(body, subscriptionId = staging)
            var added = first.getOrElse { 0 }
            var answeredUa = primaryUa
            if (added == 0) {
                val kotlinFallbackUas = (
                    listOf(if (primaryUa.startsWith(V2RAYNG_UA_PREFIX)) ALT_UA else DEFAULT_UA) + SING_BOX_UAS
                ).filter { it != primaryUa }
                // Rust-first (3.4.54, op m15_subscription_fallback_uas):
                // alt/default swap, then both sing-box UAs, primary
                // excluded. Null brain, a wire-breaking primary UA,
                // or a ladder outside the known UA set / disagreeing
                // with Kotlin falls back to the Kotlin ladder. (The
                // addMissingProtocols flag describes the primary UA;
                // the later decision stays on the answering UA.)
                val fallbackUas = if (primaryUa.any { it == '\n' || it == '\r' }) {
                    kotlinFallbackUas
                } else {
                    rustBrainCall(
                        "m15_subscription_fallback_uas",
                        "primaryUa=$primaryUa\ndefaultUa=$DEFAULT_UA\naltUa=$ALT_UA",
                    )?.let { out ->
                        val fields = brainKv(out)
                        val count = fields["count"]?.toIntOrNull()
                        val uas = count?.let { n -> (0 until n).map { fields["ua$it"] } }
                        val knownUas = setOf(ALT_UA, DEFAULT_UA, SING_BOX_UA, SING_BOX_UA_VERSIONED)
                        val expectedFlag =
                            if (primaryUa.startsWith(V2RAYNG_UA_PREFIX)) "1" else "0"
                        uas?.filterNotNull()?.takeIf {
                            it.size == count && it == kotlinFallbackUas &&
                                it.all { ua -> ua in knownUas && ua != primaryUa } &&
                                fields["addMissingProtocols"] == expectedFlag
                        }
                    } ?: kotlinFallbackUas
                }
                val seenBodies = mutableSetOf(body)
                for (fallbackUa in fallbackUas) {
                    val retry = runCatching { fetch(sub.url, fallbackUa) }.getOrNull() ?: continue
                    if (!seenBodies.add(retry.body)) continue
                    added = importText(retry.body, subscriptionId = staging).getOrElse { 0 }
                    if (added > 0) {
                        answeredUa = fallbackUa
                        if (!SubscriptionHeaders.parse(retry.headers).isEmpty) {
                            meta = SubscriptionHeaders.parse(retry.headers)
                        }
                        break
                    }
                }
            }

            if (added == 0) {
                _profiles.update { list -> list.filterNot { it.subscriptionId == staging } }
                persistProfiles()
                throw first.exceptionOrNull() ?: IllegalArgumentException("no supported configs found")
            }

            if (answeredUa.startsWith(V2RAYNG_UA_PREFIX)) {
                added += runCatching { addMissingProtocols(id, staging, sub.url) }.getOrDefault(0)
            }

            commitStaged(id, staging, previous)

            previous.firstOrNull { it.id == previousActive && SingBoxOnlyServers.isPlaceholder(it) }?.let { old ->
                _profiles.value
                    .firstOrNull { it.subscriptionId == id && it.name == old.name && SingBoxOnlyServers.isPlaceholder(it) }
                    ?.let { setActive(it.id) }
            }

            added += replaceSingBoxPlaceholders(id, sub.url)
            reuseIdentities(id, previous)
            val activeNow = _activeId.value
            // Rust-first (3.4.56, op m15_active_after_update):
            // ids, existence flags and display names only. The
            // Kotlin decision is no-change, set to an id, or set
            // to null (clear); the Rust setActive field is empty
            // for both no-change and clear, so it is accepted
            // only against the exact Kotlin decision. Null brain,
            // wire-breaking ids/names, malformed wire, or any
            // disagreement falls back to Kotlin.
            val previousActiveExists = previousActive?.let { profile(it) } != null
            val activeNowExists = activeNow?.let { profile(it) } != null
            val previousActiveName = previous.firstOrNull { it.id == previousActive }?.name
            val freshAfterUpdate = _profiles.value.filter { it.subscriptionId == id }
            val kotlinSetActive: Pair<Boolean, String?> = when {
                previousActive == null -> false to null
                previousActiveExists ->
                    if (activeNow != previousActive) true to previousActive else false to null
                activeNow != null && activeNow != previousActive && activeNowExists ->
                    false to null
                else -> true to (freshAfterUpdate.firstOrNull { it.name == previousActiveName }
                    ?: freshAfterUpdate.firstOrNull()
                    ?: _profiles.value.firstOrNull())?.id
            }
            val wireSafe = (listOf(previousActive.orEmpty(), activeNow.orEmpty()) +
                freshAfterUpdate.flatMap { listOf(it.id, it.name) } +
                listOf(previousActiveName.orEmpty(), _profiles.value.firstOrNull()?.id.orEmpty()))
                .none { value -> value.any { it == '\t' || it == '\n' || it == '\r' } } &&
                previousActiveName?.trim() == previousActiveName
            val rustSetActive = if (!wireSafe) {
                null
            } else {
                val input = buildString {
                    append("previousActive=").append(previousActive.orEmpty())
                    append("\nactiveNow=").append(activeNow.orEmpty())
                    append("\npreviousActiveExists=").append(if (previousActiveExists) 1 else 0)
                    append("\nactiveNowExists=").append(if (activeNowExists) 1 else 0)
                    append("\npreviousActiveName=").append(previousActiveName.orEmpty())
                    append("\nfirstProfileId=").append(_profiles.value.firstOrNull()?.id.orEmpty())
                    freshAfterUpdate.forEach { profile ->
                        append("\nfresh=").append(profile.id).append('\t').append(profile.name)
                    }
                }
                rustBrainCall("m15_active_after_update", input)?.let { out ->
                    val fields = brainKv(out)
                    if (out.split('\n').size != fields.size ||
                        fields.keys != setOf("setActive")
                    ) {
                        null
                    } else {
                        fields.getValue("setActive")
                            .takeIf { it == kotlinSetActive.second.orEmpty() }
                    }
                }
            }
            if (kotlinSetActive.first) {
                setActive(rustSetActive?.takeIf { it.isNotEmpty() } ?: kotlinSetActive.second)
            }
            _subscriptions.value = _subscriptions.value.map {
                if (it.id == id) {
                    it.withMeta(meta).copy(lastUpdated = currentTimeMillis(), serverCount = added)
                } else {
                    it
                }
            }
            persistSubscriptions()
            added
        }
    }

    private fun addMissingProtocols(subscriptionId: String, staging: String, url: String): Int {
        val staged = _profiles.value.filter { it.subscriptionId == staging }
        if (staged.isEmpty() || staged.any { SingBoxOnlyServers.isPlaceholder(it) }) return 0
        val families = staged.mapNotNullTo(HashSet()) { SingBoxOnlyServers.familyOf(it) }
        if (families.isEmpty()) return 0
        val body = fetchSingBox(url, quick = true) ?: return 0
        val extra = STAGING + EXTRA + subscriptionId
        val savedDuplicates = lastImportDuplicates
        return try {
            if (importText(body, subscriptionId = extra).getOrElse { 0 } <= 0) return 0
            val endpoints = staged.mapTo(HashSet()) { "${it.address.lowercase()}:${it.port}" }
            val keep = _profiles.value.filter { candidate ->
                candidate.subscriptionId == extra &&
                    !SingBoxOnlyServers.isPlaceholder(candidate) &&
                    SingBoxOnlyServers.familyOf(candidate)?.let { it !in families } == true &&
                    "${candidate.address.lowercase()}:${candidate.port}" !in endpoints
            }.mapTo(HashSet()) { it.id }
            if (keep.isEmpty()) return 0
            _profiles.update { list ->
                list.mapNotNull { profile ->
                    when {
                        profile.subscriptionId != extra -> profile
                        profile.id in keep -> profile.copy(subscriptionId = staging)
                        else -> null
                    }
                }
            }
            keep.size
        } finally {
            lastImportDuplicates = savedDuplicates
            _profiles.update { list -> list.filterNot { it.subscriptionId == extra } }
            persistProfiles()
        }
    }

    private fun replaceSingBoxPlaceholders(subscriptionId: String, url: String): Int {
        val imported = _profiles.value.filter { it.subscriptionId == subscriptionId }
        val placeholders = imported.filter { SingBoxOnlyServers.isPlaceholder(it) }
        if (placeholders.isEmpty()) return 0
        val body = fetchSingBox(url) ?: return 0
        if (SingBoxJson.shapeOf(body) == SingBoxJson.Shape.None) return 0
        val missing = SingBoxOnlyServers.missing(imported, SingBoxJson.servers(body))
        if (missing.isEmpty()) return 0
        val now = currentTimeMillis()
        val fresh = missing.map {
            VpnProfile.fromSingBox(server = it, id = newId(), addedAt = now, subscriptionId = subscriptionId)
        }
        val activeIndex = placeholders.indexOfFirst { it.id == _activeId.value }
        _profiles.value = SingBoxOnlyServers.splice(_profiles.value, placeholders, fresh)
        persistProfiles()
        if (activeIndex >= 0) {
            setActive(fresh.getOrNull(activeIndex)?.takeIf { fresh.size == placeholders.size }?.id ?: fresh.first().id)
        }
        return fresh.size - placeholders.size
    }

    private fun Subscription.withMeta(meta: SubscriptionMeta): Subscription {
        val unnamed = name.isBlank() || name == maskedSubscriptionHost(url) || name == url.take(40)
        // Rust-first (3.4.55, op m15_subscription_with_meta): the
        // header title renames only an unnamed feed; usage fields
        // overwrite wholesale. The subscription url is a secret
        // and never crosses the wire: unnamed rides as a blank
        // name with an empty url, and the support/web urls ride
        // as presence markers (the values stay Kotlin-side).
        // Null brain, wire-breaking fields, or a reply
        // disagreeing with the Kotlin rules falls back to the
        // Kotlin copy below.
        val wireFields = listOf(name, meta.title.orEmpty())
        if (wireFields.none { v -> v.any { it == '\n' || it == '\r' } }) {
            val input = buildString {
                append("name=").append(if (unnamed) "" else name)
                append("\nurl=")
                append("\ntitle=").append(meta.title.orEmpty())
                append("\nupload=").append(meta.upload?.toString().orEmpty())
                append("\ndownload=").append(meta.download?.toString().orEmpty())
                append("\ntotal=").append(meta.total?.toString().orEmpty())
                append("\nexpireAt=").append(meta.expireAt?.toString().orEmpty())
                append("\nupdateIntervalHours=").append(meta.updateIntervalHours?.toString().orEmpty())
                append("\nsupportUrl=").append(if (meta.supportUrl != null) "support" else "")
                append("\nwebPageUrl=").append(if (meta.webPageUrl != null) "web" else "")
            }
            val reply = rustBrainCall("m15_subscription_with_meta", input)?.let { brainKv(it) }
            val expectedName = when {
                unnamed && meta.title != null -> meta.title
                unnamed -> ""
                else -> name
            }
            if (reply != null &&
                reply["name"] == expectedName &&
                reply["upload"] == meta.upload?.toString().orEmpty() &&
                reply["download"] == meta.download?.toString().orEmpty() &&
                reply["total"] == meta.total?.toString().orEmpty() &&
                reply["expireAt"] == meta.expireAt?.toString().orEmpty() &&
                reply["title"] == meta.title.orEmpty() &&
                reply["updateIntervalHours"] == meta.updateIntervalHours?.toString().orEmpty() &&
                reply["supportUrl"] == (if (meta.supportUrl != null) "support" else "") &&
                reply["webPageUrl"] == (if (meta.webPageUrl != null) "web" else "")
            ) {
                return copy(
                    name = if (unnamed && meta.title != null) reply.getValue("name") else name,
                    upload = meta.upload,
                    download = meta.download,
                    total = meta.total,
                    expireAt = meta.expireAt,
                    title = meta.title,
                    updateIntervalHours = meta.updateIntervalHours,
                    supportUrl = meta.supportUrl,
                    webPageUrl = meta.webPageUrl,
                )
            }
        }
        return copy(
            name = if (unnamed && meta.title != null) meta.title else name,
            upload = meta.upload,
            download = meta.download,
            total = meta.total,
            expireAt = meta.expireAt,
            title = meta.title,
            updateIntervalHours = meta.updateIntervalHours,
            supportUrl = meta.supportUrl,
            webPageUrl = meta.webPageUrl,
        )
    }

    fun dueSubscriptions(globalIntervalHours: Int, nowMs: Long = currentTimeMillis()): List<Subscription> =
        _subscriptions.value.filter { !it.isGeph && SubscriptionSchedule.isDue(it, globalIntervalHours, nowMs) }

    suspend fun updateDueSubscriptions(globalIntervalHours: Int): Int {
        var ok = 0
        dueSubscriptions(globalIntervalHours).forEach { sub ->
            if (updateSubscription(sub.id).isSuccess) ok++
        }
        return ok
    }

    suspend fun updateAllSubscriptions(): Int {
        var total = 0
        val subs = _subscriptions.value
        val kotlinCandidates = subs.filter { it.enabled && !it.isGeph }
        // Rust-first (3.4.54, op m15_subscription_update_all):
        // enabled and not Geph. Null brain, wire-breaking ids/kinds,
        // or returned ids that are not exactly those candidates
        // falls back to the Kotlin filter.
        val candidates = if (subs.any { sub ->
                (sub.id + sub.kind).any { it == '\t' || it == '\n' || it == '\r' }
            }
        ) {
            kotlinCandidates
        } else {
            val input = subs.joinToString("\n") { sub ->
                "sub=${sub.id}\t${if (sub.enabled) 1 else 0}\t${sub.kind}"
            }
            rustBrainCall("m15_subscription_update_all", input)?.let { out ->
                val lines = out.lineSequence().toList()
                val count = lines.firstOrNull()
                    ?.takeIf { it.startsWith("count=") }
                    ?.substringAfter('=')?.toIntOrNull()
                val ids = lines.drop(1)
                    .filter { it.startsWith("id=") }
                    .map { it.substring(3) }
                if (count == ids.size && ids == kotlinCandidates.map { it.id }) {
                    ids.mapNotNull { id -> subs.firstOrNull { it.id == id } }
                } else {
                    null
                }
            } ?: kotlinCandidates
        }
        candidates.forEach { sub ->
            updateSubscription(sub.id).onSuccess { total += it }
        }
        return total
    }

    private fun maskedSubscriptionHost(url: String): String {
        val host = url.substringAfter("://", "").substringBefore('/').substringBefore('?')
            .substringAfter('@').substringBefore(':').trim()
        return if (host.isBlank()) "Subscription" else host
    }

    private fun fetch(url: String, userAgent: String? = null, quick: Boolean = false): HttpTextResponse {
        require(url.startsWith("https://", ignoreCase = true)) { "subscription URL must use https" }
        val ua = resolveUa(userAgent)
        val connectMs = if (quick) 8_000 else 15_000
        val readMs = if (quick) 12_000 else 20_000
        val tunnelPort = dev.cluvex.zedsecure.core.VpnManager.activeSocksPort?.takeIf {
            it > 0 && dev.cluvex.zedsecure.core.VpnManager.status.value.state ==
                dev.cluvex.zedsecure.domain.model.ConnectionState.Connected
        } ?: throw IllegalStateException("subscription update needs an active tunnel")
        return try {
            httpGetResponse(url, userAgent = ua, socksPort = tunnelPort, connectTimeoutMs = connectMs, readTimeoutMs = readMs)
        } catch (e: Exception) {
            // The URL is a secret: never surface path/query/userinfo.
            throw IllegalStateException("subscription fetch failed for ${maskedSubscriptionHost(url)}", e)
        }
    }

    private fun fetchSingBox(url: String, quick: Boolean = false): String? {
        var firstAnswer: String? = null
        for (ua in SING_BOX_UAS) {
            val body = runCatching { fetch(url, ua, quick).body }.getOrNull() ?: break
            if (SingBoxJson.shapeOf(body) != SingBoxJson.Shape.None) return body
            if (firstAnswer == null) firstAnswer = body
        }
        return firstAnswer
    }

    // Rust-first (3.4.36, op m15_resolve_user_agent); null brain
    // falls back to the default UA only, never a custom one.
    private fun resolveUa(userAgent: String?): String =
        rustBrainField(
            "m15_resolve_user_agent",
            "userAgent=${userAgent?.trim() ?: ""}\ndefaultUa=$DEFAULT_UA",
            "userAgent",
        )?.takeIf { it.isNotBlank() } ?: DEFAULT_UA

    fun createLockedZsx(request: ZsxSealRequest): ByteArray = ZsxCrypto.seal(request)

    fun lockedRequests(chosen: List<VpnProfile>, form: ZsxSealRequest, combine: Boolean): List<Pair<ZsxSealRequest, String>> {
        val members = if (combine) autoMembersOf(chosen) else emptyList()
        val group = if (members.size > 1) {
            runCatching { XrayJsonBuilder.buildAutoSelect(members, AutoSelectTuning()).json }.getOrNull()
        } else {
            null
        }
        if (group != null) {
            val name = form.nameEn.ifBlank { chosen.first().name }
            return listOf(form.copy(configPayload = group, nameEn = name, nameFa = name) to name)
        }
        return chosen.mapIndexedNotNull { index, profile ->
            val payload = profile.rawPayload() ?: return@mapIndexedNotNull null
            val base = form.nameEn.ifBlank { profile.name }
            val name = if (chosen.size > 1) "$base ${index + 1}" else base
            val fileName = if (chosen.size > 1) "${index + 1}_$base" else base
            form.copy(configPayload = payload, nameEn = name, nameFa = name) to fileName
        }
    }

    fun peekLocked(bytes: ByteArray): ZsxMetadata = ZsxCrypto.peek(bytes)

    fun importLocked(bytes: ByteArray, password: String?): Result<VpnProfile> = runCatching {
        val meta = ZsxCrypto.peek(bytes)
        if (meta.isExpired) throw ZsxExpiredException()
        val payload = ZsxCrypto.open(bytes, password)
        val resealed = ZsxCrypto.seal(
            ZsxSealRequest(
                configPayload = payload,
                nameEn = meta.nameEn,
                nameFa = meta.nameFa,
                note = meta.note,
                expiresAt = meta.expiresAt,
                password = null,
            ),
        )
        val name = meta.nameEn.ifBlank { meta.nameFa }.ifBlank { "Locked config" }
        val profile = VpnProfile(
            id = newId(),
            name = name,
            protocol = "LOCKED",
            address = "•••",
            port = 0,
            transportLabel = "Locked · .zsx",
            source = ProfileSource.Sealed(Base64.encode(resealed)),
            addedAt = currentTimeMillis(),
            isLocked = true,
            note = meta.note.takeIf { it.isNotBlank() },
        )
        when (VpnProfile.sourceOfPayload(payload) ?: throw ConfigParseException("This locked config holds a format ZedSecure cannot run")) {
            is ProfileSource.Link, is ProfileSource.RawJson, is ProfileSource.SingBox -> profile.toXrayConfigJson()
            else -> Unit
        }
        _profiles.value = _profiles.value + profile
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        profile
    }

    private fun persistProfiles() {
        profileWrites.trySend(_profiles.value)
    }

    private fun persistSubscriptions() {
        subscriptionWrites.trySend(_subscriptions.value)
    }

    // Rust-first (3.4.56, op m15_corrupt_store): kind and decode
    // flag only, never the stored payload (secrets). A corrupt
    // store keeps its raw payload under the *_unread key and is
    // salvaged per-entry (profiles) or emptied after preserving
    // (subscriptions), never overwritten with empty. Null brain,
    // malformed wire, or a decision disagreeing with Kotlin
    // falls back to Kotlin.
    private fun corruptStoreDecision(kind: String, decodeOk: Boolean): Pair<String, String> {
        val kotlin = when {
            decodeOk -> "" to "use_decoded"
            kind == "subscriptions" -> KEY_SUBS_UNREAD to "empty_after_preserve"
            else -> KEY_PROFILES_UNREAD to "salvage_entries"
        }
        val out = rustBrainCall(
            "m15_corrupt_store",
            "kind=$kind\ndecodeOk=${if (decodeOk) 1 else 0}",
        ) ?: return kotlin
        val fields = brainKv(out)
        if (out.split('\n').size != fields.size ||
            fields.keys != setOf("preserveRawKey", "action")
        ) {
            return kotlin
        }
        val rust = fields.getValue("preserveRawKey") to fields.getValue("action")
        return if (rust == kotlin) rust else kotlin
    }

    private fun loadProfiles(): List<VpnProfile> {
        val raw = store.getString(KEY_PROFILES) ?: return emptyList()
        val decodedResult = runCatching { json.decodeFromString<List<VpnProfile>>(raw) }
        val corrupt = corruptStoreDecision("profiles", decodedResult.isSuccess)
        val decoded = if (corrupt.second == "salvage_entries") {
            salvage(raw, decodedResult.exceptionOrNull() ?: IllegalStateException("unreadable"), corrupt.first)
        } else {
            decodedResult.getOrThrow()
        }
        rustProfileLoadMigration(decoded)?.let {
            return relabelCrossChains(repairOpenVpnType(it))
        }
        val loaded = decoded.filterNot { it.subscriptionId.startsWith(STAGING) }
        return relabelCrossChains(renameAetherDefaults(migrateAetherEmptyExit(migrateAetherTlsVerify(migrateAetherSafety(repairOpenVpnType(loaded))))))
    }

    // Rust-first (3.4.55, op m15_profile_load_migration); endpoint,
    // team and US state cross as blank flags only and no token or
    // secret crosses. Every field is checked against the Kotlin
    // migration result: null/malformed wire, wire-breaking names,
    // or any disagreement (including the exit country, ECH and
    // TLS verify) falls back to the whole Kotlin chain, and the
    // one-time store flags are set only after all profiles pass.
    private fun rustProfileLoadMigration(profiles: List<VpnProfile>): List<VpnProfile>? {
        if (profiles.isEmpty()) return null
        val safetyDone = store.getBoolean(KEY_AETHER_SAFETY_V1, false)
        val tlsDone = store.getBoolean(KEY_AETHER_TLS_VERIFY_V2, false)
        val emptyExitDone = store.getBoolean(KEY_AETHER_EMPTY_EXIT_V1, false)
        val expectedFlags = listOfNotNull(
            if (!safetyDone) KEY_AETHER_SAFETY_V1 else null,
            if (!tlsDone) KEY_AETHER_TLS_VERIFY_V2 else null,
            if (!emptyExitDone) KEY_AETHER_EMPTY_EXIT_V1 else null,
        ).joinToString(",")
        fun flag(value: Boolean) = if (value) 1 else 0
        val migrated = ArrayList<VpnProfile>()
        for (profile in profiles) {
            val aether = (profile.source as? ProfileSource.Aether)?.settings
            val isCrossChain = profile.crossChainSettings() != null
            val wireValues = listOf(
                profile.name, profile.subscriptionId,
                aether?.logLevel.orEmpty(), aether?.exitCountry.orEmpty(),
            )
            if (wireValues.any { value -> value.any { it == '\n' || it == '\r' } }) return null
            val out = rustBrainCall(
                "m15_profile_load_migration",
                "aetherSafetyDone=${flag(safetyDone)}\n" +
                    "aetherTlsDone=${flag(tlsDone)}\n" +
                    "aetherEmptyExitDone=${flag(emptyExitDone)}\n" +
                    "isAether=${flag(aether != null)}\n" +
                    "name=${profile.name}\n" +
                    "isCrossChain=${flag(isCrossChain)}\n" +
                    "ech=${flag(aether?.ech ?: false)}\n" +
                    "logLevel=${aether?.logLevel.orEmpty()}\n" +
                    "tlsVerify=${flag(aether?.tlsVerify ?: false)}\n" +
                    "exitCountry=${aether?.exitCountry.orEmpty()}\n" +
                    "endpointBlank=${flag(aether?.endpoint?.isBlank() ?: true)}\n" +
                    "teamBlank=${flag(aether?.team?.isBlank() ?: true)}\n" +
                    "usStateBlank=${flag(aether?.usState?.isBlank() ?: true)}\n" +
                    "subscriptionId=${profile.subscriptionId}",
            ) ?: return null
            val fields = brainKv(out)
            if (out.split('\n').size != fields.size || fields.keys != setOf(
                    "dropStaging", "name", "ech", "logLevel",
                    "tlsVerify", "exitCountry", "setStoreFlags",
                )
            ) return null
            val renamed = when {
                aether != null && profile.name == "WARP \u00b7 Aether" -> "Aether"
                isCrossChain && profile.name.startsWith("WARP \u00b7 Aether via ") ->
                    "Aether via " + profile.name.removePrefix("WARP \u00b7 Aether via ")
                isCrossChain && profile.name.endsWith(" via WARP \u00b7 Aether") ->
                    profile.name.removeSuffix(" via WARP \u00b7 Aether") + " via Aether"
                else -> profile.name
            }
            val safetyApplies = !safetyDone && aether != null
            val tlsApplies = !tlsDone && aether != null
            val exitApplies = !emptyExitDone && aether != null &&
                dev.cluvex.zedsecure.domain.config.AetherProfile
                    .isEmptyConfigWithDefaultExit(aether)
            val expected = mapOf(
                "dropStaging" to if (profile.subscriptionId.startsWith(STAGING)) "1" else "0",
                "name" to renamed,
                "ech" to if (safetyApplies) "0" else flag(aether?.ech ?: false).toString(),
                "logLevel" to if (safetyApplies && aether?.logLevel == "info") {
                    "warn"
                } else {
                    aether?.logLevel.orEmpty()
                },
                "tlsVerify" to if (tlsApplies) "1" else flag(aether?.tlsVerify ?: false).toString(),
                "exitCountry" to if (exitApplies) "" else aether?.exitCountry.orEmpty(),
                "setStoreFlags" to expectedFlags,
            )
            if (fields != expected) return null
            if (fields.getValue("dropStaging") == "1") continue
            migrated += if (aether == null) {
                profile.copy(name = fields.getValue("name"))
            } else {
                profile.copy(
                    name = fields.getValue("name"),
                    source = ProfileSource.Aether(
                        aether.copy(
                            ech = fields.getValue("ech") == "1",
                            logLevel = fields.getValue("logLevel"),
                            tlsVerify = fields.getValue("tlsVerify") == "1",
                            exitCountry = fields.getValue("exitCountry"),
                        ),
                    ),
                )
            }
        }
        if (!safetyDone) store.putBoolean(KEY_AETHER_SAFETY_V1, true)
        if (!tlsDone) store.putBoolean(KEY_AETHER_TLS_VERIFY_V2, true)
        if (!emptyExitDone) store.putBoolean(KEY_AETHER_EMPTY_EXIT_V1, true)
        return migrated
    }

    /**
     * The Aether profile used to be created with the default name
     * "WARP · Aether"; it is just "Aether" now. Rename saved profiles
     * that still carry the old default (and cross-chain names built
     * from it) so existing installs follow without touching custom
     * names.
     */
    private fun renameAetherDefaults(profiles: List<VpnProfile>): List<VpnProfile> =
        profiles.map { profile ->
            when {
                profile.source is ProfileSource.Aether && profile.name == "WARP · Aether" ->
                    profile.copy(name = "Aether")
                profile.crossChainSettings() != null && profile.name.startsWith("WARP · Aether via ") ->
                    profile.copy(name = "Aether via " + profile.name.removePrefix("WARP · Aether via "))
                profile.crossChainSettings() != null && profile.name.endsWith(" via WARP · Aether") ->
                    profile.copy(name = profile.name.removeSuffix(" via WARP · Aether") + " via Aether")
                else -> profile
            }
        }

    /**
     * One-time: the Aether ECH switch used to be dead (never sent to
     * the core) with a stored default of true, and the log level
     * defaulted to info. Now that ECH is wired and fail-closed in the
     * core, saved profiles keep the behaviour they actually had
     * (ECH off, quieter log) until the user opts in from the sheet.
     */
    private fun migrateAetherSafety(profiles: List<VpnProfile>): List<VpnProfile> {
        if (store.getBoolean(KEY_AETHER_SAFETY_V1, false)) return profiles
        store.putBoolean(KEY_AETHER_SAFETY_V1, true)
        return profiles.map { profile ->
            val aether = (profile.source as? ProfileSource.Aether)?.settings ?: return@map profile
            val fixed = aether.copy(
                ech = false,
                logLevel = if (aether.logLevel == "info") "warn" else aether.logLevel,
            )
            if (fixed == aether) profile else profile.copy(source = ProfileSource.Aether(fixed))
        }
    }

    /**
     * One-time: TLS pinning is no longer optional. A profile saved
     * with tlsVerify=false (the old sheet toggle) is forced back on;
     * the Rust env builder and the Kotlin fallback also ignore the
     * stored value, so this is belt and braces, not the only guard.
     */
    private fun migrateAetherTlsVerify(profiles: List<VpnProfile>): List<VpnProfile> {
        if (store.getBoolean(KEY_AETHER_TLS_VERIFY_V2, false)) return profiles
        store.putBoolean(KEY_AETHER_TLS_VERIFY_V2, true)
        return profiles.map { profile ->
            val aether = (profile.source as? ProfileSource.Aether)?.settings ?: return@map profile
            if (aether.tlsVerify) profile
            else profile.copy(source = ProfileSource.Aether(aether.copy(tlsVerify = true)))
        }
    }

    /**
     * One-time (3.4.11): between 3.4.2 and 3.4.10 a new empty Aether
     * profile silently defaulted to the "!IR" exit lock. That forced
     * a Psiphon handshake helper and the core then rejected the
     * direct Iranian exit, so the plain config that used to connect
     * no longer did. Empty configs carrying only that default lock
     * go back to no lock (direct Aether, as before); an explicit
     * "!IR" chosen after this migration is kept, and country locks
     * other than "!IR" are never touched.
     */
    private fun migrateAetherEmptyExit(profiles: List<VpnProfile>): List<VpnProfile> {
        if (store.getBoolean(KEY_AETHER_EMPTY_EXIT_V1, false)) return profiles
        store.putBoolean(KEY_AETHER_EMPTY_EXIT_V1, true)
        return profiles.map { profile ->
            val aether = (profile.source as? ProfileSource.Aether)?.settings ?: return@map profile
            if (!dev.cluvex.zedsecure.domain.config.AetherProfile.isEmptyConfigWithDefaultExit(aether)) profile
            else profile.copy(
                source = ProfileSource.Aether(
                    aether.copy(exitCountry = dev.cluvex.zedsecure.domain.config.AetherProfile.EXIT_ANY),
                ),
            )
        }
    }

    private fun relabelCrossChains(profiles: List<VpnProfile>): List<VpnProfile> {
        val names = profiles.associate { it.id to it.name }
        return profiles.map { profile ->
            val (innerId, outerId) = profile.crossChainSettings() ?: return@map profile
            profile.copy(transportLabel = VpnProfile.crossChainLabel(names[innerId].orEmpty(), names[outerId].orEmpty()))
        }
    }

    private fun salvage(raw: String, problem: Throwable, preserveRawKey: String): List<VpnProfile> {
        store.putString(preserveRawKey, raw)
        val entries = runCatching { json.parseToJsonElement(raw) as? JsonArray }.getOrNull().orEmpty()
        val kept = entries.mapNotNull { runCatching { json.decodeFromJsonElement(VpnProfile.serializer(), it) }.getOrNull() }
        LogBus.append("E/Servers ${entries.size - kept.size} of ${entries.size} saved servers could not be read: ${problem.message?.lineSequence()?.firstOrNull()}")
        return kept
    }

    private fun repairOpenVpnType(profiles: List<VpnProfile>): List<VpnProfile> {
        var changed = false
        val repaired = profiles.map { profile ->
            val json = when (val source = profile.source) {
                is ProfileSource.SingBox -> source.json
                is ProfileSource.SingBoxConfig -> source.json
                else -> return@map profile
            }
            if (!json.contains("\"openvpn\"")) return@map profile
            val fixed = SingBoxJson.retypeOpenVpn(json) ?: return@map profile
            changed = true
            when (profile.source) {
                is ProfileSource.SingBox -> profile.copy(source = ProfileSource.SingBox(fixed))
                else -> profile.copy(source = ProfileSource.SingBoxConfig(fixed))
            }
        }
        if (changed) {
            store.putString(KEY_PROFILES, json.encodeToString(repaired))
        }
        return repaired
    }

    private fun loadSubscriptions(): List<Subscription> {
        val raw = store.getString(KEY_SUBS) ?: return emptyList()
        val decodedResult = runCatching { json.decodeFromString<List<Subscription>>(raw) }
        val corrupt = corruptStoreDecision("subscriptions", decodedResult.isSuccess)
        if (corrupt.second == "empty_after_preserve") {
            // FIX: keep the raw corrupt payload for recovery instead
            // of letting the next persist overwrite it with empty.
            runCatching { store.putString(corrupt.first, raw) }
            LogBus.append(
                "E/Servers saved subscriptions could not be read: " +
                    (decodedResult.exceptionOrNull()?.javaClass?.simpleName ?: "unknown"),
            )
            return emptyList()
        }
        return decodedResult.getOrThrow()
    }

    companion object {
        private const val PREFS = "zed_configs"
        private const val KEY_PROFILES = "profiles"
        private const val KEY_PROFILES_UNREAD = "profiles_unread"
        private const val KEY_SUBS = "subscriptions"
        private const val KEY_SUBS_UNREAD = "subscriptions_unread"
        private const val KEY_ACTIVE = "active_id"
        private const val KEY_AUTO_PICK = "auto_pick:"
        private const val KEY_AETHER_SAFETY_V1 = "aether_safety_v1"
        private const val KEY_AETHER_TLS_VERIFY_V2 = "aether_tls_verify_v2"
        private const val KEY_AETHER_EMPTY_EXIT_V1 = "aether_empty_exit_v1"
        private const val STAGING = "staging:"

        private const val EXTRA = "extra:"

        val DEFAULT_UA = "v2rayNG/${AppInfo.versionName}"

        val ALT_UA = "ZedSecure/${AppInfo.versionName}"

        const val SING_BOX_UA = "SFA (sing-box 1.14.4; language en_US)"

        const val SING_BOX_UA_VERSIONED = "SFA/1.14.4 (612; sing-box 1.14.4; language en_US)"

        const val LEGACY_SING_BOX_UA = "SFA/1.14.4 (sing-box 1.14.4)"

        val SING_BOX_UAS = listOf(SING_BOX_UA, SING_BOX_UA_VERSIONED)

        const val V2RAYNG_UA_PREFIX = "v2rayNG/"


    }
}
