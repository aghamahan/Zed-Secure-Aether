package dev.cluvex.zedsecure.data.config

import dev.cluvex.zedsecure.domain.config.Subscription
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject

object AppBackup {
    const val FILE_NAME = "zedsecure-backup.json"
    private const val MARK = "zedsecureBackup"
    private const val VERSION = 1

    class Contents(
        val settings: AppSettings?,
        val subscriptions: List<Subscription>,
        val profiles: List<VpnProfile>,
        val activeId: String?,
    )

    @Serializable
    private class Payload(
        @SerialName(MARK) val version: Int = 0,
        val settings: JsonElement? = null,
        val subscriptions: List<Subscription> = emptyList(),
        val profiles: List<VpnProfile> = emptyList(),
        val activeId: String? = null,
    )

    private val json = Json {
        ignoreUnknownKeys = true
        coerceInputValues = true
    }

    private val settingsJson = Json {
        ignoreUnknownKeys = true
        coerceInputValues = true
        encodeDefaults = true
    }

    fun export(
        settings: AppSettings,
        subscriptions: List<Subscription>,
        profiles: List<VpnProfile>,
        activeId: String?,
    ): String = buildString {
        // Rust-first (3.4.55, op final8_auto_backup_schedule):
        // manual full export only (no auto/cloud schedule exists);
        // presence bits only, never a secret value. This layer
        // emits plaintext JSON (the caller encrypts it), so
        // encrypted=0 and the server-keys warning must be set.
        // Null/malformed wire or any field disagreeing with the
        // Kotlin stripping below falls back to that Kotlin body;
        // a validated decision is what authorizes the export.
        val hasGeph = subscriptions.any { it.isGeph } || profiles.any { it.isGeph }
        val hasSocksPassword = settings.socksPassword.isNotEmpty()
        val hasAiKeys = settings.ai.sealedKeys.isNotEmpty()
        val hasTorBridges = settings.torOwnBridges.isNotEmpty()
        fun bit(v: Boolean) = if (v) "1" else "0"
        val rust = rustBrainCall(
            "final8_auto_backup_schedule",
            "trigger=manual_full" +
                "\nbackup_version=$VERSION" +
                "\nhas_geph=${bit(hasGeph)}" +
                "\nhas_socks_password=${bit(hasSocksPassword)}" +
                "\nhas_ai_keys=${bit(hasAiKeys)}" +
                "\nhas_tor_bridges=${bit(hasTorBridges)}" +
                "\nencrypted=0",
        )?.let { out ->
            val fields = mutableMapOf<String, String>()
            for (line in out.split('\n')) {
                val i = line.indexOf('=')
                if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                    return@let null
                }
            }
            val expected = mapOf(
                "stage" to "backup",
                "execute_kotlin" to "1",
                "schedule" to "never",
                "allow_backup" to "0",
                "exclude_domains" to "root,file,database,sharedpref,external",
                "allowed" to "1",
                "old_backup_readable" to "0",
                "unknown_fields_dropped_on_reexport" to "0",
                "strip_geph" to bit(hasGeph),
                "strip_socks_password" to bit(hasSocksPassword),
                "strip_ai_keys" to bit(hasAiKeys),
                // Full export keeps torOwnBridges (only the
                // settings-only export strips them); Rust agrees.
                "strip_tor_bridges" to "0",
                "warn_holds_server_keys" to "1",
                "recommend_encrypted" to "1",
                "restore_design" to "noir",
                "secret_plaintext" to "0",
            )
            if (fields == expected) fields else null
        }
        // Rust-first (3.4.56, op m15_backup_export_scrub,
        // kind=app): kind/active-id presence only, never a secret
        // value. The validated scrub plan is ANDed with the
        // final8 decision above and drives the clearing below;
        // null/malformed/mismatched wire falls back to the exact
        // Kotlin scrub.
        val scrub = dev.cluvex.zedsecure.domain.model.SettingsBackup.rustFields(
            "m15_backup_export_scrub",
            "kind=app\nhasActiveId=${if (activeId != null) 1 else 0}",
        )?.takeIf {
            it == mapOf(
                "kind" to "app",
                "mark" to MARK,
                "version" to VERSION.toString(),
                "fileName" to FILE_NAME,
                "clearSocksPassword" to "1",
                "clearTorOwnBridges" to "0",
                "resetAi" to "1",
                "clearAiSealedKeys" to "0",
                "excludeGeph" to "1",
                "includeActiveId" to if (activeId != null) "1" else "0",
                "requiresEncryption" to "1",
                "minPasswordLength" to "12",
            )
        }
        fun scrubbed(flag: String): Boolean = scrub == null || scrub[flag] == "1"
        // Geph is excluded: its account secret is sealed in the
        // repository and must never travel in an export; a restored
        // Geph profile without it would be a dead entry anyway.
        val stripGeph = (rust == null || rust.getValue("strip_geph") == "1") &&
            scrubbed("excludeGeph")
        val exportSubs = if (stripGeph) subscriptions.filterNot { it.isGeph } else subscriptions
        val exportProfiles = if (stripGeph) profiles.filterNot { it.isGeph } else profiles
        append("{\"").append(MARK).append("\":").append(VERSION)
        // LAN password and AI credentials never travel in a
        // backup file; profiles/subscriptions are the backup's
        // purpose and the UI warns the file holds server keys.
        val safeSettings = settings.copy(
            socksPassword = if (scrubbed("clearSocksPassword")) "" else settings.socksPassword,
            ai = if (scrubbed("resetAi")) {
                dev.cluvex.zedsecure.domain.ai.AiSettings()
            } else {
                settings.ai
            },
        )
        append(",\"settings\":").append(settingsJson.encodeToString(AppSettings.serializer(), safeSettings))
        append(",\"subscriptions\":").append(json.encodeToString(ListSerializer(Subscription.serializer()), exportSubs))
        append(",\"profiles\":").append(json.encodeToString(ListSerializer(VpnProfile.serializer()), exportProfiles))
        if (activeId != null && scrubbed("includeActiveId")) {
            append(",\"activeId\":").append(json.encodeToString(String.serializer(), activeId))
        }
        append('}')
    }

    fun read(text: String): Contents? {
        // Rust-first (3.4.56, op extra12_backup_archive,
        // mode=backup_read): a synthetic envelope of mark,
        // version and item counts only -- the backup body, which
        // holds server keys, never crosses. A validated Rust
        // decision drives the accept/reject branch; null/
        // malformed/mismatched wire falls back to the exact
        // Kotlin gate (mark substring, version > 0, salvage).
        fun rustDecision(
            syntheticBody: String,
            expected: Map<String, String>,
        ): String? = dev.cluvex.zedsecure.domain.model.SettingsBackup.rustFields(
            "extra12_backup_archive",
            "mode=backup_read\n---\n$syntheticBody",
        )?.takeIf { it == expected }?.get("decision")

        fun accepted(contents: Contents, version: Int): Contents? {
            val synthetic = buildString {
                append("{\"$MARK\":").append(version)
                if (contents.settings != null) append(",\"settings\":{}")
                append(",\"subscriptions\":[")
                append(List(contents.subscriptions.size) { "{}" }.joinToString(","))
                append("],\"profiles\":[")
                append(List(contents.profiles.size) { "{}" }.joinToString(","))
                append(']')
                if (contents.activeId != null) append(",\"activeId\":\"x\"")
                append('}')
            }
            val decision = rustDecision(
                synthetic,
                mapOf(
                    "decision" to "ok",
                    "version" to version.toString(),
                    "hasSettings" to if (contents.settings != null) "1" else "0",
                    "subscriptions" to contents.subscriptions.size.toString(),
                    "profiles" to contents.profiles.size.toString(),
                    "hasActiveId" to if (contents.activeId != null) "1" else "0",
                ),
            ) ?: "ok"
            return if (decision == "ok") contents else null
        }

        fun rejected(syntheticBody: String, reason: String): Contents? {
            val decision = rustDecision(
                syntheticBody,
                mapOf("decision" to "reject", "reason" to reason),
            ) ?: "reject"
            return if (decision == "reject") null else null
        }

        if (!text.contains("\"$MARK\"")) return rejected("{}", "no_mark")
        val payload = runCatching { json.decodeFromString(Payload.serializer(), text) }.getOrNull()
        if (payload != null) {
            if (payload.version <= 0) {
                return rejected("{\"$MARK\":${payload.version}}", "bad_version")
            }
            return accepted(
                Contents(
                    settingsOf(payload.settings),
                    payload.subscriptions,
                    payload.profiles,
                    payload.activeId,
                ),
                payload.version,
            )
        }
        val salvaged = runCatching {
            val root = json.parseToJsonElement(text).jsonObject
            val version =
                (root[MARK] as? JsonPrimitive)?.contentOrNull?.toIntOrNull() ?: 0
            if (version <= 0) return@runCatching null to version
            Contents(
                settings = settingsOf(root["settings"]),
                subscriptions = itemsOf(root["subscriptions"], Subscription.serializer()),
                profiles = itemsOf(root["profiles"], VpnProfile.serializer()),
                activeId = (root["activeId"] as? JsonPrimitive)?.contentOrNull,
            ) to version
        }.getOrNull()
        val contents = salvaged?.first
        return when {
            contents != null -> accepted(contents, salvaged.second)
            salvaged != null -> rejected(
                "{\"$MARK\":${salvaged.second}}",
                "bad_version",
            )
            else -> rejected("{\"$MARK\":1,", "corrupt")
        }
    }

    private fun settingsOf(element: JsonElement?): AppSettings? = element?.let {
        // Imported settings are sanitized fail-closed (see
        // SettingsBackup.sanitizeImported, op
        // m15_imported_settings_sanitize): secrets stripped,
        // Noir and LAN-share auth forced.
        runCatching { settingsJson.decodeFromJsonElement(AppSettings.serializer(), it) }
            .getOrNull()
            ?.let { decoded ->
                dev.cluvex.zedsecure.domain.model.SettingsBackup.sanitizeImported(decoded)
            }
    }

    private fun <T> itemsOf(element: JsonElement?, serializer: KSerializer<T>): List<T> =
        (element as? JsonArray).orEmpty().mapNotNull { runCatching { json.decodeFromJsonElement(serializer, it) }.getOrNull() }
}
