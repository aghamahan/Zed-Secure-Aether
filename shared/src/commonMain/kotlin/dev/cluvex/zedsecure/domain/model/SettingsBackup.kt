package dev.cluvex.zedsecure.domain.model

import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put

object SettingsBackup {
    const val FILE_NAME = "zedsecure-settings.json"
    private const val MARK = "zedsecureSettings"
    private const val VERSION = 1

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
        prettyPrint = true
    }

    fun export(settings: AppSettings): String {
        // Rust-first (3.4.56, op m15_backup_export_scrub,
        // kind=settings): kind/presence flags only, never a secret
        // value. The validated scrub plan drives the clearing
        // below; null/malformed/mismatched wire falls back to the
        // exact Kotlin scrub (plain export never carries secrets).
        val scrub = rustFields(
            "m15_backup_export_scrub",
            "kind=settings\nhasActiveId=0",
        )?.takeIf {
            it == mapOf(
                "kind" to "settings",
                "mark" to MARK,
                "version" to VERSION.toString(),
                "fileName" to FILE_NAME,
                "clearSocksPassword" to "1",
                "clearTorOwnBridges" to "1",
                "resetAi" to "0",
                "clearAiSealedKeys" to "1",
                "excludeGeph" to "0",
                "includeActiveId" to "0",
                "requiresEncryption" to "0",
                "minPasswordLength" to "12",
            )
        }
        fun scrubbed(flag: String): Boolean = scrub == null || scrub[flag] == "1"
        val safe = settings.copy(
            socksPassword = if (scrubbed("clearSocksPassword")) "" else settings.socksPassword,
            torOwnBridges = if (scrubbed("clearTorOwnBridges")) "" else settings.torOwnBridges,
            ai = if (scrubbed("clearAiSealedKeys")) {
                settings.ai.copy(sealedKeys = emptyMap())
            } else {
                settings.ai
            },
        )
        return json.encodeToString(
            JsonObject.serializer(),
            buildJsonObject {
                put(MARK, VERSION)
                put(
                    "settings",
                    json.encodeToJsonElement(AppSettings.serializer(), safe),
                )
            },
        )
    }

    internal fun rustFields(op: String, input: String): Map<String, String>? {
        val out = rustBrainCall(op, input) ?: return null
        val fields = mutableMapOf<String, String>()
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                return null
            }
        }
        return fields
    }

    /**
     * Rust-first (3.4.56, op m15_imported_settings_sanitize):
     * enum names, uiScale, country codes and secret-presence
     * markers only; secret values never cross. Imported settings
     * are sanitized fail-closed in both paths: an old plaintext
     * backup must never resurrect the LAN password, Tor bridges
     * or AI sealed keys that current exports strip, the design
     * is forced Noir and LAN-share auth is forced on. A validated
     * Rust reply supplies the sanitized values; null/malformed/
     * mismatched wire falls back to the identical Kotlin scrub.
     */
    fun sanitizeImported(settings: AppSettings): AppSettings {
        val excluded = settings.autoSelectExcludedCountries
            .map { it.trim().uppercase() }
            .filter { it.length == 2 }
        val kotlinSanitized = settings.copy(
            socksPassword = "",
            torOwnBridges = "",
            ai = settings.ai.copy(sealedKeys = emptyMap()),
            appDesign = AppDesign.Noir,
            lanShareAuth = true,
            uiScale = UiScale.clamp(settings.uiScale),
            autoSelectExcludedCountries = excluded,
        )
        fun marker(present: Boolean) = if (present) "present" else ""
        val input = listOf(
            "themeMode=${settings.themeMode.name}",
            "colorStyle=${settings.colorStyle.name}",
            "colorContrast=${settings.colorContrast.name}",
            "screenTransition=${settings.screenTransition.name}",
            "language=${settings.language.name}",
            "routingMode=${settings.routingMode.name}",
            "domainStrategy=${settings.domainStrategy.name}",
            "logLevel=${settings.logLevel.name}",
            "renderingMode=${settings.renderingMode.name}",
            "runMode=${settings.runMode.name}",
            "hevTunLogLevel=${settings.hevTunLogLevel.name}",
            "vpnBypassLan=${settings.vpnBypassLan.name}",
            "outboundDomainResolve=${settings.outboundDomainResolve.name}",
            "muxXudpQuic=${settings.muxXudpQuic.name}",
            "singBoxMuxProtocol=${settings.singBoxMuxProtocol.name}",
            "singBoxTunStack=${settings.singBoxTunStack.name}",
            "fragmentPackets=${settings.fragmentPackets.name}",
            "geoFilesSource=${settings.geoFilesSource.name}",
            "appDesign=${settings.appDesign.name}",
            "lanShareAuth=${if (settings.lanShareAuth) 1 else 0}",
            "uiScale=${settings.uiScale}",
            "autoSelectExcludedCountries=" +
                settings.autoSelectExcludedCountries.joinToString(","),
            "socksPassword=${marker(settings.socksPassword.isNotEmpty())}",
            "torOwnBridges=${marker(settings.torOwnBridges.isNotEmpty())}",
            "aiSealedKeys=${marker(settings.ai.sealedKeys.isNotEmpty())}",
            "sealedKeys=${marker(settings.ai.sealedKeys.isNotEmpty())}",
            "ai_settings=${marker(settings.ai.sealedKeys.isNotEmpty())}",
        ).joinToString("\n")
        val fields = rustFields("m15_imported_settings_sanitize", input) ?: return kotlinSanitized
        val uiScale = fields["uiScale"]?.toFloatOrNull()
        val expectedEnums = mapOf(
            "themeMode" to settings.themeMode.name,
            "colorStyle" to settings.colorStyle.name,
            "colorContrast" to settings.colorContrast.name,
            "screenTransition" to settings.screenTransition.name,
            "language" to settings.language.name,
            "routingMode" to settings.routingMode.name,
            "domainStrategy" to settings.domainStrategy.name,
            "logLevel" to settings.logLevel.name,
            "renderingMode" to settings.renderingMode.name,
            "runMode" to settings.runMode.name,
            "hevTunLogLevel" to settings.hevTunLogLevel.name,
            "vpnBypassLan" to settings.vpnBypassLan.name,
            "outboundDomainResolve" to settings.outboundDomainResolve.name,
            "muxXudpQuic" to settings.muxXudpQuic.name,
            "singBoxMuxProtocol" to settings.singBoxMuxProtocol.name,
            "singBoxTunStack" to settings.singBoxTunStack.name,
            "fragmentPackets" to settings.fragmentPackets.name,
            "geoFilesSource" to settings.geoFilesSource.name,
        )
        val valid = fields.size == expectedEnums.size + 9 &&
            expectedEnums.all { (k, v) -> fields[k] == v } &&
            fields["socksPassword"] == "" &&
            fields["torOwnBridges"] == "" &&
            fields["aiSealedKeys"] == "" &&
            fields["sealedKeys"] == "" &&
            fields["ai_settings"] == "" &&
            fields["appDesign"] == "Noir" &&
            fields["lanShareAuth"] == "1" &&
            uiScale == UiScale.clamp(settings.uiScale) &&
            fields["autoSelectExcludedCountries"] == excluded.joinToString(",")
        if (!valid) return kotlinSanitized
        return kotlinSanitized.copy(
            uiScale = uiScale!!,
            autoSelectExcludedCountries =
                fields.getValue("autoSelectExcludedCountries")
                    .split(',').filter { it.isNotEmpty() },
            lanShareAuth = fields.getValue("lanShareAuth") == "1",
        )
    }

    fun read(text: String): AppSettings? = runCatching {
        val root = json.parseToJsonElement(text).jsonObject
        val body = root["settings"]?.takeIf { root.containsKey(MARK) } ?: return null
        // Noir is the only design; a backup naming an old one
        // restores as Noir instead of reviving a removed UI.
        sanitizeImported(json.decodeFromJsonElement(AppSettings.serializer(), body))
    }.getOrNull()
}
