package dev.cluvex.zedsecure.desktop.platform

import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.domain.model.DomainStrategy
import dev.cluvex.zedsecure.domain.model.GeoFilesSource
import dev.cluvex.zedsecure.domain.model.RenderingMode
import dev.cluvex.zedsecure.domain.model.RunMode
import dev.cluvex.zedsecure.platform.KeyValueStore
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonPrimitive

class DesktopSettings(private val store: KeyValueStore) {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; coerceInputValues = true }

    private val _settings = MutableStateFlow(load())
    val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    fun update(transform: (AppSettings) -> AppSettings) {
        val next = transform(_settings.value)
        _settings.value = next
        runCatching { store.putString(KEY, json.encodeToString(AppSettings.serializer(), next)) }
    }

    private fun load(): AppSettings {
        val raw = store.getString(KEY)
        val decoded = raw?.let {
            runCatching { json.decodeFromString(AppSettings.serializer(), it) }.getOrNull()
        }
        val hadSoftware = raw != null && hadSoftwareRendering(raw)
        val stored = decoded?.let { settings ->
            if (settings.renderingMode == RenderingMode.Auto && hadSoftware) {
                settings.copy(renderingMode = RenderingMode.Software)
            } else {
                settings
            }
        }
        val defaultsVersionOk = store.getString(DEFAULTS_KEY) == DEFAULTS_VERSION
        val designVersionOk = store.getString(DESIGN_KEY) == DESIGN_VERSION
        val modeVersionOk = store.getString(MODE_KEY) == MODE_VERSION
        val portal = designWasPortal(raw)

        // Rust-first (3.4.56, op m15_desktop_settings_migration;
        // wired in 3.4.55, re-verified for 3.4.56);
        // the direct DNS and rendezvous cross as legacy/other
        // markers only. Null/malformed wire, or a plan disagreeing
        // with the Kotlin plan, falls back to the Kotlin plan, so
        // a bad reply cannot change DNS, geo source or run mode.
        val kotlinPlan = buildList {
            add(
                "renderingMode=" + if ((decoded?.renderingMode ?: RenderingMode.Auto) ==
                    RenderingMode.Auto && hadSoftware
                ) {
                    RenderingMode.Software.name
                } else {
                    (decoded?.renderingMode ?: RenderingMode.Auto).name
                },
            )
            if (!defaultsVersionOk && stored != null) {
                if (stored.directDns == LEGACY_DIRECT_DNS) add("set=directDns\t${AppSettings().directDns}")
                if (stored.geoFilesSource == GeoFilesSource.Loyalsoldier) {
                    add("set=geoFilesSource\t${AppSettings().geoFilesSource.name}")
                }
                if (stored.domainStrategy == DomainStrategy.IpIfNonMatch) {
                    add("set=domainStrategy\t${AppSettings().domainStrategy.name}")
                }
                if (stored.torSnowflakeRendezvous == LEGACY_RENDEZVOUS) {
                    add("set=torSnowflakeRendezvous\t${AppSettings().torSnowflakeRendezvous}")
                }
            }
            if (!defaultsVersionOk) add("put=$DEFAULTS_KEY\t$DEFAULTS_VERSION")
            if (stored != null && !designVersionOk) {
                if (stored.appDesign != dev.cluvex.zedsecure.domain.model.AppDesign.Noir || portal) {
                    add("set=appDesign\tNoir")
                }
                add("put=$DESIGN_KEY\t$DESIGN_VERSION")
            }
            if (!modeVersionOk) {
                add("set=runMode\t${RunMode.SystemProxy.name}")
                add("put=$MODE_KEY\t$MODE_VERSION")
            } else if (stored == null) {
                add("set=runMode\t${RunMode.SystemProxy.name}")
            }
        }
        fun flag(value: Boolean) = if (value) 1 else 0
        val rustPlan = rustBrainCall(
            "m15_desktop_settings_migration",
            "defaultsVersionOk=${flag(defaultsVersionOk)}\n" +
                "designVersionOk=${flag(designVersionOk)}\n" +
                "modeVersionOk=${flag(modeVersionOk)}\n" +
                "hasStored=${flag(stored != null)}\n" +
                "directDns=${if (stored?.directDns == LEGACY_DIRECT_DNS) LEGACY_DIRECT_DNS else "other"}\n" +
                "geoFilesSource=${stored?.geoFilesSource?.name.orEmpty()}\n" +
                "domainStrategy=${stored?.domainStrategy?.name.orEmpty()}\n" +
                "torSnowflakeRendezvous=${if (stored?.torSnowflakeRendezvous == LEGACY_RENDEZVOUS) LEGACY_RENDEZVOUS else "other"}\n" +
                "appDesign=${stored?.appDesign?.name.orEmpty()}\n" +
                "designWasPortal=${flag(portal)}\n" +
                "renderingMode=${(decoded?.renderingMode ?: RenderingMode.Auto).name}\n" +
                "hadSoftwareRendering=${flag(hadSoftware)}",
        )?.split('\n')
        val plan = rustPlan?.takeIf { it == kotlinPlan } ?: kotlinPlan
        fun planSet(key: String): String? = plan.firstNotNullOfOrNull { line ->
            val fields = line.removePrefix("set=").takeIf { it != line }?.split('\t')
            if (fields?.size == 2 && fields[0] == key) fields[1] else null
        }

        var current = if (!defaultsVersionOk) {
            val moved = stored?.let {
                it.copy(
                    directDns = planSet("directDns") ?: it.directDns,
                    geoFilesSource = planSet("geoFilesSource")
                        ?.let { name -> GeoFilesSource.valueOf(name) } ?: it.geoFilesSource,
                    domainStrategy = planSet("domainStrategy")
                        ?.let { name -> DomainStrategy.valueOf(name) } ?: it.domainStrategy,
                    torSnowflakeRendezvous = planSet("torSnowflakeRendezvous")
                        ?: it.torSnowflakeRendezvous,
                )
            }
            runCatching {
                if (moved != null && moved != stored) store.putString(KEY, json.encodeToString(AppSettings.serializer(), moved))
                store.putString(DEFAULTS_KEY, DEFAULTS_VERSION)
            }
            moved
        } else {
            stored
        }
        if (current != null && !designVersionOk) {
            // Noir-only migration, same as Android.
            val moved = if (planSet("appDesign") != null) {
                current.copy(appDesign = dev.cluvex.zedsecure.domain.model.AppDesign.Noir)
            } else {
                current
            }
            runCatching {
                if (moved != current) store.putString(KEY, json.encodeToString(AppSettings.serializer(), moved))
                store.putString(DESIGN_KEY, DESIGN_VERSION)
            }
            current = moved
        }
        if (!modeVersionOk) {
            val migrated = (current ?: AppSettings()).copy(runMode = RunMode.SystemProxy)
            runCatching {
                store.putString(KEY, json.encodeToString(AppSettings.serializer(), migrated))
                store.putString(MODE_KEY, MODE_VERSION)
            }
            return migrated
        }
        return current ?: AppSettings(runMode = RunMode.SystemProxy)
    }

    private fun designWasPortal(raw: String?): Boolean = raw != null && runCatching {
        (json.parseToJsonElement(raw) as? JsonObject)?.get("appDesign")?.jsonPrimitive?.content == "Portal"
    }.getOrDefault(false)

    private fun hadSoftwareRendering(raw: String): Boolean = runCatching {
        (json.parseToJsonElement(raw) as? JsonObject)?.get(LEGACY_SOFTWARE_RENDERING)?.jsonPrimitive?.booleanOrNull == true
    }.getOrDefault(false)

    private companion object {
        const val LEGACY_SOFTWARE_RENDERING = "softwareRendering"
        const val KEY = "settings"
        const val MODE_KEY = "run_mode_version"
        const val DESIGN_KEY = "design_version"
        const val DESIGN_VERSION = "bento"
        const val MODE_VERSION = "2"
        const val DEFAULTS_KEY = "routing_defaults_version"
        const val DEFAULTS_VERSION = "3"
        const val LEGACY_RENDEZVOUS = "amp"
        const val LEGACY_DIRECT_DNS = "223.5.5.5"
    }
}
