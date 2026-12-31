package dev.cluvex.zedsecure.core

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import dev.cluvex.zedsecure.R
import dev.cluvex.zedsecure.core.platform.LocaleManager
import dev.cluvex.zedsecure.data.settings.SettingsRepository
import dev.cluvex.zedsecure.domain.model.ConnectionState
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

class ZedTileService : TileService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var watcher: Job? = null

    override fun attachBaseContext(newBase: Context) {
        val tag = SettingsRepository.readLanguageTag(newBase)
        super.attachBaseContext(LocaleManager.wrap(newBase, tag))
    }

    override fun onStartListening() {
        super.onStartListening()

        runCatching { Ikev2Controller.resync(this) }
        watcher?.cancel()
        watcher = scope.launch {
            VpnManager.status.collectLatest { render(it.state, it.serverName) }
        }
    }

    override fun onStopListening() {
        watcher?.cancel()
        watcher = null
        super.onStopListening()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    // Rust-first (3.4.55, op final8_shortcuts_quick_actions):
    // surface/action/state/flags only — the server name never
    // crosses the wire (subtitle kind only, suppressed on a
    // secure lock screen). Null/malformed wire or a reply
    // inconsistent with the Kotlin decision returns null and
    // the Kotlin tile logic below stays in charge.
    private fun tileDecision(
        action: String,
        state: ConnectionState,
        hasProfile: Boolean = false,
        needsConsent: Boolean = true,
        planOk: Boolean = true,
    ): Map<String, String>? {
        val out = rustBrainCall(
            "final8_shortcuts_quick_actions",
            "surface=tile\naction=$action\nstate=${state.name.lowercase()}\n" +
                "ikev2_active=${if (Ikev2Controller.isActive) 1 else 0}\n" +
                "has_profile=${if (hasProfile) 1 else 0}\n" +
                "needs_consent=${if (needsConsent) 1 else 0}\n" +
                "device_locked=${if (isLocked) 1 else 0}\n" +
                "is_secure=${if (isSecure) 1 else 0}\n" +
                "plan_ok=${if (planOk) 1 else 0}",
        ) ?: return null
        val fields = mutableMapOf<String, String>()
        for (line in out.split('\n')) {
            val i = line.indexOf('=')
            if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                return null
            }
        }
        if (fields["stage"] != "shortcuts" || fields["execute_kotlin"] != "1" ||
            fields["lock_bypass"] != "0" || fields["declared_shortcuts"] != "none"
        ) {
            return null
        }
        return fields
    }

    override fun onClick() {
        super.onClick()

        val state = VpnManager.status.value.state
        if (state.isActive || state.isTransitioning) {
            val expected = if (Ikev2Controller.isActive) "stop_ikev2" else "stop_android"
            val rust = tileDecision("click", state)
            if (rust != null && rust["result"] == expected &&
                rust["unlock_and_run"] == (if (isLocked) "1" else "0")
            ) {
                runSafely {
                    if (rust["result"] == "stop_ikev2") {
                        Ikev2Controller.stop(this)
                    } else {
                        AndroidVpn.stop(this)
                    }
                }
            } else {
                runSafely {
                    if (Ikev2Controller.isActive) Ikev2Controller.stop(this) else AndroidVpn.stop(this)
                }
            }
        } else {
            connectOrOpen()
        }
    }

    private fun connectOrOpen() {
        val profile = runCatching {
            (application as dev.cluvex.zedsecure.ZedSecureApp).container.configRepository.activeProfile()
        }.getOrNull()
        val needsConsent = runCatching { android.net.VpnService.prepare(this) != null }.getOrDefault(true)
        // Rust-first (3.4.55, op final8_shortcuts_quick_actions):
        // start only with a profile, consent and an unlocked
        // device; otherwise open the app through its lock.
        val rust = tileDecision(
            "click",
            VpnManager.status.value.state,
            hasProfile = profile != null,
            needsConsent = needsConsent,
        )
        val rustResult = rust?.get("result")?.takeIf {
            it == (if (profile == null || needsConsent || isLocked) {
                "open_app_through_lock"
            } else {
                "start_planned"
            })
        }
        if (rustResult == "open_app_through_lock" ||
            (rustResult == null && (profile == null || needsConsent || isLocked))
        ) {
            openAppToConnect()
            return
        }
        if (profile == null) {
            openAppToConnect()
            return
        }
        scope.launch {
            val plan = runCatching {
                kotlinx.coroutines.withContext(Dispatchers.IO) { StartPlanner(this@ZedTileService).plan(profile) }
            }.getOrNull()
            val started = plan is StartPlanner.Plan.Start && runCatching {
                AndroidVpn.start(
                    this@ZedTileService,
                    plan.configJson,
                    plan.remark,
                    plan.socksPort,
                    plan.kind,
                    plan.engine,
                    proxyOnly = plan.proxyOnly,
                )
            }.isSuccess
            if (!started) {
                // Rust-first (3.4.55, op
                // final8_shortcuts_quick_actions): a failed plan
                // marks disconnected, then opens the app; null
                // wire keeps the same Kotlin path.
                val failed = tileDecision(
                    "click",
                    VpnManager.status.value.state,
                    hasProfile = true,
                    needsConsent = false,
                    planOk = false,
                )
                if (failed == null ||
                    (failed["result"] == "open_app_through_lock" &&
                        failed["mark_disconnected"] == "1")
                ) {
                    VpnManager.onDisconnected()
                }
                openAppToConnect()
            }
        }
    }

    private fun runSafely(block: () -> Unit) {
        if (isLocked) unlockAndRun { block() } else block()
    }

    private fun openAppToConnect() {
        val intent = LocalSecrets.connectIntent(this)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(
                PendingIntent.getActivity(
                    this,
                    REQUEST_CONNECT,
                    intent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                ),
            )
        } else {
            startActivityAndCollapseLegacy(intent)
        }
    }

    @Suppress("DEPRECATION")
    private fun startActivityAndCollapseLegacy(intent: Intent) = startActivityAndCollapse(intent)

    private fun render(state: ConnectionState, serverName: String?) {
        val tile = qsTile ?: return
        // Rust-first (3.4.55, op final8_shortcuts_quick_actions):
        // tile state + subtitle kind only; Kotlin localizes and
        // supplies the server name. Null/malformed wire keeps
        // the Kotlin rendering below.
        val rust = tileDecision("render", state)
        val rustTileState = rust?.get("tile_state")?.takeIf {
            it == (if (state.isActive) "active" else "inactive")
        }
        val rustSubtitle = rust?.get("tile_subtitle")?.takeIf {
            it == when {
                isSecure -> "none"
                state.isActive -> "server"
                else -> "idle"
            }
        }
        tile.state = if ((rustTileState ?: if (state.isActive) "active" else "inactive") == "active") {
            Tile.STATE_ACTIVE
        } else {
            Tile.STATE_INACTIVE
        }
        tile.icon = Icon.createWithResource(
            this,
            R.drawable.ic_tile_zed,
        )
        tile.label = getString(R.string.app_name)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when (rustSubtitle) {
                "none" -> null
                "server" -> serverName
                "idle" -> getString(R.string.state_idle)
                else -> when {
                    isSecure -> null
                    state.isActive -> serverName
                    else -> getString(R.string.state_idle)
                }
            }
        }
        tile.updateTile()
    }

    private companion object {
        const val REQUEST_CONNECT = 4201
    }
}
