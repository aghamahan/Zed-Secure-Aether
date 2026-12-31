package dev.cluvex.zedsecure.core

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import dev.cluvex.zedsecure.core.AppLog as Log
import androidx.core.content.ContextCompat
import dev.cluvex.zedsecure.ZedSecureApp
import dev.cluvex.zedsecure.domain.model.RunMode
import dev.cluvex.zedsecure.platform.rustBrainCall

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val container = (context.applicationContext as ZedSecureApp).container
        val settings = container.settingsRepository.settings.value
        SubscriptionUpdateScheduler.sync(context, settings, container.configRepository.subscriptions.value)

        // Rust-first (3.4.55, op x20_autostart_decision): decision
        // only, flags only — no profile name/config crosses the
        // wire. run_mode maps by consent requirement: Kotlin also
        // requires VPN consent for SystemProxy, so only ProxyOnly
        // is consent-exempt here. Null/malformed wire falls back
        // to the previous Kotlin chain below, unchanged.
        val active = container.configRepository.activeProfile()
        val consentGranted = VpnService.prepare(context) == null
        val rustStart = rustBrainCall(
            "x20_autostart_decision",
            "trigger=boot\n" +
                "auto_boot=${if (settings.autoConnectOnBoot) 1 else 0}\n" +
                "has_active=${if (active != null) 1 else 0}\n" +
                "system_ikev2=${if (active?.isSystemIkev2 == true) 1 else 0}\n" +
                "run_mode=${if (settings.runMode == RunMode.ProxyOnly) "proxy_only" else "vpn"}\n" +
                "vpn_granted=${if (consentGranted) 1 else 0}\n" +
                "already_connected=${if (VpnManager.status.value.state.isActive) 1 else 0}",
        )?.let { out ->
            val fields = out.lineSequence().mapNotNull { line ->
                val i = line.indexOf('=')
                if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
            }.toMap()
            val start = fields["start"]
            val reason = fields["reason"]
            if ((start != "0" && start != "1") ||
                reason !in setOf(
                    "disabled", "already_connected", "no_active_profile",
                    "system_ikev2_boot", "vpn_permission_missing", "start",
                ) ||
                (start == "1") != (reason == "start")
            ) {
                null
            } else {
                (start == "1") to reason
            }
        }
        if (rustStart != null) {
            if (!rustStart.first) {
                if (rustStart.second == "vpn_permission_missing") {
                    Log.i(TAG, "auto-connect skipped: VPN permission not granted")
                }
                return
            }
        } else {
            if (!settings.autoConnectOnBoot) return
            if (active == null) return

            if (active.isSystemIkev2) return

            if (settings.runMode != RunMode.ProxyOnly && !consentGranted) {
                Log.i(TAG, "auto-connect skipped: VPN permission not granted")
                return
            }
        }
        runCatching {
            ContextCompat.startForegroundService(
                context,
                Intent(context, ZedVpnService::class.java)
                    .putExtra(VpnManager.EXTRA_COMMAND, VpnManager.CMD_START_ACTIVE),
            )
        }.onFailure { Log.w(TAG, "auto-connect at boot failed to start the service", it) }
    }

    private companion object {
        const val TAG = "BootReceiver"
    }
}
