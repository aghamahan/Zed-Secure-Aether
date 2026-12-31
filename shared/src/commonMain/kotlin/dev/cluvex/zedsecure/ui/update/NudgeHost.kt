@file:OptIn(androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class)

package dev.cluvex.zedsecure.ui.update

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.Button
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.cluvex.zedsecure.core.VpnManager
import dev.cluvex.zedsecure.data.update.Distribution
import dev.cluvex.zedsecure.data.update.NudgePolicy
import dev.cluvex.zedsecure.data.update.UpdateChecker
import dev.cluvex.zedsecure.data.update.UpdateInfo
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.domain.model.ConnectionState
import dev.cluvex.zedsecure.platform.AppInfo
import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.rustBrainCall
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import kotlinx.coroutines.launch
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import org.jetbrains.compose.resources.painterResource
import org.jetbrains.compose.resources.stringResource
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll

private data class NudgeDecision(
    val stampLastCheckOnly: Boolean,
    val checkDue: Boolean,
    val showUpdate: Boolean,
    val showRate: Boolean,
)

// Rust-first (3.4.55, op final8_in_app_update, phase=check);
// null/malformed wire falls back to op m15_nudge below, then to
// the current Kotlin gates in NudgeHost. Version strings with
// newlines cannot cross the kv wire exactly. busy/manual stay
// neutral (0): dialog display is already busy-gated in the
// composable, and the rate stamp must keep its Kotlin timing.
// showUpdate keeps the m15 check-due gate (checkDue && dialog).
private fun nudgeDecision(
    nowMs: Long,
    settings: AppSettings,
    latestVersion: String,
    currentVersion: String,
    distribution: Distribution,
): NudgeDecision? {
    val versions = listOf(
        latestVersion, currentVersion, settings.dismissedUpdateVersion,
    )
    if (versions.any { it != it.trim() || '\n' in it || '\r' in it }) return null
    if (nowMs >= 0 && settings.lastUpdateCheckMs >= 0 &&
        settings.dismissedUpdateAtMs >= 0 && settings.ratePromptLastShownMs >= 0 &&
        settings.successfulConnections >= 0 &&
        latestVersion.length <= 64 && currentVersion.length <= 64
    ) {
        val final8 = rustBrainCall(
            "final8_in_app_update",
            "phase=check" +
                "\nnow_ms=$nowMs" +
                "\nlast_check_ms=${settings.lastUpdateCheckMs}" +
                "\ncurrent_version=$currentVersion" +
                "\nlatest_version=$latestVersion" +
                "\ndismissed_version=${settings.dismissedUpdateVersion}" +
                "\ndismissed_at_ms=${settings.dismissedUpdateAtMs}" +
                "\nbusy=0" +
                "\ndistribution=" + if (distribution == Distribution.PlayStore) "play" else "github" +
                "\nsuccessful_connections=${settings.successfulConnections}" +
                "\nrate_last_ms=${settings.ratePromptLastShownMs}" +
                "\nrate_never=${if (settings.rateNeverAsk) 1 else 0}" +
                "\nmanual=0",
        )?.let { wire ->
            val f = mutableMapOf<String, String>()
            for (line in wire.split('\n')) {
                val i = line.indexOf('=')
                if (i <= 0 || f.put(line.substring(0, i), line.substring(i + 1)) != null) {
                    return@let null
                }
            }
            val bits = listOf(
                "execute_kotlin", "silent_install", "consent_required",
                "preserve_config", "preserve_secret", "corrupt_version",
                "update_available", "downgrade_rejected", "seed_last_check",
                "check_due", "fetch_allowed", "snoozed", "show_dialog",
                "held_by_busy", "rate_show",
            )
            val valid = f.keys == setOf(
                "stage", "flip_order", "phase", "compare", "next_check_ms",
            ) + bits.toSet() &&
                f["stage"] == "update" && f["flip_order"] == "last" &&
                f["phase"] == "check" && f["execute_kotlin"] == "1" &&
                f["silent_install"] == "0" && f["consent_required"] == "1" &&
                f["preserve_config"] == "1" && f["preserve_secret"] == "1" &&
                bits.all { f[it] == "0" || f[it] == "1" } &&
                f["compare"] in setOf("-1", "0", "1", "none") &&
                (f["update_available"] == "1") == (f["compare"] == "1") &&
                (f["downgrade_rejected"] == "1") == (f["compare"] == "-1") &&
                f["fetch_allowed"] == f["check_due"] &&
                f["held_by_busy"] == "0" &&
                (f["seed_last_check"] != "1" || f["check_due"] == "0") &&
                f["next_check_ms"]?.toLongOrNull() == nowMs + 12L * 60 * 60 * 1000
            if (!valid) {
                null
            } else {
                NudgeDecision(
                    stampLastCheckOnly = f.getValue("seed_last_check") == "1",
                    checkDue = f.getValue("check_due") == "1",
                    showUpdate = f.getValue("check_due") == "1" &&
                        f.getValue("show_dialog") == "1",
                    showRate = f.getValue("rate_show") == "1",
                )
            }
        }
        if (final8 != null) return final8
    }
    val out = rustBrainCall(
        "m15_nudge",
        "nowMs=$nowMs\n" +
            "lastUpdateCheckMs=${settings.lastUpdateCheckMs}\n" +
            "latestVersion=$latestVersion\n" +
            "currentVersion=$currentVersion\n" +
            "dismissedUpdateVersion=${settings.dismissedUpdateVersion}\n" +
            "dismissedUpdateAtMs=${settings.dismissedUpdateAtMs}\n" +
            "distribution=${distribution.name}\n" +
            "rateNeverAsk=${if (settings.rateNeverAsk) 1 else 0}\n" +
            "successfulConnections=${settings.successfulConnections}\n" +
            "ratePromptLastShownMs=${settings.ratePromptLastShownMs}",
    ) ?: return null
    val fields = mutableMapOf<String, String>()
    for (line in out.split('\n')) {
        val i = line.indexOf('=')
        if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) return null
    }
    if (fields.keys != setOf(
            "stampLastCheckOnly", "checkDue", "showUpdate", "snoozed", "showRate",
        ) || fields.values.any { it != "0" && it != "1" }
    ) return null
    return NudgeDecision(
        stampLastCheckOnly = fields.getValue("stampLastCheckOnly") == "1",
        checkDue = fields.getValue("checkDue") == "1",
        showUpdate = fields.getValue("showUpdate") == "1",
        showRate = fields.getValue("showRate") == "1",
    )
}

@Composable
fun NudgeHost(
    settings: AppSettings,
    onUpdateSettings: ((AppSettings) -> AppSettings) -> Unit,
) {
    val platform = LocalPlatform.current
    val status by VpnManager.status.collectAsStateWithLifecycle()
    val busy = status.state == ConnectionState.Connecting ||
        status.state == ConnectionState.Reconnecting ||
        status.state == ConnectionState.Disconnecting

    var pendingUpdate by remember { mutableStateOf<UpdateInfo?>(null) }
    var showRate by remember { mutableStateOf(false) }

    LaunchedEffect(settings.lastUpdateCheckMs) {
        val now = currentTimeMillis()
        // Rust-first (3.4.55, op final8_in_app_update). Before the fetch there
        // is no latest version yet, so only the stamp/check-due
        // gates of this call are used; showUpdate is decided by a
        // second call below with the fetched version.
        val gate = nudgeDecision(
            now, settings, AppInfo.versionName, AppInfo.versionName,
            platform.distribution,
        )
        if (gate != null) {
            if (gate.stampLastCheckOnly) {
                onUpdateSettings { it.copy(lastUpdateCheckMs = now) }
                return@LaunchedEffect
            }
            if (!gate.checkDue) return@LaunchedEffect
        } else {
            if (settings.lastUpdateCheckMs == 0L) {
                onUpdateSettings { it.copy(lastUpdateCheckMs = now) }
                return@LaunchedEffect
            }
            if (now - settings.lastUpdateCheckMs < NudgePolicy.UPDATE_CHECK_INTERVAL_MS) {
                return@LaunchedEffect
            }
        }

        onUpdateSettings { it.copy(lastUpdateCheckMs = now) }
        val socks = if (VpnManager.status.value.state == ConnectionState.Connected) {
            VpnManager.activeSocksPort
        } else {
            null
        }
        val info = UpdateChecker.fetchLatest(
            platform.distribution,
            platform.deviceAbis,
            socks,
            settings.language.tag ?: "en",
        ) ?: return@LaunchedEffect
        val decision = nudgeDecision(
            now, settings, info.versionName, AppInfo.versionName,
            platform.distribution,
        )
        if (decision != null) {
            if (decision.showUpdate) pendingUpdate = info
            return@LaunchedEffect
        }
        if (UpdateChecker.compareVersions(info.versionName, AppInfo.versionName) <= 0) return@LaunchedEffect
        val snoozed = info.versionName == settings.dismissedUpdateVersion &&
            now - settings.dismissedUpdateAtMs < NudgePolicy.UPDATE_DISMISS_SNOOZE_MS
        if (!snoozed) pendingUpdate = info
    }

    LaunchedEffect(settings.successfulConnections, settings.ratePromptLastShownMs) {
        val now = currentTimeMillis()
        // Rust-first (3.4.55, op final8_in_app_update); only showRate of this
        // call is used, so the version fields are neutral.
        val decision = nudgeDecision(
            now, settings, AppInfo.versionName, AppInfo.versionName,
            platform.distribution,
        )
        if (decision != null) {
            if (decision.showRate) {
                showRate = true
                onUpdateSettings { it.copy(ratePromptLastShownMs = now) }
            }
            return@LaunchedEffect
        }
        if (platform.distribution != Distribution.PlayStore) return@LaunchedEffect
        if (settings.rateNeverAsk) return@LaunchedEffect
        if (settings.successfulConnections < NudgePolicy.RATE_MIN_CONNECTIONS) return@LaunchedEffect
        if (now - settings.ratePromptLastShownMs < NudgePolicy.RATE_INTERVAL_MS) return@LaunchedEffect
        showRate = true
        onUpdateSettings { it.copy(ratePromptLastShownMs = now) }
    }

    val update = pendingUpdate
    if (update != null && !busy) {
        UpdateDialog(
            info = update,
            onDismiss = {
                pendingUpdate = null
                onUpdateSettings {
                    it.copy(
                        dismissedUpdateVersion = update.versionName,
                        dismissedUpdateAtMs = currentTimeMillis(),
                    )
                }
            },
        )
    }

    if (showRate && !busy && pendingUpdate == null) {
        RateDialog(
            onDismiss = { showRate = false },
            onNever = {
                showRate = false
                onUpdateSettings { it.copy(rateNeverAsk = true) }
            },
        )
    }
}

@Composable
fun UpdateDialog(info: UpdateInfo, onDismiss: () -> Unit) {
    val platform = LocalPlatform.current
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    val installable = remember(info) { platform.canInstallUpdate(info) }
    var progress by remember { mutableStateOf<Float?>(null) }
    var failed by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { if (progress == null) onDismiss() },
        icon = {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = MaterialTheme.colorScheme.primaryContainer,
                modifier = Modifier.size(44.dp),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        painterResource(Res.drawable.ic_download),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onPrimaryContainer,
                        modifier = Modifier.size(24.dp),
                    )
                }
            }
        },
        title = { Text(stringResource(Res.string.update_available_title)) },
        text = {
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    VersionPill(AppInfo.versionName, MaterialTheme.colorScheme.surfaceVariant)
                    Spacer(Modifier.width(8.dp))
                    Text("→", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.width(8.dp))
                    VersionPill(info.versionName, MaterialTheme.colorScheme.primaryContainer)
                }
                if (info.releaseNotes.isNotBlank()) {
                    Spacer(Modifier.padding(top = 12.dp))
                    Text(
                        stringResource(Res.string.update_whats_new),
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Spacer(Modifier.padding(top = 4.dp))
                    Box(Modifier.heightIn(max = 240.dp).appVerticalScroll(rememberScrollState())) {
                        Text(info.releaseNotes, style = MaterialTheme.typography.bodyMedium)
                    }
                }
                progress?.let { done ->
                    Spacer(Modifier.padding(top = 14.dp))
                    androidx.compose.material3.LinearProgressIndicator(progress = { done }, modifier = Modifier.fillMaxWidth())
                    Spacer(Modifier.padding(top = 6.dp))
                    Text(
                        if (done >= 1f) {
                            stringResource(Res.string.update_verifying)
                        } else {
                            stringResource(Res.string.update_downloading, "${(done * 100).toInt()}%")
                        },
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                if (failed) {
                    Spacer(Modifier.padding(top = 12.dp))
                    Text(
                        stringResource(Res.string.update_failed),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = progress == null,
                onClick = {
                    if (installable && !failed) {
                        progress = 0f
                        scope.launch {
                            platform.installUpdate(info) { done -> progress = done }.onFailure {
                                progress = null
                                failed = true
                            }
                        }
                    } else {
                        val url = info.downloadUrl
                        if (url != null) platform.openUri(url) else platform.openStorePage()
                        onDismiss()
                    }
                },
            ) {
                Text(stringResource(if (failed) Res.string.update_open_page else Res.string.update_action_update))
            }
        },
        dismissButton = {
            TextButton(enabled = progress == null, onClick = onDismiss) { Text(stringResource(Res.string.update_action_later)) }
        },
    )
}

@Composable
private fun VersionPill(version: String, container: androidx.compose.ui.graphics.Color) {
    Surface(shape = RoundedCornerShape(50), color = container) {
        Text(
            version,
            style = MaterialTheme.typography.labelLarge,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
        )
    }
}

@Composable
private fun RateDialog(onDismiss: () -> Unit, onNever: () -> Unit) {
    val platform = LocalPlatform.current
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = {
            Row(horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                repeat(5) {
                    Icon(
                        painterResource(Res.drawable.ic_star),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp),
                    )
                }
            }
        },
        title = { Text(stringResource(Res.string.rate_prompt_title)) },
        text = { Text(stringResource(Res.string.rate_prompt_body)) },
        confirmButton = {
            Button(onClick = { platform.openStorePage(); onDismiss() }) {
                Text(stringResource(Res.string.rate_action_rate))
            }
        },
        dismissButton = {
            Row {
                TextButton(onClick = onNever) { Text(stringResource(Res.string.rate_action_never)) }
                TextButton(onClick = onDismiss) { Text(stringResource(Res.string.rate_action_later)) }
            }
        },
    )
}

@Composable
fun ManualUpdateCheckHost(
    settings: AppSettings,
    trigger: Int,
    onFinished: () -> Unit,
) {
    val platform = LocalPlatform.current
    var found by remember { mutableStateOf<UpdateInfo?>(null) }
    val upToDate = stringResource(Res.string.update_up_to_date)
    val failed = stringResource(Res.string.update_check_failed)

    LaunchedEffect(trigger) {
        if (trigger == 0) return@LaunchedEffect
        val socks = if (VpnManager.status.value.state == ConnectionState.Connected) {
            VpnManager.activeSocksPort
        } else {
            null
        }
        val info = UpdateChecker.fetchLatest(
            platform.distribution,
            platform.deviceAbis,
            socks,
            settings.language.tag ?: "en",
        )
        when {
            info == null -> platform.toast(failed)
            UpdateChecker.compareVersions(info.versionName, AppInfo.versionName) > 0 -> found = info
            else -> platform.toast(upToDate)
        }
        onFinished()
    }

    found?.let { UpdateDialog(info = it, onDismiss = { found = null }) }
}
