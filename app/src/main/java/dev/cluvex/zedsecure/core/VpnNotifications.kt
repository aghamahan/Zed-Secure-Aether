package dev.cluvex.zedsecure.core

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.compose.ui.graphics.toArgb
import androidx.core.app.NotificationCompat
import dev.cluvex.zedsecure.domain.model.NotifChip
import androidx.core.graphics.drawable.IconCompat
import dev.cluvex.zedsecure.R
import dev.cluvex.zedsecure.ui.format.formatBytes
import dev.cluvex.zedsecure.ui.format.formatSpeedPair
import dev.cluvex.zedsecure.ui.format.formatVolumePair

class VpnNotifications(private val ctx: Context) {
    enum class Stage { Preparing, Interface, Engine, Tunnel, Connected }

    data class Colors(
        val accent: Int,
        val deep: Int,
        val good: Int,
        val error: Int,
        val onAccent: Int,
        val onDeep: Int,
        val tileA: Int,
        val onTileA: Int,
        val tileB: Int,
        val onTileB: Int,
    )

    private var colorsKey: Any? = null
    private var colorsCache: Colors? = null

    private fun colors(): Colors {
        val settings = runCatching { (ctx.applicationContext as dev.cluvex.zedsecure.ZedSecureApp).container.settingsRepository.settings.value }
            .getOrNull() ?: return FALLBACK
        val night = (ctx.resources.configuration.uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
            android.content.res.Configuration.UI_MODE_NIGHT_YES
        val key = listOf(settings.accentColor, settings.colorStyle, settings.colorContrast, settings.dynamicColor, night)
        colorsCache?.takeIf { key == colorsKey }?.let { return it }
        val computed = runCatching { themeColors(settings, night) }.getOrDefault(FALLBACK)
        colorsKey = key
        colorsCache = computed
        return computed
    }

    private fun themeColors(settings: dev.cluvex.zedsecure.domain.model.AppSettings, night: Boolean): Colors {
        val dynamic = settings.dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
        val seed = if (settings.dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            androidx.compose.ui.graphics.Color(ctx.getColor(android.R.color.system_accent1_500))
        } else {
            dev.cluvex.zedsecure.ui.theme.accentSeed(settings.accentColor)
        }
        val scheme = dev.cluvex.zedsecure.ui.theme.zedColorScheme(night, settings.accentColor, settings.colorStyle, settings.colorContrast)
        val primary = if (dynamic) seed else scheme.primary
        return Colors(
            accent = primary.toArgb(),
            deep = scheme.primaryContainer.toArgb(),
            good = scheme.tertiary.toArgb(),
            error = scheme.error.toArgb(),
            onAccent = scheme.onPrimary.toArgb(),
            onDeep = scheme.onPrimaryContainer.toArgb(),
            tileA = scheme.secondaryContainer.toArgb(),
            onTileA = scheme.onSecondaryContainer.toArgb(),
            tileB = scheme.tertiaryContainer.toArgb(),
            onTileB = scheme.onTertiaryContainer.toArgb(),
        )
    }

    private fun String.latin(): String = buildString(length) {
        for (ch in this@latin) {
            append(
                when (ch) {
                    in '\u06F0'..'\u06F9' -> '0' + (ch - '\u06F0')
                    in '\u0660'..'\u0669' -> '0' + (ch - '\u0660')
                    '\u066B' -> '.'
                    '\u066C' -> ','
                    else -> ch
                },
            )
        }
    }

    sealed interface Phase {
        data class Connecting(val stage: Stage) : Phase
        data object Connected : Phase

        data class Failed(val reason: String, val retryable: Boolean = true) : Phase
    }

    fun createChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            ctx.getString(R.string.notif_channel_name),

            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = ctx.getString(R.string.notif_channel_desc)
            setShowBadge(false)
            enableVibration(false)
            setSound(null, null)
        }
        ctx.getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
    }

    fun build(
        server: String,
        phase: Phase,
        protocolLabel: String = "",
        downBps: Long = 0,
        upBps: Long = 0,
        totalDown: Long = 0,
        totalUp: Long = 0,
        connectedAt: Long = 0,
        showSpeed: Boolean = true,
        livePromotion: Boolean = true,
        chip: NotifChip = NotifChip.Speed,
        bentoCard: Boolean = false,
        stop: PendingIntent? = null,
    ): android.app.Notification {
        val disconnect = stop ?: stopTunnel()
        val title = BidiText.auto(server.ifBlank { ctx.getString(R.string.app_name) })
        val colors = colors()
        val b = NotificationCompat.Builder(ctx, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tile_zed)
            .setLargeIcon(android.graphics.BitmapFactory.decodeResource(ctx.resources, R.drawable.ic_z_security))
            .setContentTitle(title)
            .setOngoing(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openApp())

            .setRequestPromotedOngoing(livePromotion)

        val rust = rustDisplay(phase, downBps, upBps, totalDown, totalUp, connectedAt, showSpeed, chip)
        return when (phase) {
            is Phase.Connecting -> b.applyConnecting(phase.stage, protocolLabel, colors, disconnect, rust).build()
            Phase.Connected -> b.applyConnected(
                protocolLabel, downBps, upBps, totalDown, totalUp, connectedAt, showSpeed, chip,
                title, disconnect, rust,
            ).build()
            is Phase.Failed -> b.applyFailed(phase, colors, disconnect, rust).build()
        }
    }

    // Rust-first (3.4.54, op extra12b_notification_display):
    // display fields only; the config name never crosses (the
    // ConfigName chip keeps the Kotlin shorten below). Null,
    // malformed wire or fallback_kotlin=1 keeps the current
    // Kotlin display in every apply* branch.
    private fun rustDisplay(
        phase: Phase,
        downBps: Long,
        upBps: Long,
        totalDown: Long,
        totalUp: Long,
        connectedAt: Long,
        showSpeed: Boolean,
        chip: NotifChip,
    ): Map<String, String>? {
        val phaseName = when (phase) {
            is Phase.Connecting -> "connecting"
            Phase.Connected -> "connected"
            is Phase.Failed -> "failed"
        }
        val stageName = (phase as? Phase.Connecting)?.stage?.name ?: "Preparing"
        val retryable = (phase as? Phase.Failed)?.retryable ?: true
        val out = RustBrain.brainCall(
            "extra12b_notification_display",
            "phase=$phaseName\nstage=$stageName\ndownBps=$downBps\nupBps=$upBps" +
                "\ntotalDown=$totalDown\ntotalUp=$totalUp\nconnectedAtMs=$connectedAt" +
                "\nnowMs=${System.currentTimeMillis()}\nshowSpeed=${if (showSpeed) 1 else 0}" +
                "\nchip=${chip.name}\nretryable=${if (retryable) 1 else 0}",
        ) ?: return null
        val map = out.lineSequence().mapNotNull { line ->
            val i = line.indexOf('=')
            if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
        }.toMap()
        val valid = map["decision"] == "ok" && map["fallback_kotlin"] != "1" &&
            map["phase"] == phaseName &&
            map["progress"]?.toIntOrNull() in listOf(0, 25, 50, 75, 100) &&
            !map["downRate"].isNullOrBlank() && !map["upRate"].isNullOrBlank() &&
            !map["totalDownText"].isNullOrBlank() && !map["totalUpText"].isNullOrBlank() &&
            map["showSpeeds"] in listOf("0", "1") &&
            map["showChronometer"] in listOf("0", "1") &&
            map["retryAction"] in listOf("0", "1") &&
            map["chipKind"] in listOf("config_name", "on", "speed", "duration", "total") &&
            !map["elapsedShort"].isNullOrBlank() && map.containsKey("chipText")
        return if (valid) map else null
    }

    private fun NotificationCompat.Builder.applyConnecting(
        stage: Stage,
        protocolLabel: String,
        colors: Colors,
        disconnect: PendingIntent,
        rust: Map<String, String>?,
    ): NotificationCompat.Builder {
        val step = stage.ordinal.coerceIn(0, STAGE_COUNT)
        val progress = rust?.get("progress")?.toIntOrNull() ?: (step * SEGMENT_LEN)
        val stageText = ctx.getString(stageLabel(stage))

        val style = NotificationCompat.ProgressStyle()
            .setProgressSegments(
                listOf(colors.deep, colors.deep, colors.accent, colors.good)
                    .map { NotificationCompat.ProgressStyle.Segment(SEGMENT_LEN).setColor(it) },
            )
            .setProgressPoints(
                (1 until STAGE_COUNT).map { i ->
                    NotificationCompat.ProgressStyle.Point(i * SEGMENT_LEN).setColor(colors.accent)
                },
            )
            .setProgress(progress)
            .setProgressTrackerIcon(IconCompat.createWithResource(ctx, R.drawable.ic_bolt))
            .setProgressStartIcon(IconCompat.createWithResource(ctx, R.drawable.ic_home))
            .setProgressEndIcon(IconCompat.createWithResource(ctx, R.drawable.ic_public))

        return setContentText(stageText)
            .setStyle(style)

            .setShortCriticalText(ctx.getString(R.string.notif_chip_connecting))
            .setSubText(protocolLabel.takeIf { it.isNotBlank() }?.let(BidiText::ltr))
            .setShowWhen(false)
            .addAction(R.drawable.ic_close, ctx.getString(R.string.action_cancel), disconnect)
    }

    private fun NotificationCompat.Builder.applyConnected(
        protocolLabel: String,
        downBps: Long,
        upBps: Long,
        totalDown: Long,
        totalUp: Long,
        connectedAt: Long,
        showSpeed: Boolean,
        chip: NotifChip,
        configName: String,
        disconnect: PendingIntent,
        rust: Map<String, String>?,
    ): NotificationCompat.Builder {
        // Rust display above; when it is absent the pair formatter
        // (extra12_format_missing) is next, then plain Kotlin.
        val parts = if (rust != null) {
            fun split(v: String): Pair<String, String> {
                val i = v.lastIndexOf(' ')
                return if (i > 0) v.substring(0, i) to v.substring(i + 1) else v to ""
            }
            val d = split(rust.getValue("downRate"))
            val u = split(rust.getValue("upRate"))
            listOf(
                d.first, d.second, u.first, u.second,
                rust.getValue("totalDownText"), rust.getValue("totalUpText"),
            )
        } else {
            val (upRate, downRate) = formatSpeedPair(upBps, downBps)
            val (upText, downText) = formatVolumePair(totalUp, totalDown)
            listOf(
                downRate.first.latin(), downRate.second,
                upRate.first.latin(), upRate.second,
                downText.latin(), upText.latin(),
            )
        }
        val dl = parts[0]; val dlU = parts[1]
        val ul = parts[2]; val ulU = parts[3]
        val totalDownText = parts[4]; val totalUpText = parts[5]
        val chipLabel = when (rust?.get("chipKind")) {
            "on" -> ctx.getString(R.string.notif_chip_on)
            "speed", "duration", "total" ->
                BidiText.ltr(rust.getValue("chipText")).toString()
            else -> chipText(chip, showSpeed, "$dl$dlU", totalDown + totalUp, connectedAt, configName)
        }

        setShortCriticalText(chipLabel)
            .setSubText(protocolLabel.takeIf { it.isNotBlank() }?.let(BidiText::ltr))
            .addAction(R.drawable.ic_close, ctx.getString(R.string.action_disconnect), disconnect)
        val showSpeeds = rust?.get("showSpeeds")?.let { it == "1" } ?: showSpeed
        if (!showSpeeds) {
            return setContentText(ctx.getString(R.string.state_connected))
                .setShowWhen(false)
                .setUsesChronometer(false)
        }

        val speeds = BidiText.ltr(ctx.getString(R.string.notif_speeds, "$dl $dlU", "$ul $ulU"))
        val totals = ctx.getString(
            R.string.notif_totals,
            BidiText.ltr(totalDownText),
            BidiText.ltr(totalUpText),
        )
        val chronometer = rust?.get("showChronometer")?.let { it == "1" } ?: (connectedAt > 0)
        return setContentText(speeds)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$speeds\n$totals"))
            .setShowWhen(chronometer)
            .setWhen(connectedAt.takeIf { it > 0 } ?: System.currentTimeMillis())
            .setUsesChronometer(chronometer)
    }

    private fun chipText(
        chip: NotifChip,
        showSpeed: Boolean,
        downRate: String,
        totalBytes: Long,
        connectedAt: Long,
        configName: String,
    ): String = when {
        chip == NotifChip.ConfigName -> BidiText.auto(shorten(configName)).toString()
        !showSpeed || chip == NotifChip.None -> ctx.getString(R.string.notif_chip_on)
        chip == NotifChip.Speed -> BidiText.ltr("↓ $downRate").toString()
        chip == NotifChip.Duration -> BidiText.ltr(elapsedShort(connectedAt)).toString()
        else -> BidiText.ltr(formatBytes(totalBytes).latin()).toString()
    }

    private fun shorten(name: String): String {
        val trimmed = name.trim()
        if (trimmed.isEmpty()) return ctx.getString(R.string.app_name)
        return if (trimmed.length <= CHIP_MAX_CHARS) trimmed
        else trimmed.take(CHIP_MAX_CHARS - 1).trimEnd() + "…"
    }

    private fun elapsedShort(connectedAt: Long): String {
        if (connectedAt <= 0) return "0s"
        val seconds = ((System.currentTimeMillis() - connectedAt) / 1000).coerceAtLeast(0)
        return when {
            seconds < 60 -> "${seconds}s"
            seconds < 3600 -> "${seconds / 60}m"
            else -> "${seconds / 3600}h"
        }
    }

    private fun NotificationCompat.Builder.applyFailed(
        phase: Phase.Failed,
        colors: Colors,
        disconnect: PendingIntent,
        rust: Map<String, String>?,
    ): NotificationCompat.Builder {
        val reason = BidiText.auto(phase.reason)
        val b = setContentTitle(ctx.getString(R.string.notif_title_disconnected))
            .setContentText(reason)
            .setStyle(NotificationCompat.BigTextStyle().bigText(reason))
            .setShortCriticalText(ctx.getString(R.string.notif_chip_off))
            .setShowWhen(false)
            .setColor(colors.error)
        if (rust?.get("retryAction")?.let { it == "1" } ?: phase.retryable) {
            b.addAction(R.drawable.ic_sync, ctx.getString(R.string.action_retry), reconnect())
        }
        return b.addAction(R.drawable.ic_close, ctx.getString(R.string.action_disconnect), disconnect)
    }

    private fun openApp(): PendingIntent =
        PendingIntent.getActivity(
            ctx, REQ_OPEN, ctx.packageManager.getLaunchIntentForPackage(ctx.packageName),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

    private fun stopTunnel(): PendingIntent =
        PendingIntent.getService(
            ctx, REQ_STOP,
            Intent(ctx, ZedVpnService::class.java)
                .putExtra(VpnManager.EXTRA_COMMAND, VpnManager.CMD_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

    private fun reconnect(): PendingIntent =
        PendingIntent.getActivity(
            ctx, REQ_RETRY,
            LocalSecrets.connectIntent(ctx),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

    private fun stageLabel(stage: Stage): Int = when (stage) {
        Stage.Preparing -> R.string.notif_stage_preparing
        Stage.Interface -> R.string.notif_stage_interface
        Stage.Engine -> R.string.notif_stage_engine
        Stage.Tunnel -> R.string.notif_stage_tunnel
        Stage.Connected -> R.string.state_connected
    }

    companion object {
        private const val CHIP_MAX_CHARS = 10

        const val CHANNEL_ID = "zed_vpn"
        const val NOTIFICATION_ID = 1
        const val IKEV2_NOTIFICATION_ID = 2

        const val ACTION_CONNECT = "dev.cluvex.zedsecure.action.CONNECT"

        private const val REQ_OPEN = 0
        private const val REQ_STOP = 1
        private const val REQ_RETRY = 2

        private const val STAGE_COUNT = 4
        private const val SEGMENT_LEN = 25

        private val FALLBACK = Colors(
            accent = 0xFFC7F24E.toInt(),
            deep = 0xFF311B6B.toInt(),
            good = 0xFF7BE495.toInt(),
            error = 0xFFB3261E.toInt(),
            onAccent = 0xFF1A2200.toInt(),
            onDeep = 0xFFEFE8FF.toInt(),
            tileA = 0xFF15294A.toInt(),
            onTileA = 0xFFCFE1FF.toInt(),
            tileB = 0xFF2A2352.toInt(),
            onTileB = 0xFFDDD5FF.toInt(),
        )
    }
}
