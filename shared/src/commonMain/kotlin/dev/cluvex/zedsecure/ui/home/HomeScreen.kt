@file:OptIn(
    androidx.compose.material3.ExperimentalMaterial3Api::class,
    androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class,
)

package dev.cluvex.zedsecure.ui.home

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.cluvex.zedsecure.data.net.NetworkInfo
import dev.cluvex.zedsecure.data.net.NetworkInfoRepository
import dev.cluvex.zedsecure.domain.model.ConnectionState
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.connection.ConnectionViewModel
import dev.cluvex.zedsecure.ui.theme.ZedCyan
import dev.cluvex.zedsecure.ui.theme.ZedHotPink
import dev.cluvex.zedsecure.ui.theme.ZedLime
import dev.cluvex.zedsecure.ui.theme.ZedViolet
import kotlin.math.cos
import kotlin.math.sin
import kotlin.random.Random
import androidx.compose.animation.core.withInfiniteAnimationFrameNanos

@Composable
fun HomeScreen(
    connectionVm: ConnectionViewModel,
    contentPadding: PaddingValues,

    exitGeneration: Int = 0,
    onToggleConnection: () -> Unit,
    onBrowseConfigs: () -> Unit,
    onSecretUnlocked: () -> Unit,
    modifier: Modifier = Modifier,
    lockedNote: String? = null,
    localProxyAddress: String? = null,
    reduceMotion: Boolean = false,

    showConnectionInfo: Boolean = true,

    ipApiUrl: String = "",

    delayTestUrl: String = "",

    showLocation: Boolean = false,
    originCode: String = "",
    homeVm: HomeViewModel = viewModel { HomeViewModel() },
    noirActive: dev.cluvex.zedsecure.ui.noir.NoirActiveServer? = null,
    noirPicks: List<dev.cluvex.zedsecure.ui.noir.NoirServerPick> = emptyList(),
    onPickServer: (String) -> Unit = {},
    onOpenSpeedTest: (() -> Unit)? = null,
    onOpenMap: (() -> Unit)? = null,
) {
    // 3.4.37: keep the State holder; per-second metrics are read only
    // in leaf scopes inside NoirHome, not by the whole home screen.
    val uiState = connectionVm.ui.collectAsStateWithLifecycle()
    // 3.4.60: actually defer the reads (the comment above promised
    // this, but `val ui by uiState` read the whole Status here, so
    // every per-second metrics tick recomposed the home screen).
    val live by remember(uiState) {
        derivedStateOf { uiState.value.state == ConnectionState.Connected }
    }
    val sessionId by remember(uiState) { derivedStateOf { uiState.value.sessionId } }
    val held by homeVm.info.collectAsStateWithLifecycle()

    val exitKey = NetworkInfoRepository.exitKey(sessionId, exitGeneration)
    val locating = live && showConnectionInfo
    val blank = remember(locating) { NetworkInfo(loading = locating, pingLoading = locating, placeLoading = locating) }
    val info = held.takeIf { it.exitKey == exitKey } ?: blank

    LaunchedEffect(live, exitKey, showConnectionInfo, ipApiUrl, delayTestUrl) {
        homeVm.preferredIpApiUrl = ipApiUrl.ifBlank { null }
        homeVm.preferredDelayUrl = delayTestUrl.ifBlank { null }
        if (locating) homeVm.refresh(settleDelayMs = 300, exitKey = exitKey) else homeVm.clear()
    }

    var burst by remember { mutableIntStateOf(0) }

    var laser by remember { mutableIntStateOf(0) }

    var statusTaps by remember { mutableIntStateOf(0) }
    var statusLastTap by remember { mutableLongStateOf(0L) }
    var showLogs by remember { mutableStateOf(false) }
    var logsOnSites by remember { mutableStateOf(false) }
    val haptics = LocalHapticFeedback.current

    Box(modifier.fillMaxSize()) {
        val budget = dev.cluvex.zedsecure.ui.theme.LocalMotionBudget.current
        dev.cluvex.zedsecure.ui.noir.NoirHome(
            uiState = uiState,
            info = info,
            active = noirActive,
            picks = noirPicks,
            showLocation = showLocation,
            lockedNote = lockedNote,
            localProxyAddress = localProxyAddress,
            showConnectionInfo = showConnectionInfo,
            animate = !reduceMotion && budget != dev.cluvex.zedsecure.ui.theme.MotionBudget.Paused,
            contentPadding = contentPadding,
            onToggleConnection = onToggleConnection,
            onBrowseConfigs = onBrowseConfigs,
            onPickServer = onPickServer,
            onOpenSpeedTest = onOpenSpeedTest,
            onOpenMap = onOpenMap,
            onRefreshInfo = remember(homeVm) { { homeVm.refresh(force = true) } },
            onSecretUnlocked = onSecretUnlocked,
            onShowLogs = remember { { logsOnSites = false; showLogs = true } },
            onShowSites = remember { { logsOnSites = true; showLogs = true } },
            onBurst = remember(haptics) {
                { burst++; haptics.performHapticFeedback(HapticFeedbackType.LongPress) }
            },
            onStatusTap = {
                val now = System.currentTimeMillis()
                statusTaps = if (now - statusLastTap < TAP_WINDOW_MS) statusTaps + 1 else 1
                statusLastTap = now
                if (statusTaps >= 3) {
                    statusTaps = 0
                    haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                    laser++
                }
            },
            originCode = originCode,
            onRefreshPing = remember(homeVm) { { homeVm.refreshPing() } },
        )
        ParticleBurst(trigger = burst)
        dev.cluvex.zedsecure.ui.easteregg.LaserBounce(
            trigger = laser,
            color = MaterialTheme.colorScheme.primary,
            reduceMotion = reduceMotion,
        )
    }
    if (showLogs) LogSheet(onDismiss = { showLogs = false }, startOnSites = logsOnSites)
}

private const val TAP_WINDOW_MS = 1_200L

internal fun faultTitle(c: dev.cluvex.zedsecure.core.ConnectionFault.Cause) = when (c) {
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.PortBusy -> Res.string.fault_port_busy
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Config -> Res.string.fault_config
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Timeout -> Res.string.fault_timeout
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.ServerClosed -> Res.string.fault_server_closed
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Refused -> Res.string.fault_refused
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Reset -> Res.string.fault_reset
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Unreachable -> Res.string.fault_unreachable
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.DnsFailed -> Res.string.fault_dns
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.TlsHandshake -> Res.string.fault_tls
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Certificate -> Res.string.fault_certificate
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Reality -> Res.string.fault_reality
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Auth -> Res.string.fault_auth
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.ServerKeyChanged -> Res.string.fault_server_key
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.ServerKeyMismatch -> Res.string.fault_server_key_mismatch
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Transport -> Res.string.fault_transport
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Unknown -> Res.string.fault_unknown
}

internal fun faultHint(c: dev.cluvex.zedsecure.core.ConnectionFault.Cause) = when (c) {
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.PortBusy -> Res.string.fault_port_busy_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Config -> Res.string.fault_config_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Timeout -> Res.string.fault_timeout_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.ServerClosed -> Res.string.fault_server_closed_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Refused -> Res.string.fault_refused_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Reset -> Res.string.fault_reset_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Unreachable -> Res.string.fault_unreachable_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.DnsFailed -> Res.string.fault_dns_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.TlsHandshake -> Res.string.fault_tls_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Certificate -> Res.string.fault_certificate_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Reality -> Res.string.fault_reality_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Auth -> Res.string.fault_auth_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.ServerKeyChanged -> Res.string.fault_server_key_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.ServerKeyMismatch -> Res.string.fault_server_key_mismatch_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Transport -> Res.string.fault_transport_hint
    dev.cluvex.zedsecure.core.ConnectionFault.Cause.Unknown -> Res.string.fault_unknown
}


private class BurstParticle(
    var x: Float,
    var y: Float,
    var vx: Float,
    var vy: Float,
    val color: Color,
    val radius: Float,
    val square: Boolean,
    var life: Float = 1f,
)

@Composable
internal fun ParticleBurst(trigger: Int) {
    val colors = listOf(ZedViolet, ZedHotPink, ZedLime, ZedCyan)
    val particles = remember { mutableStateListOf<BurstParticle>() }
    var tick by remember { mutableLongStateOf(0L) }
    var canvas by remember { mutableStateOf(Size.Zero) }

    LaunchedEffect(trigger) {
        if (trigger == 0) return@LaunchedEffect

        var guard = 0
        while (canvas == Size.Zero && guard < 5) {
            withInfiniteAnimationFrameNanos { }
            guard++
        }
        if (canvas == Size.Zero) return@LaunchedEffect
        val cx = canvas.width / 2f
        val cy = canvas.height * 0.42f
        repeat(56) {
            val angle = Random.nextFloat() * (2f * Math.PI.toFloat())
            val speed = 8f + Random.nextFloat() * 20f
            particles += BurstParticle(
                x = cx,
                y = cy,
                vx = cos(angle) * speed,
                vy = sin(angle) * speed - 8f,
                color = colors[Random.nextInt(colors.size)],
                radius = 7f + Random.nextFloat() * 11f,
                square = Random.nextBoolean(),
            )
        }
        var last = 0L
        while (particles.isNotEmpty()) {
            withInfiniteAnimationFrameNanos { now ->
                val step = if (last == 0L) 1f else ((now - last) / 16_666_666f).coerceIn(0f, 3f)
                last = now
                particles.forEach { p ->
                    p.vy += 0.9f * step
                    p.vx *= 1f - 0.02f * step
                    p.x += p.vx * step
                    p.y += p.vy * step
                    p.life -= 0.014f * step
                }
                particles.removeAll { it.life <= 0f || it.y > canvas.height + 60f }
                tick = now
            }
        }
    }

    Canvas(
        Modifier
            .fillMaxSize()
            .onSizeChanged { canvas = Size(it.width.toFloat(), it.height.toFloat()) },
    ) {
        tick
        particles.forEach { p ->
            val color = p.color.copy(alpha = p.life.coerceIn(0f, 1f))
            if (p.square) {
                drawRect(
                    color = color,
                    topLeft = Offset(p.x - p.radius / 2f, p.y - p.radius / 2f),
                    size = Size(p.radius, p.radius),
                )
            } else {
                drawCircle(color = color, radius = p.radius / 2f, center = Offset(p.x, p.y))
            }
        }
    }
}

