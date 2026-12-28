@file:OptIn(androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class)

package dev.cluvex.zedsecure.ui.speedtest

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.cluvex.zedsecure.core.VpnManager
import dev.cluvex.zedsecure.data.net.SpeedTestEngine
import dev.cluvex.zedsecure.data.net.speedTestBudgetMb
import dev.cluvex.zedsecure.data.net.SpeedTestPhase
import dev.cluvex.zedsecure.data.net.SpeedSample
import dev.cluvex.zedsecure.domain.model.ConnectionState
import dev.cluvex.zedsecure.ui.components.PageHeader
import dev.cluvex.zedsecure.ui.format.ltrIsolate
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.painterResource
import org.jetbrains.compose.resources.stringResource
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import kotlin.math.roundToInt
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll

@Composable
fun SpeedTestScreen(
    contentPadding: PaddingValues,
    modifier: Modifier = Modifier,

    unsupported: Boolean = false,
) {
    val status by VpnManager.status.collectAsStateWithLifecycle()
    val connected = status.state == ConnectionState.Connected

    val socksPort = if (connected) VpnManager.activeSocksPort else null
    val viaDefaultRoute = connected && socksPort == null

    var saveData by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf(false) }
    val engine = remember(connected, socksPort, saveData) {
        SpeedTestEngine(socksPort, dataLimitBytes = if (saveData) SpeedTestEngine.SAVER_LIMIT_BYTES else null)
    }
    val st by engine.state.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var job by remember(engine) { mutableStateOf<Job?>(null) }

    DisposableEffect(engine) {
        onDispose {
            engine.cancel()
            job?.cancel()
        }
    }

    if (dev.cluvex.zedsecure.ui.noir.Noir.active) {
        dev.cluvex.zedsecure.ui.noir.NoirToolsSpeedTest(
            st = st,
            contentPadding = contentPadding,
            modifier = modifier,
            connected = connected,
            viaDefaultRoute = viaDefaultRoute,
            unsupported = unsupported,
            saveData = saveData,
            onSaveData = { saveData = it },
            onStart = { job = scope.launch { engine.run() } },
            onStop = { engine.cancel() },
        )
        return
    }
}
