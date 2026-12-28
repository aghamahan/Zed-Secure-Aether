package dev.cluvex.zedsecure.ui.map

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.cluvex.zedsecure.core.VpnManager
import dev.cluvex.zedsecure.data.map.WorldMap
import dev.cluvex.zedsecure.domain.model.ConnectionState
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.ic_info
import dev.cluvex.zedsecure.shared.resources.map_exit
import dev.cluvex.zedsecure.shared.resources.map_locating
import dev.cluvex.zedsecure.shared.resources.map_no_origin
import dev.cluvex.zedsecure.shared.resources.map_offline_here
import dev.cluvex.zedsecure.shared.resources.map_other_vpn
import dev.cluvex.zedsecure.shared.resources.map_ping
import dev.cluvex.zedsecure.shared.resources.map_sea_caspian
import dev.cluvex.zedsecure.shared.resources.map_sea_persian_gulf
import dev.cluvex.zedsecure.shared.resources.map_server
import dev.cluvex.zedsecure.shared.resources.map_subtitle
import dev.cluvex.zedsecure.shared.resources.map_title
import dev.cluvex.zedsecure.shared.resources.map_unknown
import dev.cluvex.zedsecure.shared.resources.map_vpn_warning
import dev.cluvex.zedsecure.shared.resources.map_you
import dev.cluvex.zedsecure.shared.resources.map_you_saved
import dev.cluvex.zedsecure.ui.format.ltrIsolate
import dev.cluvex.zedsecure.ui.theme.Personalization
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.jetbrains.compose.resources.painterResource
import org.jetbrains.compose.resources.stringResource

@Composable
fun MapScreen(
    contentPadding: PaddingValues,
    modifier: Modifier = Modifier,
    reduceMotion: Boolean = false,
    ipApiUrl: String = "",
    personalization: Personalization = Personalization.Default,

    savedOriginCode: String = "",
    savedOriginLabel: String = "",
    onRealLocation: (code: String, label: String) -> Unit = { _, _ -> },
    vm: MapViewModel = viewModel { MapViewModel() },
) {
    val status by VpnManager.status.collectAsStateWithLifecycle()
    val connected = status.state == ConnectionState.Connected

    val ownTunnel = status.state.isActive || status.state.isTransitioning

    var deviceVpn by remember { mutableStateOf(VpnManager.deviceVpnActive()) }
    dev.cluvex.zedsecure.ui.components.WhileStarted {
        while (true) {
            delay(VPN_POLL_MS)
            deviceVpn = withContext(Dispatchers.Default) { VpnManager.deviceVpnActive() }
        }
    }
    val vpnOn = ownTunnel || deviceVpn
    val countries by vm.countries.collectAsStateWithLifecycle()
    val info by vm.info.collectAsStateWithLifecycle()

    LaunchedEffect(ipApiUrl) { vm.preferredIpApiUrl = ipApiUrl.ifBlank { null } }

    val autoSession by dev.cluvex.zedsecure.core.AutoSelect.session.collectAsStateWithLifecycle()
    val exitGeneration = autoSession?.exitGeneration ?: 0

    LaunchedEffect(connected, status.sessionId, vpnOn, exitGeneration) { vm.refresh() }

    LaunchedEffect(vpnOn, info) {
        val code = info.countryCode
        if (!vpnOn && !info.underVpn && !info.loading && !code.isNullOrBlank()) {
            onRealLocation(code.uppercase(), locationLabel(info.city, info.country))
        }
    }

    val lookupIsExit = info.underVpn
    val originCode = when {
        vpnOn -> savedOriginCode
        lookupIsExit -> ""
        else -> info.countryCode.orEmpty()
    }
    val originLabel = when {
        vpnOn -> savedOriginLabel
        lookupIsExit -> ""
        else -> locationLabel(info.city, info.country)
    }
    val exitCode = if (vpnOn && lookupIsExit) info.countryCode.orEmpty() else ""
    val exitLabel = if (vpnOn && lookupIsExit) locationLabel(info.city, info.country) else ""
    val needsVpnOff = vpnOn && savedOriginCode.isBlank()

    val origin = WorldMap.anchorOf(countries, originCode)
        ?.let { MapPoint(it.first, it.second, originLabel, originCode.uppercase()) }
    val exit = WorldMap.anchorOf(countries, exitCode)
        ?.let { MapPoint(it.first, it.second, exitLabel, exitCode.uppercase()) }

    val persianGulf = stringResource(Res.string.map_sea_persian_gulf)
    val caspian = stringResource(Res.string.map_sea_caspian)
    val labels = remember(persianGulf, caspian) {
        listOf(
            seaCaption(persianGulf, lon = 51.8f, lat = 26.8f, widthDegrees = 6.5f),
            seaCaption(caspian, lon = 50.9f, lat = 41.6f, widthDegrees = 4.0f),
        )
    }

    if (dev.cluvex.zedsecure.ui.noir.Noir.active) {
        var showDetails by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf(false) }
        if (showDetails) {
            val details by vm.details.collectAsStateWithLifecycle()
            LaunchedEffect(connected, status.sessionId, exitGeneration) { vm.loadDetails() }
            dev.cluvex.zedsecure.ui.platform.BackHandler { showDetails = false }
            dev.cluvex.zedsecure.ui.components.ProvidePageBack({ showDetails = false }) {
                dev.cluvex.zedsecure.ui.noir.NoirToolsIpDetails(
                    contentPadding = contentPadding,
                    details = details,
                    originCode = originCode,
                    connected = connected,
                    serverName = status.serverName,
                    pingMs = info.pingMs,
                    onRefresh = {
                        vm.loadDetails(force = true)
                        vm.refresh(force = true)
                    },
                    modifier = modifier,
                )
            }
            return
        }
        dev.cluvex.zedsecure.ui.noir.NoirToolsMapLayout(
            contentPadding = contentPadding,
            modifier = modifier,
            countries = countries,
            origin = origin,
            exit = exit,
            labels = labels,
            reduceMotion = reduceMotion,
            vpnOn = vpnOn,
            connected = connected,
            info = info,
            originCode = originCode,
            originLabel = originLabel,
            exitCode = exitCode,
            exitLabel = exitLabel,
            savedOrigin = vpnOn && savedOriginCode.isNotBlank(),
            needsVpnOff = needsVpnOff,
            note = when {
                !vpnOn -> Res.string.map_offline_here
                deviceVpn && !ownTunnel && !needsVpnOff -> Res.string.map_other_vpn
                else -> null
            },
            serverName = status.serverName,
            onRefresh = { vm.refresh(force = true) },
            onDetails = { showDetails = true },
        )
        return
    }
}

private fun seaCaption(text: String, lon: Float, lat: Float, widthDegrees: Float): MapLabel {
    val (x, y) = WorldMap.gridOf(lon, lat)
    return MapLabel(x, y, text, span = widthDegrees / 360f * WorldMap.WIDTH)
}

private fun locationLabel(city: String?, country: String?): String = listOfNotNull(
    city?.takeIf { it.isNotBlank() },
    country?.takeIf { it.isNotBlank() },
).joinToString(", ")

private const val VPN_POLL_MS = 2_000L
