@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SheetValue
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.domain.config.AetherProfile
import dev.cluvex.zedsecure.domain.config.PsiphonRegions
import dev.cluvex.zedsecure.domain.config.UsStates
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.components.PickerField
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import org.jetbrains.compose.resources.stringResource

@Composable
fun AetherSheet(
    initial: AetherProfile? = null,
    initialName: String = "",
    onDismiss: () -> Unit,
    onSave: (name: String, AetherProfile) -> Unit,
) {
    val start = initial ?: AetherProfile()
    var name by remember { mutableStateOf(initialName) }
    var protocol by remember { mutableStateOf(start.protocol) }
    var protocolExplicit by remember { mutableStateOf(start.protocolExplicit) }
    var transport by remember { mutableStateOf(start.transport) }
    var scanMode by remember { mutableStateOf(start.scanMode) }
    var noize by remember { mutableStateOf(start.noize) }
    var ipVersion by remember { mutableStateOf(start.ipVersion) }
    var perfProfile by remember { mutableStateOf(start.perfProfile) }
    var endpoint by remember { mutableStateOf(start.endpoint) }
    var exitCountry by remember { mutableStateOf(start.exitCountry) }
    var usState by remember { mutableStateOf(start.usState) }
    var usStateStrict by remember { mutableStateOf(start.usStateStrict) }
    var outerPeer by remember { mutableStateOf(start.wiwOuterPeer) }
    var innerPeer by remember { mutableStateOf(start.wiwInnerPeer) }
    var fragment by remember { mutableStateOf(start.fragment) }
    var utlsProfile by remember { mutableStateOf(start.utlsProfile) }
    var ech by remember { mutableStateOf(start.ech) }
    var quickReconnect by remember { mutableStateOf(start.quickReconnect) }
    var routeBlock by remember { mutableStateOf(start.routeBlock) }
    var routeDirect by remember { mutableStateOf(start.routeDirect) }
    var team by remember { mutableStateOf(start.team) }
    var accessToken by remember { mutableStateOf(start.accessToken) }
    var accessClientId by remember { mutableStateOf(start.accessClientId) }
    var accessClientSecret by remember { mutableStateOf(start.accessClientSecret) }
    var gatewayProxy by remember { mutableStateOf(start.gatewayProxy) }
    var logLevel by remember { mutableStateOf(start.logLevel) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberBottomSheetState(SheetValue.Hidden, setOf(SheetValue.Hidden, SheetValue.Expanded)),
    ) {
        Column(
            Modifier
                .fillMaxWidth()
                .appVerticalScroll(rememberScrollState())
                .imePadding()
                .padding(start = 20.dp, end = 20.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                stringResource(Res.string.aether_add_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
            Text(
                stringResource(Res.string.aether_add_body),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Field(name, { name = it }, stringResource(Res.string.manual_remark))
            PickerField(
                label = stringResource(Res.string.aether_protocol),
                options = listOf(
                    AetherProfile.PROTOCOL_MASQUE to "MASQUE / WARP",
                    AetherProfile.PROTOCOL_WG to "WireGuard / WARP",
                    AetherProfile.PROTOCOL_GOOL to "WARP-in-WARP (gool)",
                ),
                selected = protocol,
                onSelect = { if (it != protocol) protocolExplicit = true; protocol = it }, // 3.4.25: re-picking same protocol is not an explicit override
            )
            if (protocol == AetherProfile.PROTOCOL_MASQUE) {
                PickerField(
                    label = stringResource(Res.string.aether_transport),
                    options = listOf(
                        AetherProfile.TRANSPORT_H3 to "HTTP/3 (QUIC)",
                        AetherProfile.TRANSPORT_H2 to "HTTP/2",
                    ),
                    selected = transport,
                    onSelect = { transport = it },
                )
                if (transport == AetherProfile.TRANSPORT_H2) {
                    Toggle(stringResource(Res.string.aether_fragment), fragment) { fragment = it }
                }
            }
            PickerField(
                label = stringResource(Res.string.aether_scan),
                options = AetherProfile.SCAN_MODES.map { it to it.replaceFirstChar { c -> c.uppercase() } },
                selected = scanMode,
                onSelect = { scanMode = it },
            )
            PickerField(
                label = stringResource(Res.string.aether_noize),
                options = AetherProfile.NOIZE_PROFILES.map { it to it.replaceFirstChar { c -> c.uppercase() } },
                selected = noize,
                onSelect = { noize = it },
            )
            PickerField(
                label = stringResource(Res.string.aether_ip),
                options = listOf(
                    AetherProfile.IP_DUAL to "IPv4 + IPv6",
                    AetherProfile.IP_V4 to "IPv4",
                    AetherProfile.IP_V6 to "IPv6",
                ),
                selected = ipVersion,
                onSelect = { ipVersion = it },
            )
            PickerField(
                label = stringResource(Res.string.aether_perf),
                options = listOf(
                    AetherProfile.PERF_LOW to stringResource(Res.string.aether_perf_low),
                    AetherProfile.PERF_MEDIUM to stringResource(Res.string.aether_perf_medium),
                    AetherProfile.PERF_HIGH to stringResource(Res.string.aether_perf_high),
                ),
                selected = perfProfile,
                onSelect = { perfProfile = it },
            )
            PickerField(
                label = stringResource(Res.string.aether_exit_country),
                options = listOf(
                    AetherProfile.EXIT_ANY to stringResource(Res.string.aether_exit_any),
                    AetherProfile.EXIT_ANY_NOT_IR to stringResource(Res.string.aether_exit_any_not_ir),
                ) + PsiphonRegions.CODES
                    .sortedBy { countryName(it).lowercase() }
                    .map { it to "${countryName(it)} ($it)" },
                selected = exitCountry,
                onSelect = { exitCountry = it },
            )
            if (AetherProfile.goolNat64Country(
                    start.copy(
                        protocol = protocol,
                        protocolExplicit = protocolExplicit,
                        exitCountry = exitCountry,
                        team = team,
                    ),
                ) != null
            ) {
                // Visible, never silent: this exit runs the core
                // gool+nat64 method, not plain MASQUE (3.4.17).
                Text(
                    stringResource(Res.string.aether_gool_nat64_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (exitCountry.isNotBlank()) {
                Text(
                    stringResource(Res.string.aether_exit_country_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (exitCountry == "US") {
                PickerField(
                    label = stringResource(Res.string.aether_us_state),
                    options = listOf(
                        "" to stringResource(Res.string.aether_us_state_any),
                    ) + UsStates.STATES.map { it.code to "${it.name} (${it.code})" },
                    selected = usState,
                    onSelect = { usState = it },
                )
                Text(
                    stringResource(Res.string.aether_us_state_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (usState.isNotBlank()) {
                    Toggle(
                        stringResource(Res.string.aether_us_state_strict),
                        usStateStrict,
                    ) { usStateStrict = it }
                }
            }
            Field(endpoint, { endpoint = it }, stringResource(Res.string.aether_endpoint))
            if (protocol == AetherProfile.PROTOCOL_GOOL) {
                Field(outerPeer, { outerPeer = it }, stringResource(Res.string.aether_outer_peer))
                Field(innerPeer, { innerPeer = it }, stringResource(Res.string.aether_inner_peer))
            }
            PickerField(
                label = stringResource(Res.string.aether_utls),
                options = listOf(
                    AetherProfile.UTLS_FIREFOX to "Small fragments",
                    AetherProfile.UTLS_CHROME to "Larger fragments",
                    AetherProfile.UTLS_RANDOM to "Random fragments",
                ),
                selected = utlsProfile,
                onSelect = { utlsProfile = it },
            )
            Text(
                stringResource(Res.string.aether_utls_note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Toggle(stringResource(Res.string.aether_ech), ech) { ech = it }
            Toggle(stringResource(Res.string.aether_quick_reconnect), quickReconnect) { quickReconnect = it }
            Field(routeBlock, { routeBlock = it }, stringResource(Res.string.aether_route_block), minLines = 2)
            Field(routeDirect, { routeDirect = it }, stringResource(Res.string.aether_route_direct), minLines = 2)

            Text(
                stringResource(Res.string.aether_zero_trust),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Field(team, { team = it }, stringResource(Res.string.aether_team))
            if (team.isNotBlank()) {
                Field(accessToken, { accessToken = it }, stringResource(Res.string.aether_access_token))
                Field(accessClientId, { accessClientId = it }, stringResource(Res.string.aether_access_client_id))
                Field(accessClientSecret, { accessClientSecret = it }, stringResource(Res.string.aether_access_client_secret))
                Toggle(stringResource(Res.string.aether_gateway), gatewayProxy) { gatewayProxy = it }
            }
            PickerField(
                label = stringResource(Res.string.aether_log_level),
                options = listOf("error", "warn", "info", "debug").map { it to it },
                selected = logLevel,
                onSelect = { logLevel = it },
            )
            Button(
                onClick = {
                    onSave(
                        name.trim(),
                        start.copy(
                            protocol = protocol,
                            protocolExplicit = protocolExplicit,
                            transport = transport,
                            scanMode = scanMode,
                            noize = noize,
                            ipVersion = ipVersion,
                            endpoint = endpoint.trim(),
                            exitCountry = exitCountry,
                            usState = if (exitCountry == "US") usState else "",
                            usStateStrict = exitCountry == "US" && usState.isNotBlank() && usStateStrict,
                            wiwOuterPeer = outerPeer.trim(),
                            wiwInnerPeer = innerPeer.trim(),
                            fragment = fragment,
                            utlsProfile = utlsProfile,
                            ech = ech,
                            tlsVerify = true,
                            perfProfile = perfProfile,
                            quickReconnect = quickReconnect,
                            routeBlock = routeBlock.trim(),
                            routeDirect = routeDirect.trim(),
                            team = team.trim(),
                            accessToken = accessToken.trim(),
                            accessClientId = accessClientId.trim(),
                            accessClientSecret = accessClientSecret.trim(),
                            gatewayProxy = gatewayProxy,
                            logLevel = logLevel,
                        ),
                    )
                },
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Text(stringResource(Res.string.action_save), fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun Field(
    value: String,
    onChange: (String) -> Unit,
    label: String,
    minLines: Int = 1,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = minLines == 1,
        minLines = minLines,
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun Toggle(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(label, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}
