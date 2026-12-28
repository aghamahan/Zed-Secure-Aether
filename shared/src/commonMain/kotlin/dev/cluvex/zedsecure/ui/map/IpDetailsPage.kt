package dev.cluvex.zedsecure.ui.map

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import dev.cluvex.zedsecure.data.net.IpDetails
import dev.cluvex.zedsecure.ui.noir.NoirToolsIpDetails

@Composable
internal fun IpDetailsPage(
    contentPadding: PaddingValues,
    details: IpDetails,
    originCode: String,
    connected: Boolean,
    serverName: String?,
    pingMs: Int?,
    onRefresh: () -> Unit,
    modifier: Modifier = Modifier,
) {
    NoirToolsIpDetails(
        contentPadding = contentPadding,
        details = details,
        originCode = originCode,
        connected = connected,
        serverName = serverName,
        pingMs = pingMs,
        onRefresh = onRefresh,
        modifier = modifier,
    )
}
