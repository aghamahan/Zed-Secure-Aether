@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package dev.cluvex.zedsecure.ui.home

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.cluvex.zedsecure.core.ConnSite
import dev.cluvex.zedsecure.core.ConnectionFeed
import dev.cluvex.zedsecure.core.LogBus
import dev.cluvex.zedsecure.core.LogEntry
import dev.cluvex.zedsecure.core.LogSource
import dev.cluvex.zedsecure.core.VpnManager
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.action_cancel
import dev.cluvex.zedsecure.shared.resources.ic_content_paste
import dev.cluvex.zedsecure.shared.resources.ic_delete
import dev.cluvex.zedsecure.shared.resources.ic_ios_share
import dev.cluvex.zedsecure.shared.resources.ic_keyboard_arrow_down
import dev.cluvex.zedsecure.shared.resources.ic_search
import dev.cluvex.zedsecure.shared.resources.logs_clear
import dev.cluvex.zedsecure.shared.resources.logs_copied
import dev.cluvex.zedsecure.shared.resources.logs_copy
import dev.cluvex.zedsecure.shared.resources.logs_empty
import dev.cluvex.zedsecure.shared.resources.logs_jump_latest
import dev.cluvex.zedsecure.shared.resources.logs_no_match
import dev.cluvex.zedsecure.shared.resources.logs_search
import dev.cluvex.zedsecure.shared.resources.logs_share
import dev.cluvex.zedsecure.shared.resources.logs_sites
import dev.cluvex.zedsecure.shared.resources.logs_sites_search
import dev.cluvex.zedsecure.shared.resources.logs_source_all
import dev.cluvex.zedsecure.shared.resources.logs_source_app
import dev.cluvex.zedsecure.shared.resources.logs_title
import dev.cluvex.zedsecure.ui.noir.NoirIcons
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import dev.cluvex.zedsecure.ui.platform.draggableHorizontalScroll
import dev.cluvex.zedsecure.ui.platform.mouseDragScrollVertical
import dev.cluvex.zedsecure.ui.platform.rememberAppSheetState
import dev.cluvex.zedsecure.domain.model.NoirFont
import dev.cluvex.zedsecure.ui.noir.Noir
import dev.cluvex.zedsecure.ui.noir.NoirChip
import dev.cluvex.zedsecure.ui.noir.NoirIconButton
import dev.cluvex.zedsecure.ui.noir.NoirSearchField
import dev.cluvex.zedsecure.ui.noir.NoirShapes
import dev.cluvex.zedsecure.ui.noir.NoirSheet
import dev.cluvex.zedsecure.ui.noir.NoirType
import dev.cluvex.zedsecure.ui.theme.geistMonoFamily
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.StringResource
import org.jetbrains.compose.resources.painterResource
import org.jetbrains.compose.resources.stringResource

private fun sourceOfKind(kind: String?): LogSource? = when (kind) {
    VpnManager.KIND_XRAY -> LogSource.Xray
    VpnManager.KIND_SINGBOX -> LogSource.SingBox
    VpnManager.KIND_TOR -> LogSource.Tor
    VpnManager.KIND_PSIPHON -> LogSource.Psiphon
    VpnManager.KIND_GEPH -> LogSource.Geph
    VpnManager.KIND_DNS_TUNNEL -> LogSource.DnsTunnel
    VpnManager.KIND_MASTERDNS -> LogSource.MasterDns
    VpnManager.KIND_SSH -> LogSource.Ssh
    VpnManager.KIND_OPENCONNECT -> LogSource.OpenConnect
    VpnManager.KIND_IKEV2 -> LogSource.Ikev2
    VpnManager.KIND_SNISPOOF -> LogSource.SniSpoof
    else -> null
}

@Composable
private fun sourceName(source: LogSource): String = when (source) {
    LogSource.Xray -> "Xray"
    LogSource.SingBox -> "sing-box"
    LogSource.Tor -> "Tor"
    LogSource.Psiphon -> "Psiphon"
    LogSource.Geph -> "Geph"
    LogSource.DnsTunnel -> "DNSTT · VayDNS"
    LogSource.MasterDns -> "MasterDNS"
    LogSource.Ssh -> "SSH"
    LogSource.OpenConnect -> "OpenConnect"
    LogSource.Ikev2 -> "IKEv2"
    LogSource.SniSpoof -> "SNI-Spoof"
    LogSource.Tun -> "TUN"
    LogSource.App -> stringResource(Res.string.logs_source_app)
}

private fun sourceColor(source: LogSource, dark: Boolean): Color = when (source) {
    LogSource.Xray -> if (dark) Color(0xFF6D7CFF) else Color(0xFF6155F5)
    LogSource.SingBox -> if (dark) Color(0xFFFF9230) else Color(0xFFE07A10)
    LogSource.Tor -> if (dark) Color(0xFFDB34F2) else Color(0xFFB028C8)
    LogSource.Psiphon -> if (dark) Color(0xFF30D158) else Color(0xFF248A3D)
    LogSource.Geph -> if (dark) Color(0xFF64D2FF) else Color(0xFF0A84FF)
    LogSource.DnsTunnel -> if (dark) Color(0xFF00D2E0) else Color(0xFF0097A7)
    LogSource.MasterDns -> if (dark) Color(0xFF00DAC3) else Color(0xFF00897B)
    LogSource.Ssh -> if (dark) Color(0xFFB0B0B5) else Color(0xFF636366)
    LogSource.OpenConnect -> if (dark) Color(0xFF0091FF) else Color(0xFF0071D6)
    LogSource.Ikev2 -> if (dark) Color(0xFF3CD3FE) else Color(0xFF0085B2)
    LogSource.SniSpoof -> if (dark) Color(0xFFFF375F) else Color(0xFFD70040)
    LogSource.Tun -> if (dark) Color(0xFFB78A66) else Color(0xFF8B6748)
    LogSource.App -> if (dark) Color(0xFF98989D) else Color(0xFF6E6E73)
}

@Composable
fun LogSheet(onDismiss: () -> Unit, startOnSites: Boolean = false) {
    if (Noir.active) {
        NoirSheet(onDismiss = onDismiss, sheetState = rememberAppSheetState(), scrollable = false) {
            LogPanel(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, bottom = 8.dp), fill = false, startOnSites = startOnSites)
        }
        return
    }
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = rememberAppSheetState()) {
        LogPanel(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, bottom = 20.dp), fill = false, startOnSites = startOnSites)
    }
}

private const val SITES_TAB = "sites"

@Composable
fun LogPanel(modifier: Modifier, fill: Boolean, showTitle: Boolean = true, startOnSites: Boolean = false) {
    val platform = LocalPlatform.current
    val logsCopied = stringResource(Res.string.logs_copied)
    val entries by LogBus.entries.collectAsStateWithLifecycle()
    val sites by ConnectionFeed.sites.collectAsStateWithLifecycle()

    DisposableEffect(Unit) {
        LogBus.attach()
        ConnectionFeed.attach()
        onDispose {
            ConnectionFeed.detach()
            LogBus.detach()
        }
    }
    val activeKind by VpnManager.activeKind.collectAsStateWithLifecycle()
    val sessionSource = sourceOfKind(activeKind)
    var picked by rememberSaveable { mutableStateOf(if (startOnSites) SITES_TAB else sessionSource?.name ?: "") }
    var query by rememberSaveable { mutableStateOf("") }
    val sitesMode = picked == SITES_TAB
    val shownSites = remember(sites, query, sitesMode) {
        if (sitesMode) sites.filter { connMatches(it, query) } else emptyList()
    }
    val listState = rememberLazyListState()
    val scope = rememberCoroutineScope()

    val counts = remember(entries) { entries.groupingBy { it.source }.eachCount() }
    val sources = remember(counts, sessionSource) {
        LogSource.entries.filter { (counts[it] ?: 0) > 0 || it == sessionSource }
    }
    val selected = LogSource.entries.firstOrNull { it.name == picked }
    val shown = remember(entries, selected, query) {
        val needle = query.trim()
        entries.filter { e ->
            (selected == null || e.source == selected) && (needle.isEmpty() || e.text.contains(needle, ignoreCase = true))
        }
    }
    val atBottom by remember { derivedStateOf { !listState.canScrollForward } }
    LaunchedEffect(shown.size, picked) {
        if (shown.isNotEmpty() && atBottom) listState.scrollToItem(shown.lastIndex)
    }
    val exportText = { if (sitesMode) connExport(shownSites) else shown.joinToString("\n") { LogBus.render(it) } }
    val clearShown = { if (sitesMode) ConnectionFeed.clear() else LogBus.clear() }

    if (Noir.active) {
        NoirLogBody(
            modifier = modifier,
            fill = fill,
            showTitle = showTitle,
            total = entries.size,
            shown = shown,
            sources = sources,
            counts = counts,
            selected = selected,
            query = query,
            onQuery = { query = it },
            onPick = { picked = it },
            listState = listState,
            atBottom = atBottom,
            onJump = { scope.launch { listState.scrollToItem(shown.lastIndex) } },
            onCopy = {
                platform.copyToClipboard(exportText())
                platform.toast(logsCopied)
            },
            onShare = { platform.shareText(exportText()) },
            onClear = clearShown,
            sitesMode = sitesMode,
            sites = shownSites,
            siteCount = sites.size,
        )
        return
    }
}

@Composable
private fun NoirLogBody(
    modifier: Modifier,
    fill: Boolean,
    showTitle: Boolean,
    total: Int,
    shown: List<LogEntry>,
    sources: List<LogSource>,
    counts: Map<LogSource, Int>,
    selected: LogSource?,
    query: String,
    onQuery: (String) -> Unit,
    onPick: (String) -> Unit,
    listState: LazyListState,
    atBottom: Boolean,
    onJump: () -> Unit,
    onCopy: () -> Unit,
    onShare: () -> Unit,
    onClear: () -> Unit,
    sitesMode: Boolean,
    sites: List<ConnSite>,
    siteCount: Int,
) {
    val c = Noir.colors
    Column(modifier) {
        Row(
            Modifier.fillMaxWidth().padding(bottom = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (showTitle) {
                Text(
                    stringResource(Res.string.logs_title),
                    style = NoirType.title(24.sp),
                    color = c.text,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
            } else {
                Spacer(Modifier.weight(1f))
            }
            NoirIconButton(
                icon = NoirIcons.Copy,
                label = stringResource(Res.string.logs_copy),
                onClick = onCopy,
                size = 40.dp,
                iconSize = 18.dp,
            )
            NoirIconButton(
                icon = NoirIcons.Share,
                label = stringResource(Res.string.logs_share),
                onClick = onShare,
                size = 40.dp,
                iconSize = 18.dp,
            )
            NoirIconButton(
                icon = NoirIcons.Trash,
                label = stringResource(Res.string.logs_clear),
                onClick = onClear,
                size = 40.dp,
                iconSize = 18.dp,
                tint = c.bad,
            )
        }
        NoirSearchField(
            value = query,
            onValueChange = onQuery,
            placeholder = stringResource(if (sitesMode) Res.string.logs_sites_search else Res.string.logs_search),
            clearLabel = stringResource(Res.string.action_cancel),
        )
        Row(
            Modifier.fillMaxWidth().draggableHorizontalScroll(rememberScrollState()).padding(vertical = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            NoirChip(
                label = stringResource(Res.string.logs_source_all),
                selected = selected == null && !sitesMode,
                onClick = { onPick("") },
                count = total,
            )
            NoirChip(
                label = stringResource(Res.string.logs_sites),
                selected = sitesMode,
                onClick = { onPick(SITES_TAB) },
                count = siteCount,
            )
            sources.forEach { src ->
                NoirChip(
                    label = sourceName(src),
                    selected = selected == src,
                    onClick = { onPick(src.name) },
                    count = counts[src] ?: 0,
                )
            }
        }
        if (sitesMode) {
            NoirSitesBody(
                sites = sites,
                anySites = siteCount > 0,
                modifier = if (fill) Modifier.fillMaxWidth().weight(1f) else Modifier.fillMaxWidth().height(440.dp),
            )
            return@Column
        }
        Box(if (fill) Modifier.fillMaxWidth().weight(1f) else Modifier.fillMaxWidth().height(440.dp)) {
            val shape = NoirShapes.row()
            androidx.compose.runtime.CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Box(
                    Modifier
                        .fillMaxSize()
                        .clip(shape)
                        .background(c.raised)
                        .border(1.dp, c.line, shape),
                ) {
                    if (shown.isEmpty()) {
                        Text(
                            stringResource(if (total == 0) Res.string.logs_empty else Res.string.logs_no_match),
                            style = NoirType.body(14.sp),
                            color = c.text2,
                            modifier = Modifier.padding(16.dp),
                        )
                    } else {
                        val mono = noirLogStyle()
                        LazyColumn(
                            state = listState,
                            modifier = Modifier
                                .fillMaxSize()
                                .mouseDragScrollVertical(listState)
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                        ) {
                            itemsIndexed(shown, key = { i, e -> "$i:${e.time}:${e.text.hashCode()}" }) { _, entry ->
                                NoirLogRow(entry, showSource = selected == null, mono = mono)
                            }
                        }
                    }
                }
            }
            if (!atBottom && shown.isNotEmpty()) {
                Row(
                    Modifier
                        .align(Alignment.BottomEnd)
                        .padding(12.dp)
                        .clip(NoirShapes.pill)
                        .background(c.chalk)
                        .clickable(role = Role.Button, onClick = onJump)
                        .padding(horizontal = 14.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Icon(NoirIcons.Down, contentDescription = null, tint = c.onChalk, modifier = Modifier.size(14.dp))
                    Text(stringResource(Res.string.logs_jump_latest), style = NoirType.label(13.sp), color = c.onChalk)
                }
            }
        }
    }
}

@Composable
private fun noirLogStyle(): TextStyle {
    val family = if (Noir.prefs.font == NoirFont.System) FontFamily.Monospace else geistMonoFamily()
    return TextStyle(fontFamily = family, fontSize = 11.5.sp, lineHeight = 16.sp)
}

@Composable
private fun NoirLogRow(entry: LogEntry, showSource: Boolean, mono: TextStyle) {
    val c = Noir.colors
    val mark = when (entry.level) {
        'E', 'F' -> c.bad
        'W' -> c.warn
        else -> Color.Transparent
    }
    val tone = when (entry.level) {
        'E', 'F' -> c.bad
        'W' -> c.warn
        'D', 'V' -> c.text3
        else -> c.text
    }
    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp), verticalAlignment = Alignment.Top) {
        Box(
            Modifier
                .padding(top = 3.dp)
                .width(2.dp)
                .height(10.dp)
                .clip(NoirShapes.pill)
                .background(mark),
        )
        Spacer(Modifier.width(6.dp))
        Text(LogBus.clock(entry.time).substring(0, 8), style = mono, color = c.text3, maxLines = 1)
        Spacer(Modifier.width(8.dp))
        if (showSource) {
            Text(
                sourceName(entry.source),
                style = mono.copy(fontSize = 10.sp, fontWeight = FontWeight.SemiBold),
                color = sourceColor(entry.source, dark = true),
                maxLines = 1,
                overflow = TextOverflow.Clip,
                modifier = Modifier.width(62.dp),
            )
            Spacer(Modifier.width(4.dp))
        }
        Text(entry.text, style = mono, color = tone)
    }
}
