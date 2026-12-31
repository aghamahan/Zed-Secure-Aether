@file:OptIn(
    androidx.compose.material3.ExperimentalMaterial3Api::class,
    androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class,
)

package dev.cluvex.zedsecure.ui.servers

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.core.AutoSelect
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.rustBrainCall
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.theme.Personalization
import org.jetbrains.compose.resources.stringResource
import androidx.compose.animation.core.VisibilityThreshold
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.sp
import dev.cluvex.zedsecure.ui.format.ltrIsolate
import dev.cluvex.zedsecure.ui.noir.NoirIcons
import dev.cluvex.zedsecure.ui.noir.Noir
import dev.cluvex.zedsecure.ui.noir.NoirButton
import dev.cluvex.zedsecure.ui.noir.NoirButtonKind
import dev.cluvex.zedsecure.ui.noir.NoirCard
import dev.cluvex.zedsecure.ui.noir.NoirDot
import dev.cluvex.zedsecure.ui.noir.NoirEyebrow
import dev.cluvex.zedsecure.ui.noir.NoirHairline
import dev.cluvex.zedsecure.ui.noir.NoirIconButton
import dev.cluvex.zedsecure.ui.noir.NoirServersAutoCard
import dev.cluvex.zedsecure.ui.noir.NoirShapes
import dev.cluvex.zedsecure.ui.noir.NoirSheet
import dev.cluvex.zedsecure.ui.noir.NoirType
import dev.cluvex.zedsecure.ui.noir.noirPingColor

@Composable
fun autoSelectGroupLabel(profile: VpnProfile): String {
    val group = profile.autoSelectSettings()
    return when (group?.subscriptionId) {
        null -> stringResource(Res.string.auto_group_all)
        "" -> stringResource(Res.string.group_manual)
        else -> profile.name
    }
}

@Composable
fun autoSelectLiveLine(session: AutoSelect.Session, memberName: (String) -> String?): String? {
    val status = session.status ?: return null
    val name = session.selectedProfileId?.let(memberName) ?: return null
    val delay = status.member(status.selected)?.delayMs?.takeIf { it > 0 }
    return if (delay != null) stringResource(Res.string.auto_live_with_delay, name, delay.toString())
    else stringResource(Res.string.auto_live, name)
}

@Composable
fun AutoSelectCard(
    groupLabel: String,
    memberCount: Int,
    active: Boolean,
    live: AutoSelect.Session?,
    memberName: (String) -> String?,
    onSelect: () -> Unit,
    onDetails: () -> Unit,
    personalization: Personalization = Personalization.Default,
    modifier: Modifier = Modifier,
) {
    val phase = live?.status?.phase
    NoirServersAutoCard(
        title = stringResource(Res.string.auto_title_for, groupLabel),
        line = live?.let { autoSelectLiveLine(it, memberName) }
            ?: phase?.let { phaseLabel(it) }
            ?: stringResource(Res.string.auto_card_idle, memberCount.toString()),
        tone = noirPhaseTone(phase),
        active = active,
        live = live != null && phase == AutoSelect.Phase.Ok,
        onSelect = onSelect,
        onDetails = onDetails,
        modifier = modifier,
    )
}

@Composable
fun AutoSelectSheet(
    groupLabel: String,
    members: List<VpnProfile>,
    live: AutoSelect.Session?,
    onDismiss: () -> Unit,
) {
    val byId = members.associateBy { it.id }
    val memberName: (String) -> String? = { id -> byId[id]?.name }
    NoirAutoSelectSheet(groupLabel, members, live, memberName, onDismiss)
}

@Composable
private fun memberFacts(m: AutoSelect.Member): String = buildString {
    if (m.delayMs > 0) {
        append("${m.delayMs} ms")
        if (m.jitterMs > 0) append(" ±${m.jitterMs}")
    }
    if (m.connections > 0) {
        if (isNotEmpty()) append(" · ")
        append(stringResource(Res.string.auto_connections, m.connections.toString()))
    }
}

@Composable
private fun phaseLabel(p: AutoSelect.Phase): String = stringResource(
    when (p) {
        AutoSelect.Phase.Starting -> Res.string.auto_state_starting
        AutoSelect.Phase.Ok -> Res.string.auto_state_ok
        AutoSelect.Phase.Degraded -> Res.string.auto_state_degraded
        AutoSelect.Phase.Down -> Res.string.auto_state_down
        AutoSelect.Phase.Idle -> Res.string.auto_state_idle
    },
)

private fun healthRank(ordinal: Int): Int = when (AutoSelect.Health.entries[ordinal]) {
    AutoSelect.Health.Alive -> 0
    AutoSelect.Health.Suspect -> 1
    AutoSelect.Health.Unknown -> 2
    AutoSelect.Health.Dead -> 3
}

@Composable
private fun ago(atMs: Long): String {
    val seconds = ((currentTimeMillis() - atMs) / 1000).coerceAtLeast(0)
    return when {
        seconds < 45 -> stringResource(Res.string.auto_ago_now)
        seconds < 3600 -> stringResource(Res.string.auto_ago_minutes, ((seconds + 30) / 60).toString())
        else -> stringResource(Res.string.auto_ago_hours, (seconds / 3600).toString())
    }
}

@Composable
private fun noirPhaseTone(p: AutoSelect.Phase?): Color {
    val c = Noir.colors
    return when (p) {
        AutoSelect.Phase.Ok -> c.good
        AutoSelect.Phase.Degraded -> c.warn
        AutoSelect.Phase.Down -> c.bad
        else -> c.accent
    }
}

@Composable
private fun NoirAutoSelectSheet(
    groupLabel: String,
    members: List<VpnProfile>,
    live: AutoSelect.Session?,
    memberName: (String) -> String?,
    onDismiss: () -> Unit,
) {
    val c = Noir.colors
    val status = live?.status
    val tone = noirPhaseTone(status?.phase)
    NoirSheet(onDismiss = onDismiss, title = stringResource(Res.string.auto_title_for, groupLabel)) {
        Column(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                Modifier.padding(horizontal = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                NoirDot(color = tone, pulsing = status?.phase == AutoSelect.Phase.Ok)
                Text(
                    status?.let { phaseLabel(it.phase) } ?: stringResource(Res.string.auto_not_connected),
                    style = NoirType.body(15.sp),
                    color = c.text2,
                )
            }
            if (live != null && status != null) {
                val selectedName = live.selectedProfileId?.let(memberName)
                if (selectedName != null) {
                    NoirCard(
                        modifier = Modifier.fillMaxWidth(),
                        color = c.raised2,
                        outline = tone.copy(alpha = 0.45f),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        NoirEyebrow(stringResource(Res.string.auto_now_on), color = tone)
                        Text(
                            selectedName,
                            style = NoirType.title(24.sp),
                            color = c.text,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                        status.member(status.selected)?.let { m ->
                            val facts = memberFacts(m)
                            if (facts.isNotEmpty()) Text(facts, style = NoirType.mono(13.sp), color = c.text2)
                        }
                        if (!status.pinned.isNullOrBlank() && AutoSelect.supportsPinning) {
                            Spacer(Modifier.height(6.dp))
                            NoirButton(
                                text = stringResource(Res.string.auto_unpin),
                                onClick = { AutoSelect.pin(""); Unit },
                                kind = NoirButtonKind.Secondary,
                                height = 44.dp,
                            )
                        }
                    }
                }
                val events = status.events.asReversed().take(6)
                if (events.isNotEmpty()) {
                    NoirEyebrow(
                        stringResource(Res.string.auto_history),
                        Modifier.padding(start = 6.dp, end = 6.dp, top = 8.dp),
                    )
                    NoirCard(
                        modifier = Modifier.fillMaxWidth(),
                        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 4.dp),
                    ) {
                        events.forEachIndexed { i, e ->
                            if (i > 0) NoirHairline()
                            NoirAutoEventRow(e) { tag -> live.memberProfiles[tag]?.let(memberName) ?: tag }
                        }
                    }
                }
            }
            NoirEyebrow(
                stringResource(Res.string.auto_members),
                Modifier.padding(start = 6.dp, end = 6.dp, top = 8.dp),
            )
            NoirCard(modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(0.dp)) {
                if (live != null && status != null) {
                    val entries = live.memberProfiles.entries.toList()
                    // Rust-first (3.4.54, op extra12_server_rank):
                    // member_rank mode only (health, then delay).
                    // Null/malformed wire, or a tag that cannot ride
                    // the wire, falls back to the Kotlin sort below.
                    val rustOrder = if (entries.any {
                            it.key.isBlank() || it.key.any { c -> c == '|' || c == ',' || c.isISOControl() }
                        }
                    ) {
                        null
                    } else {
                        rustBrainCall(
                            "extra12_server_rank",
                            buildString {
                                append("mode=member_rank\n---")
                                for ((tag, _) in entries) {
                                    val member = status.member(tag)
                                    val health = member?.health?.name?.lowercase() ?: "missing"
                                    append("\n$tag|$health|${member?.delayMs ?: -1}")
                                }
                            },
                        )?.let { out ->
                            val map = out.lineSequence().mapNotNull { line ->
                                val i = line.indexOf('=')
                                if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
                            }.toMap()
                            val order = map["order"]?.split(',')?.filter { it.isNotEmpty() }
                            if (map["count"]?.toIntOrNull() == entries.size && order != null &&
                                order.size == entries.size && order.toSet() == entries.map { it.key }.toSet()
                            ) {
                                val byTag = entries.associateBy { it.key }
                                order.mapNotNull { byTag[it] }.takeIf { it.size == entries.size }
                            } else {
                                null
                            }
                        }
                    }
                    val rows = rustOrder ?: entries.sortedWith(
                        compareBy<Map.Entry<String, String>>(
                            { status.member(it.key)?.health?.ordinal?.let(::healthRank) ?: 9 },
                            { status.member(it.key)?.delayMs?.takeIf { d -> d > 0 } ?: Long.MAX_VALUE },
                        ),
                    )
                    rows.forEachIndexed { i, (tag, profileId) ->
                        if (i > 0) NoirHairline(Modifier.padding(start = 16.dp))
                        NoirAutoLiveRow(
                            name = memberName(profileId) ?: tag,
                            member = status.member(tag),
                            selected = tag == status.selected,
                            pinned = tag == status.pinned,
                            onPin = if (AutoSelect.supportsPinning) {
                                { AutoSelect.pin(tag); Unit }
                            } else null,
                        )
                    }
                } else {
                    members.sortedBy { (it.lastPingMs ?: -1).let { p -> if (p > 0) p else Int.MAX_VALUE } }
                        .forEachIndexed { i, p ->
                            if (i > 0) NoirHairline(Modifier.padding(start = 16.dp))
                            NoirAutoStoredRow(p)
                        }
                }
            }
            NoirCard(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(stringResource(Res.string.auto_how_title), style = NoirType.headline(16.sp), color = c.text)
                Text(stringResource(Res.string.auto_how_body), style = NoirType.body(14.sp), color = c.text2)
            }
        }
    }
}

@Composable
private fun NoirAutoEventRow(e: AutoSelect.Event, nameOf: (String) -> String) {
    val c = Noir.colors
    val to = nameOf(e.to)
    val from = e.from.takeIf { it.isNotBlank() }?.let(nameOf).orEmpty()
    val text = when (e.kind) {
        AutoSelect.Reason.Startup -> stringResource(Res.string.auto_reason_startup, to)
        AutoSelect.Reason.Failover -> stringResource(Res.string.auto_reason_failover, to, from)
        AutoSelect.Reason.Faster -> stringResource(Res.string.auto_reason_faster, to, from)
        AutoSelect.Reason.Pinned -> stringResource(Res.string.auto_reason_pinned, to)
        AutoSelect.Reason.Recovered -> stringResource(Res.string.auto_reason_recovered, to)
    }
    Row(
        Modifier.fillMaxWidth().padding(vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Box(
            Modifier
                .size(7.dp)
                .clip(CircleShape)
                .background(if (e.kind == AutoSelect.Reason.Failover) c.bad else c.accent),
        )
        Text(text, style = NoirType.body(14.sp), color = c.text, modifier = Modifier.weight(1f))
        Text(ago(e.atMs), style = NoirType.caption(12.sp), color = c.text3, maxLines = 1)
    }
}

@Composable
private fun NoirAutoLiveRow(
    name: String,
    member: AutoSelect.Member?,
    selected: Boolean,
    pinned: Boolean,
    onPin: (() -> Unit)?,
) {
    val c = Noir.colors
    val m = Noir.motion
    val health = member?.health ?: AutoSelect.Health.Unknown
    val error = member?.lastError?.takeIf {
        it.isNotBlank() && (health == AutoSelect.Health.Dead || health == AutoSelect.Health.Suspect)
    }
    Column(
        Modifier
            .fillMaxWidth()
            .background(if (selected) c.raised2 else Color.Transparent)
            .padding(start = 16.dp, end = 6.dp, top = 12.dp, bottom = 12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            if (selected) NoirDot(color = c.accent, pulsing = true, size = 7.dp)
            Text(
                name,
                style = NoirType.label(15.sp, if (selected) FontWeight.Bold else FontWeight.Medium),
                color = c.text,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            if (onPin != null && !pinned) {
                NoirIconButton(
                    icon = NoirIcons.Pin,
                    label = stringResource(Res.string.auto_pin),
                    onClick = onPin,
                    size = 36.dp,
                    iconSize = 16.dp,
                    tint = c.text2,
                    container = Color.Transparent,
                    outline = null,
                )
            }
        }
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            NoirAutoHealthTag(health)
            if (pinned) NoirAutoTag(stringResource(Res.string.auto_pinned), c.accent)
            member?.let { mm ->
                val facts = memberFacts(mm)
                if (facts.isNotEmpty()) Text(facts, style = NoirType.mono(12.sp), color = c.text2, maxLines = 1)
            }
        }
        AnimatedVisibility(
            visible = error != null,
            enter = expandVertically(m.spring(0.86f, 500f, IntSize.VisibilityThreshold)) + fadeIn(m.tween(180)),
            exit = shrinkVertically(m.spring(0.9f, 600f, IntSize.VisibilityThreshold)) + fadeOut(m.tween(120)),
        ) {
            Text(
                error.orEmpty(),
                style = NoirType.mono(11.sp),
                color = c.bad,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(end = 8.dp),
            )
        }
    }
}

@Composable
private fun NoirAutoStoredRow(p: VpnProfile) {
    val c = Noir.colors
    val ping = p.lastPingMs
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            p.name,
            style = NoirType.label(15.sp, FontWeight.Medium),
            color = c.text,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        when {
            ping == null -> Text("—", style = NoirType.mono(13.sp), color = c.text3)
            ping <= 0 -> Text(
                stringResource(Res.string.glass_timeout),
                style = NoirType.caption(12.sp, FontWeight.SemiBold),
                color = c.bad,
            )
            else -> Text(ltrIsolate("$ping ms"), style = NoirType.mono(13.sp, FontWeight.SemiBold), color = noirPingColor(ping))
        }
    }
}

@Composable
private fun NoirAutoHealthTag(h: AutoSelect.Health) {
    val c = Noir.colors
    val (label, color) = when (h) {
        AutoSelect.Health.Alive -> stringResource(Res.string.auto_health_alive) to c.good
        AutoSelect.Health.Suspect -> stringResource(Res.string.auto_health_suspect) to c.warn
        AutoSelect.Health.Dead -> stringResource(Res.string.auto_health_dead) to c.bad
        AutoSelect.Health.Unknown -> stringResource(Res.string.auto_health_unknown) to c.text3
    }
    NoirAutoTag(label, color)
}

@Composable
private fun NoirAutoTag(label: String, color: Color) {
    Text(
        label,
        style = NoirType.caption(11.sp, FontWeight.Bold),
        color = color,
        maxLines = 1,
        modifier = Modifier
            .clip(NoirShapes.pill)
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 8.dp, vertical = 2.dp),
    )
}
