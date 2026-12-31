package dev.cluvex.zedsecure.ui.home

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.ContainedLoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.domain.model.ConnectionState
import dev.cluvex.zedsecure.domain.model.ConnectButtonStyle
import dev.cluvex.zedsecure.platform.rustBrainCall
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.action_cancel
import dev.cluvex.zedsecure.shared.resources.action_connect
import dev.cluvex.zedsecure.shared.resources.action_disconnect
import dev.cluvex.zedsecure.shared.resources.action_retry
import dev.cluvex.zedsecure.shared.resources.ic_bolt
import dev.cluvex.zedsecure.shared.resources.ic_close
import dev.cluvex.zedsecure.shared.resources.state_connected
import dev.cluvex.zedsecure.shared.resources.state_connecting
import dev.cluvex.zedsecure.shared.resources.state_disconnecting
import dev.cluvex.zedsecure.shared.resources.state_error
import dev.cluvex.zedsecure.shared.resources.state_idle
import dev.cluvex.zedsecure.shared.resources.state_reconnecting
import org.jetbrains.compose.resources.StringResource
import org.jetbrains.compose.resources.painterResource
import org.jetbrains.compose.resources.stringResource

@Composable
fun AltConnectControl(
    style: ConnectButtonStyle,
    state: ConnectionState,
    onToggle: () -> Unit,
    customColor: Color? = null,
    customActiveColor: Color? = null,

    compact: Boolean = false,
    modifier: Modifier = Modifier,
) {
    when (style) {
        ConnectButtonStyle.Ring -> RingConnect(state, onToggle, customColor, customActiveColor, compact, modifier)
        ConnectButtonStyle.Bar -> BarConnect(state, onToggle, customColor, customActiveColor, compact, modifier)
        ConnectButtonStyle.Icon -> IconConnect(state, onToggle, customColor, customActiveColor, compact, modifier)
        ConnectButtonStyle.Switch -> SwitchConnect(state, onToggle, customColor, customActiveColor, compact, modifier)

        ConnectButtonStyle.Pill, ConnectButtonStyle.Hero -> Unit
    }
}

@Composable
private fun containerFor(
    state: ConnectionState,
    custom: Color?,
    customActive: Color?,
): Color {
    val idle = custom ?: MaterialTheme.colorScheme.primary
    val active = customActive ?: MaterialTheme.colorScheme.secondaryContainer
    val target = when {
        state == ConnectionState.Error -> MaterialTheme.colorScheme.errorContainer
        state.isActive -> active
        else -> idle
    }
    val animated by animateColorAsState(target, label = "alt-connect-container")
    return animated
}

@Composable
private fun contentFor(state: ConnectionState, container: Color): Color = when {
    state == ConnectionState.Error -> MaterialTheme.colorScheme.onErrorContainer
    else -> if (container.luminance() > 0.5f) Color(0xFF10131A) else Color.White
}

internal data class ConnectAccessibility(
    val action: StringResource,
    val status: StringResource,
    val enabled: Boolean,
)

// Rust-first (3.4.54, op final8_accessibility_description,
// connect control only); null/malformed wire falls back to the
// current Kotlin label/enabled logic for each surface. There is
// no app-lock state at these sites, so app_locked is not sent.
internal fun connectAccessibility(
    state: ConnectionState,
    surface: String,
): ConnectAccessibility {
    val statusFallback = when (state) {
        ConnectionState.Idle -> Res.string.state_idle
        ConnectionState.Connecting -> Res.string.state_connecting
        ConnectionState.Connected -> Res.string.state_connected
        ConnectionState.Reconnecting -> Res.string.state_reconnecting
        ConnectionState.Disconnecting -> Res.string.state_disconnecting
        ConnectionState.Error -> Res.string.state_error
    }
    val actionFallback = if (surface == "noir") {
        when {
            state == ConnectionState.Connected -> Res.string.action_disconnect
            state == ConnectionState.Connecting ||
                state == ConnectionState.Reconnecting -> Res.string.action_cancel
            state == ConnectionState.Error -> Res.string.action_retry
            else -> Res.string.action_connect
        }
    } else {
        when {
            state == ConnectionState.Disconnecting -> Res.string.state_disconnecting
            state.isTransitioning -> Res.string.action_cancel
            state.isActive -> Res.string.action_disconnect
            else -> Res.string.action_connect
        }
    }
    val fallback = ConnectAccessibility(
        action = actionFallback,
        status = statusFallback,
        enabled = state != ConnectionState.Disconnecting,
    )
    val out = rustBrainCall(
        "final8_accessibility_description",
        "control=connect\nsurface=$surface\nstate=${state.name.lowercase()}",
    ) ?: return fallback
    val fields = mutableMapOf<String, String>()
    for (line in out.split('\n')) {
        val i = line.indexOf('=')
        if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
            return fallback
        }
    }
    if (fields.keys != setOf(
            "stage", "design", "execute_kotlin", "lock_bypass", "role",
            "content_description_key", "state_description_key",
            "click_label_key", "icon_decorative",
            "server_name_in_description", "enabled",
            "interaction_allowed", "valid",
        ) || fields["stage"] != "accessibility" || fields["design"] != "noir" ||
        fields["execute_kotlin"] != "1" || fields["lock_bypass"] != "0" ||
        fields["role"] != "button" || fields["icon_decorative"] != "1" ||
        fields["server_name_in_description"] != "0" || fields["valid"] != "1" ||
        fields["content_description_key"] != fields["click_label_key"] ||
        fields["state_description_key"] != "state_${state.name.lowercase()}" ||
        fields["enabled"] !in setOf("0", "1") ||
        fields["interaction_allowed"] != fields["enabled"]
    ) return fallback
    val action = when (fields["content_description_key"]) {
        "action_connect" -> Res.string.action_connect
        "action_disconnect" -> Res.string.action_disconnect
        "action_cancel" -> Res.string.action_cancel
        "action_retry" -> Res.string.action_retry
        "state_disconnecting" -> Res.string.state_disconnecting
        else -> return fallback
    }
    return ConnectAccessibility(
        action = action,
        status = statusFallback,
        enabled = fields.getValue("enabled") == "1",
    )
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun RingConnect(
    state: ConnectionState,
    onToggle: () -> Unit,
    custom: Color?,
    customActive: Color?,
    compact: Boolean,
    modifier: Modifier,
) {
    val a11y = remember(state) { connectAccessibility(state, "legacy") }
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(if (pressed) 0.94f else 1f, label = "ring-scale")
    val ring by animateDpAsState(if (state.isActive) 8.dp else 3.dp, label = "ring-width")
    val container = containerFor(state, custom, customActive)
    val content = contentFor(state, container)
    Box(modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        Surface(
            onClick = onToggle,
            enabled = a11y.enabled,
            shape = CircleShape,
            color = container,
            contentColor = content,
            interactionSource = interaction,
            modifier = Modifier
                .size(if (compact) 104.dp else 132.dp)
                .scale(scale)
                .border(ring, content.copy(alpha = 0.35f), CircleShape),
        ) {
            Box(contentAlignment = Alignment.Center) {
                if (state.isTransitioning) {
                    ContainedLoadingIndicator(Modifier.size(if (compact) 32.dp else 38.dp))
                } else {
                    Icon(
                        painterResource(if (state.isActive) Res.drawable.ic_close else Res.drawable.ic_bolt),
                        contentDescription = stringResource(a11y.action),
                        modifier = Modifier.size(if (compact) 38.dp else 46.dp),
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun BarConnect(
    state: ConnectionState,
    onToggle: () -> Unit,
    custom: Color?,
    customActive: Color?,
    compact: Boolean,
    modifier: Modifier,
) {
    val a11y = remember(state) { connectAccessibility(state, "legacy") }
    val container = containerFor(state, custom, customActive)
    val content = contentFor(state, container)
    Surface(
        onClick = onToggle,
        enabled = a11y.enabled,
        shape = RoundedCornerShape(14.dp),
        color = container,
        contentColor = content,
        modifier = modifier.fillMaxWidth().height(if (compact) 48.dp else 54.dp),
    ) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 20.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center,
        ) {
            if (state.isTransitioning) {
                ContainedLoadingIndicator(Modifier.size(20.dp))
            } else {
                Box(
                    Modifier
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(content.copy(alpha = if (state.isActive) 1f else 0.55f)),
                )
            }
            Spacer(Modifier.width(12.dp))
            Text(
                stringResource(a11y.action),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun IconConnect(
    state: ConnectionState,
    onToggle: () -> Unit,
    custom: Color?,
    customActive: Color?,
    compact: Boolean,
    modifier: Modifier,
) {
    val a11y = remember(state) { connectAccessibility(state, "legacy") }
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val radius by animateDpAsState(if (pressed) 34.dp else 24.dp, label = "icon-radius")
    val container = containerFor(state, custom, customActive)
    val content = contentFor(state, container)
    Box(modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        Surface(
            onClick = onToggle,
            enabled = a11y.enabled,
            shape = RoundedCornerShape(radius),
            color = container,
            contentColor = content,
            interactionSource = interaction,
            modifier = Modifier.size(if (compact) 64.dp else 76.dp),
        ) {
            Box(contentAlignment = Alignment.Center) {
                if (state.isTransitioning) {
                    ContainedLoadingIndicator(Modifier.size(26.dp))
                } else {
                    Icon(
                        painterResource(if (state.isActive) Res.drawable.ic_close else Res.drawable.ic_bolt),
                        contentDescription = stringResource(a11y.action),
                        modifier = Modifier.size(30.dp),
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun SwitchConnect(
    state: ConnectionState,
    onToggle: () -> Unit,
    custom: Color?,
    customActive: Color?,
    compact: Boolean,
    modifier: Modifier,
) {
    val a11y = remember(state) { connectAccessibility(state, "legacy") }
    val container = containerFor(state, custom, customActive)
    val content = contentFor(state, container)
    val align by animateFloatAsState(if (state.isActive) 1f else -1f, label = "switch-align")
    Surface(
        onClick = onToggle,
        enabled = a11y.enabled,
        shape = RoundedCornerShape(34.dp),
        color = container,
        contentColor = content,
        modifier = modifier.fillMaxWidth().height(if (compact) 56.dp else 68.dp),
    ) {
        Box(Modifier.fillMaxWidth().padding(if (compact) 6.dp else 8.dp), contentAlignment = Alignment.CenterStart) {
            Box(
                Modifier.fillMaxWidth(),
                contentAlignment = androidx.compose.ui.BiasAlignment(align, 0f),
            ) {
                Box(
                    Modifier
                        .size(if (compact) 44.dp else 52.dp)
                        .clip(CircleShape)
                        .background(content.copy(alpha = 0.22f)),
                    contentAlignment = Alignment.Center,
                ) {
                    if (state.isTransitioning) {
                        ContainedLoadingIndicator(Modifier.size(22.dp))
                    } else {
                        Icon(
                            painterResource(
                                if (state.isActive) Res.drawable.ic_close else Res.drawable.ic_bolt,
                            ),
                            contentDescription = null,
                            modifier = Modifier.size(24.dp),
                        )
                    }
                }
            }
            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                AnimatedContent(
                    targetState = stringResource(a11y.action),
                    transitionSpec = { fadeIn() togetherWith fadeOut() },
                    label = "switch-label",
                ) { text ->
                    Text(
                        text,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }
}
