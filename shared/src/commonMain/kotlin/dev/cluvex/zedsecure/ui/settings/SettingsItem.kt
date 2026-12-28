@file:OptIn(
    androidx.compose.material3.ExperimentalMaterial3Api::class,
    androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class,
    androidx.compose.foundation.layout.ExperimentalLayoutApi::class,
)

package dev.cluvex.zedsecure.ui.settings

import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.interaction.InteractionSource
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.option_none
import dev.cluvex.zedsecure.ui.noir.NoirChip
import dev.cluvex.zedsecure.ui.noir.NoirSettingsBannerRow
import dev.cluvex.zedsecure.ui.noir.NoirSettingsBusy
import dev.cluvex.zedsecure.ui.noir.NoirSettingsChoiceRow
import dev.cluvex.zedsecure.ui.noir.NoirSettingsChoices
import dev.cluvex.zedsecure.ui.noir.NoirSettingsEditRow
import dev.cluvex.zedsecure.ui.noir.NoirSettingsGroup
import dev.cluvex.zedsecure.ui.noir.NoirSettingsGroupLabel
import dev.cluvex.zedsecure.ui.noir.NoirSettingsHeader
import dev.cluvex.zedsecure.ui.noir.NoirSettingsInfoRow
import dev.cluvex.zedsecure.ui.noir.NoirSettingsListRow
import dev.cluvex.zedsecure.ui.noir.NoirSettingsMenuRow
import dev.cluvex.zedsecure.ui.noir.NoirSettingsPage
import dev.cluvex.zedsecure.ui.noir.NoirSettingsRow
import dev.cluvex.zedsecure.ui.noir.NoirSettingsSegment
import dev.cluvex.zedsecure.ui.noir.NoirSettingsSwitchRow
import org.jetbrains.compose.resources.DrawableResource
import org.jetbrains.compose.resources.stringResource

@Composable
fun segmentColor(): Color = MaterialTheme.colorScheme.surfaceContainerHigh

@Composable
fun SettingsGroup(
    title: String? = null,
    modifier: Modifier = Modifier,
    inset: Dp = 16.dp,
    content: @Composable () -> Unit,
) {
    NoirSettingsGroup(title, modifier, inset, content = content)
}

@Composable
fun SettingsGroupLabel(title: String, modifier: Modifier = Modifier) {
    NoirSettingsGroupLabel(title, modifier)
}

@Composable
fun SettingsSegment(
    modifier: Modifier = Modifier,
    interactionSource: InteractionSource? = null,
    color: Color = segmentColor(),
    brush: Brush? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    NoirSettingsSegment(modifier, content)
}

@Composable
fun SettingsRow(
    title: String,
    description: String? = null,
    enabled: Boolean = true,
    art: SettingsArt? = null,
    trailing: (@Composable () -> Unit)? = null,
    onClick: () -> Unit,
) {
    NoirSettingsRow(title, description, enabled, art, trailing, onClick)
}

@Composable
fun SettingsActionRow(
    title: String,
    summary: String? = null,
    enabled: Boolean = true,
    art: SettingsArt? = null,
    onClick: () -> Unit,
) {
    SettingsRow(title = title, description = summary, enabled = enabled, art = art, onClick = onClick)
}

@Composable
fun SettingsMenuRow(
    title: String,
    subtitle: String? = null,
    leadingIcon: DrawableResource? = null,
    iconTint: Color? = null,
    art: SettingsArt? = null,
    trailing: (@Composable () -> Unit)? = null,
    onClick: () -> Unit,
) {
    NoirSettingsMenuRow(title, subtitle, leadingIcon, iconTint, art, trailing, onClick)
}

@Composable
fun SettingsBannerRow(
    title: String,
    subtitle: String,
    art: SettingsArt,
    onClick: () -> Unit,
) {
    NoirSettingsBannerRow(title, subtitle, art, onClick)
}

@Composable
fun SettingsSwitchRow(
    title: String,
    summary: String? = null,
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit,
) {
    NoirSettingsSwitchRow(title, summary, checked, enabled, onCheckedChange)
}

@Composable
fun SettingsEditRow(
    title: String,
    value: String,
    enabled: Boolean = true,
    isPassword: Boolean = false,
    numeric: Boolean = false,
    placeholder: String? = null,
    onValueChanged: (String) -> Unit,
) {
    NoirSettingsEditRow(title, value, enabled, isPassword, numeric, placeholder, onValueChanged)
}

private const val InlineChoiceLimit = 3
private const val InlineLabelLimit = 13

@Composable
fun <T> SettingsListRow(
    title: String,
    options: List<Pair<T, String>>,
    selected: T,
    enabled: Boolean = true,
    onSelected: (T) -> Unit,
) {
    val noneLabel = stringResource(Res.string.option_none)
    val labelled = options.map { (value, label) -> value to label.ifBlank { noneLabel } }
    val inline = labelled.size in 2..InlineChoiceLimit && labelled.all { it.second.length <= InlineLabelLimit }
    if (inline) {
        SettingsChoiceRow(title, null, labelled, selected, enabled, onSelected = onSelected)
        return
    }
    NoirSettingsListRow(title, labelled, selected, enabled, onSelected)
}

@Composable
fun ChoiceChip(label: String, selected: Boolean, enabled: Boolean = true, onClick: () -> Unit) {
    NoirChip(label, selected, onClick, enabled = enabled)
}

@Composable
fun <T> SettingsChoiceRow(
    title: String,
    summary: String?,
    options: List<Pair<T, String>>,
    selected: T,
    enabled: Boolean = true,
    icons: List<DrawableResource>? = null,
    onSelected: (T) -> Unit,
) {
    NoirSettingsChoiceRow(title, summary, options, selected, enabled, onSelected)
}

@Composable
fun <T> ConnectedChoices(
    options: List<Pair<T, String>>,
    selected: T,
    enabled: Boolean = true,
    icons: List<DrawableResource>? = null,
    onSelected: (T) -> Unit,
) {
    NoirSettingsChoices(options, selected, enabled, onSelected)
}

@Composable
fun SettingsInfoRow(title: String, body: String) {
    NoirSettingsInfoRow(title, body)
}

@Composable
fun SettingsBusyIndicator() {
    NoirSettingsBusy()
}

typealias ColumnScopeAlias = ColumnScope

@Composable
fun SettingsHeader(
    title: String,
    subtitle: String? = null,
    art: SettingsArt? = null,
    titleIcon: DrawableResource? = null,
    scroll: ScrollState? = null,
    modifier: Modifier = Modifier,
) {
    NoirSettingsHeader(title, subtitle, modifier)
}

@Composable
fun SettingsPageScaffold(
    title: String,
    subtitle: String? = null,
    contentPadding: PaddingValues,
    modifier: Modifier = Modifier,
    titleIcon: DrawableResource? = null,
    art: SettingsArt? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    NoirSettingsPage(title, subtitle, contentPadding, modifier, content)
}
