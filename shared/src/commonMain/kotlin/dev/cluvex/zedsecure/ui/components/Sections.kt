package dev.cluvex.zedsecure.ui.components

import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.ProvidableCompositionLocal
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.action_back
import dev.cluvex.zedsecure.ui.noir.Noir
import dev.cluvex.zedsecure.ui.noir.NoirIconButton
import dev.cluvex.zedsecure.ui.noir.NoirIcons
import dev.cluvex.zedsecure.ui.noir.NoirSegmented
import dev.cluvex.zedsecure.ui.noir.NoirTopBar
import dev.cluvex.zedsecure.ui.noir.NoirType
import org.jetbrains.compose.resources.stringResource

val LocalPageBack: ProvidableCompositionLocal<(() -> Unit)?> = compositionLocalOf { null }

@Composable
fun ProvidePageBack(onBack: (() -> Unit)?, content: @Composable () -> Unit) {
    CompositionLocalProvider(LocalPageBack provides onBack, content = content)
}

@Composable
fun PageHeader(
    title: String,
    subtitle: String? = null,
    modifier: Modifier = Modifier,
    titleIcon: org.jetbrains.compose.resources.DrawableResource? = null,
    titleIconTint: androidx.compose.ui.graphics.Color? = null,

    singleLine: Boolean = false,
) {
    if (Noir.active) {
        NoirTopBar(title = title, modifier = modifier, subtitle = subtitle)
        return
    }
}

@Composable
fun PageBackButton(modifier: Modifier = Modifier) {
    val back = LocalPageBack.current ?: return
    if (Noir.active) {
        NoirIconButton(
            icon = NoirIcons.ChevronLeft,
            label = stringResource(Res.string.action_back),
            onClick = back,
            modifier = modifier.offset(x = (-6).dp),
            size = 42.dp,
            iconSize = 18.dp,
        )
        return
    }
}

@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    if (Noir.active) {
        Text(
            text = NoirType.caps(text),
            style = NoirType.eyebrow(),
            color = Noir.colors.text2,
            modifier = modifier.padding(horizontal = 6.dp, vertical = 4.dp),
        )
        return
    }
}

@Composable
fun <T> SegmentedToggle(
    options: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
) {
    if (Noir.active) {
        NoirSegmented(options, selected, onSelect, modifier)
        return
    }
}
