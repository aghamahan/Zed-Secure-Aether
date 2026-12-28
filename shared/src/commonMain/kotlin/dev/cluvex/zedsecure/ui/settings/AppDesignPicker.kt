@file:OptIn(androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class)

package dev.cluvex.zedsecure.ui.settings

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.cluvex.zedsecure.domain.model.AppDesign
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.noir.Noir
import dev.cluvex.zedsecure.ui.noir.NoirSettingsDesignPreview
import dev.cluvex.zedsecure.ui.noir.NoirType
import dev.cluvex.zedsecure.ui.noir.noirPress
import dev.cluvex.zedsecure.ui.noir.rememberNoirHaptics
import org.jetbrains.compose.resources.stringResource

@Composable
fun AppDesignPicker(selected: AppDesign, onSelect: (AppDesign) -> Unit) {
    NoirDesignPicker(selected, onSelect)
}

@Composable
private fun NoirDesignPicker(selected: AppDesign, onSelect: (AppDesign) -> Unit) {
    // Noir-only: old designs are not selectable anymore; their
    // enum values remain only so stored settings still decode.
    val items = listOf(
        AppDesign.Noir to Res.string.noir_settings_design_name,
    )
    SettingsSegment {
        Row(
            Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .selectableGroup()
                .padding(horizontal = 14.dp, vertical = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            items.forEach { (design, label) ->
                NoirDesignCard(stringResource(label), selected == design, { onSelect(design) }) {
                    NoirSettingsDesignPreview()
                }
            }
        }
    }
}

@Composable
private fun NoirDesignCard(name: String, selected: Boolean, onClick: () -> Unit, preview: @Composable () -> Unit) {
    val c = Noir.colors
    val haptics = rememberNoirHaptics()
    val interaction = remember { MutableInteractionSource() }
    val ring by animateFloatAsState(if (selected) 1f else 0f, Noir.motion.bouncy(), label = "noir-design-ring")
    val r = ring.coerceIn(0f, 1f)
    val outer = Noir.corner * 0.62f
    val gap = (r * 4f).dp
    Column(
        Modifier
            .width(92.dp)
            .noirPress(interaction)
            .selectable(selected, interaction, null, true, Role.RadioButton) {
                if (!selected) haptics.tick()
                onClick()
            },
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box(
            Modifier
                .fillMaxWidth()
                .height(164.dp)
                .graphicsLayer {
                    val scale = 0.97f + 0.03f * ring
                    scaleX = scale
                    scaleY = scale
                }
                .border((1f + r).dp, lerp(c.line2, c.accent, r), RoundedCornerShape(outer))
                .padding(gap)
                .clip(RoundedCornerShape((outer - gap).coerceAtLeast(0.dp)))
                .background(c.ground),
        ) {
            preview()
        }
        Text(
            name,
            style = NoirType.label(13.sp, if (selected) FontWeight.Bold else FontWeight.Medium),
            color = lerp(c.text2, c.text, r),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
