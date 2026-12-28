@file:OptIn(androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class)

package dev.cluvex.zedsecure.ui.settings

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.cluvex.zedsecure.platform.AppInfo
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import org.jetbrains.compose.resources.stringResource

private const val GITHUB_URL = "https://github.com/aghamahan/Zed-Secure-Aether"
private const val APP_SOURCE_URL = "https://github.com/aghamahan/Zed-Secure-Aether"
private const val XRAY_SOURCE_URL = "https://github.com/aghamahan/Zed-Secure-Aether"
private const val LIB_SOURCE_URL = "https://github.com/aghamahan/Zed-Secure-Aether"
private const val LICENSE_URL = "https://github.com/aghamahan/Zed-Secure-Aether/blob/main/LICENSE"

@Composable
internal fun AboutPage(contentPadding: PaddingValues, modifier: Modifier) {
    val platform = LocalPlatform.current
    SettingsPageScaffold(
        title = stringResource(Res.string.settings_about),
        art = SettingsArts.About,
        contentPadding = contentPadding,
        modifier = modifier,
    ) {
        AboutHero()
        SettingsGroup(stringResource(Res.string.about_community)) {
            SettingsMenuRow(
                title = stringResource(Res.string.about_github),
                subtitle = "github.com/aghamahan/Zed-Secure-Aether",
                art = SettingsArts.GitHub,
            ) { platform.openUri(GITHUB_URL) }
        }
        SettingsGroup(stringResource(Res.string.about_source_title)) {
            SettingsMenuRow(
                title = stringResource(Res.string.about_source_app),
                subtitle = "github.com/aghamahan/Zed-Secure-Aether",
                art = SettingsArts.AppSource,
            ) { platform.openUri(APP_SOURCE_URL) }
            SettingsMenuRow(
                title = stringResource(Res.string.about_source_xray),
                subtitle = "github.com/aghamahan/Zed-Secure-Aether",
                art = SettingsArts.Core,
            ) { platform.openUri(XRAY_SOURCE_URL) }
            SettingsMenuRow(
                title = stringResource(Res.string.about_source_lib),
                subtitle = "github.com/aghamahan/Zed-Secure-Aether",
                art = SettingsArts.SingBox,
            ) { platform.openUri(LIB_SOURCE_URL) }
            SettingsMenuRow(
                title = stringResource(Res.string.about_license),
                subtitle = "AGPL-3.0",
                art = SettingsArts.License,
            ) { platform.openUri(LICENSE_URL) }
        }
        AboutFootnote(stringResource(Res.string.about_source_body))
    }
}

@Composable
private fun AboutHero() {
    val name = stringResource(Res.string.app_name)
    val version = stringResource(Res.string.about_version, AppInfo.versionName)
    val builtOn = stringResource(Res.string.about_built_on)
    dev.cluvex.zedsecure.ui.noir.NoirToolsAboutHero(name, version, builtOn)
}

@Composable
private fun AboutFootnote(text: String) {
    val color = dev.cluvex.zedsecure.ui.noir.Noir.colors.text3
    val style = dev.cluvex.zedsecure.ui.noir.NoirType.caption(12.5.sp)
    Text(
        text,
        style = style,
        color = color,
        modifier = Modifier.fillMaxWidth().padding(horizontal = 32.dp, vertical = 10.dp),
    )
}
