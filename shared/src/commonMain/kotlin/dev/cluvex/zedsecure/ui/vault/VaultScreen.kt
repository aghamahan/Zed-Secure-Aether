@file:OptIn(
    androidx.compose.material3.ExperimentalMaterial3Api::class,
    androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class,
)

package dev.cluvex.zedsecure.ui.vault

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.material3.MaterialShapes
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.sp
import androidx.graphics.shapes.RoundedPolygon
import dev.cluvex.zedsecure.ui.noir.NoirIcons
import dev.cluvex.zedsecure.ui.settings.SettingsArts
import dev.cluvex.zedsecure.ui.settings.SettingsGroup
import dev.cluvex.zedsecure.ui.settings.SettingsInfoRow
import dev.cluvex.zedsecure.ui.settings.SettingsPageScaffold
import dev.cluvex.zedsecure.ui.settings.SettingsRow
import org.jetbrains.compose.resources.DrawableResource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import org.jetbrains.compose.resources.painterResource
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.core.VaultImportBus
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import dev.cluvex.zedsecure.crypto.ZsxSealRequest
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.ui.components.MorphingBlob
import dev.cluvex.zedsecure.ui.theme.ZedGradients
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import dev.cluvex.zedsecure.ui.platform.mouseDragScrollVertical
import androidx.compose.foundation.lazy.rememberLazyListState
import dev.cluvex.zedsecure.ui.platform.rememberAppSheetState

private const val NOTE_MAX_LEN = 500

@Composable
fun VaultScreen(
    repository: ConfigRepository,
    contentPadding: PaddingValues,
    onImportRequested: () -> Unit,
    modifier: Modifier = Modifier,
    onActiveChanged: () -> Unit = {},
) {
    val platform = LocalPlatform.current
    val needConfigMsg = stringResource(Res.string.vault_need_config_first)
    val profiles by repository.profiles.collectAsStateWithLifecycle()
    val activeId by repository.activeId.collectAsStateWithLifecycle()
    val locked = profiles.filter { it.isLocked }

    val sources = remember(profiles) {
        profiles.filter { p ->
            !p.isLocked && !p.isProxyChain && !p.isCrossChain && !p.isAutoSelect && p.rawPayload() != null
        }
    }
    var showCreate by remember { mutableStateOf(false) }
    var sealing by remember { mutableStateOf(false) }
    val sealScope = rememberCoroutineScope()
    val activeLabel = stringResource(Res.string.config_active)
    val lockedLabel = stringResource(Res.string.locked_badge)

    SettingsPageScaffold(
        title = stringResource(Res.string.vault_title),
        subtitle = stringResource(Res.string.vault_intro_body),
        art = SettingsArts.Vault,
        contentPadding = contentPadding,
        modifier = modifier,
    ) {
        VaultActions(
            onCreate = {
                if (sources.isEmpty()) platform.toast(needConfigMsg) else showCreate = true
            },
            onImport = onImportRequested,
        )
        if (locked.isEmpty()) {
            VaultEmpty()
        } else {
            SettingsGroup(stringResource(Res.string.vault_list_title, locked.size)) {
                locked.forEach { profile ->
                    val active = profile.id == activeId
                    val selectedMsg = stringResource(Res.string.vault_selected, profile.name)
                    SettingsRow(
                        title = profile.name,
                        description = listOfNotNull(
                            if (active) activeLabel else lockedLabel,
                            profile.note?.trim()?.takeIf { it.isNotEmpty() },
                        ).joinToString(" · "),
                        art = SettingsArts.Vault,
                        trailing = { VaultRowTrailing(active) { repository.remove(profile.id) } },
                        onClick = {
                            val changed = profile.id != activeId
                            repository.setActive(profile.id)
                            if (changed) onActiveChanged()
                            platform.toast(selectedMsg)
                        },
                    )
                }
            }
        }
        SettingsGroup {
            SettingsInfoRow(
                stringResource(Res.string.vault_experimental_badge),
                stringResource(Res.string.vault_experimental_note),
            )
        }
        Spacer(Modifier.height(24.dp))
    }

    if (showCreate) {
        CreateLockedSheet(
            sources = sources,
            sealing = sealing,
            onDismiss = { showCreate = false },
            onCreate = { chosen, form, combine ->
                sealing = true
                sealScope.launch {
                    val files = runCatching {
                        withContext(Dispatchers.Default) {
                            repository.lockedRequests(chosen, form, combine)
                                .map { (request, fileName) -> fileName to repository.createLockedZsx(request) }
                        }
                    }.getOrNull()
                    sealing = false
                    if (files != null) {
                        platform.shareFiles(files)
                        showCreate = false
                    }
                }
            },
        )
    }
}

@Composable
private fun VaultActions(onCreate: () -> Unit, onImport: () -> Unit) {
    val create = stringResource(Res.string.vault_create)
    val import = stringResource(Res.string.vault_import)
    dev.cluvex.zedsecure.ui.noir.NoirToolsVaultActions(create, import, onCreate, onImport)
}

@Composable
private fun VaultRowTrailing(active: Boolean, onDelete: () -> Unit) {
    val accent = dev.cluvex.zedsecure.ui.noir.Noir.colors.accent
    val danger = dev.cluvex.zedsecure.ui.noir.Noir.colors.bad
    Row(verticalAlignment = Alignment.CenterVertically) {
        if (active) {
            Icon(NoirIcons.CheckCircle, contentDescription = stringResource(Res.string.config_active), tint = accent, modifier = Modifier.size(20.dp))
        }
        IconButton(onClick = onDelete) {
            Icon(NoirIcons.Trash, contentDescription = stringResource(Res.string.action_delete), tint = danger, modifier = Modifier.size(20.dp))
        }
    }
}

@Composable
private fun VaultEmpty() {
    val title = stringResource(Res.string.vault_empty_title)
    val body = stringResource(Res.string.vault_empty_body)
    dev.cluvex.zedsecure.ui.noir.NoirToolsVaultEmpty(title, body)
}

@Composable
private fun CreateLockedSheet(
    sources: List<VpnProfile>,
    sealing: Boolean,
    onDismiss: () -> Unit,
    onCreate: (List<VpnProfile>, ZsxSealRequest, Boolean) -> Unit,
) {
    var selected by remember { mutableStateOf(sources.take(1).map { it.id }.toSet()) }
    var combine by remember { mutableStateOf(false) }
    var displayName by remember { mutableStateOf("") }
    var note by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }
    var expiryDays by remember { mutableStateOf("0") }

    VaultSheet(onDismiss) {
        Column(
            Modifier
                .fillMaxWidth()
                .appVerticalScroll(rememberScrollState())
                .imePadding()
                .padding(start = 20.dp, end = 20.dp, bottom = 26.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                stringResource(Res.string.vault_create_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
            Text(
                stringResource(Res.string.vault_pick_servers),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary,
            )

            Row {
                TextButton(onClick = { selected = sources.mapTo(LinkedHashSet()) { it.id } }) {
                    Text(stringResource(Res.string.select_all))
                }
                TextButton(onClick = { selected = emptySet() }, enabled = selected.isNotEmpty()) {
                    Text(stringResource(Res.string.select_none))
                }
            }
            val listState = rememberLazyListState()
            LazyColumn(
                state = listState,
                modifier = Modifier.fillMaxWidth().heightIn(max = 360.dp).mouseDragScrollVertical(listState),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              items(sources, key = { it.id }) { profile ->
                val checked = profile.id in selected
                Surface(
                    onClick = { selected = if (checked) selected - profile.id else selected + profile.id },
                    shape = RoundedCornerShape(16.dp),
                    color = if (checked) MaterialTheme.colorScheme.primaryContainer
                    else dev.cluvex.zedsecure.ui.noir.noirSurface(MaterialTheme.colorScheme.surfaceContainerHigh),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(checked = checked, onCheckedChange = null)
                        Spacer(Modifier.width(8.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                profile.name,
                                style = MaterialTheme.typography.bodyLarge,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                profile.transportLabel,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                            )
                        }
                    }
                }
              }
            }
            if (selected.size > 1) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = combine, onCheckedChange = { combine = it })
                    Text(stringResource(Res.string.vault_combine_one), style = MaterialTheme.typography.bodyMedium)
                }
            }

            OutlinedTextField(
                value = displayName,
                onValueChange = { displayName = it },
                label = { Text(stringResource(Res.string.vault_form_name)) },
                supportingText = {
                    if (selected.size > 1 && !combine) Text(stringResource(Res.string.vault_name_numbered))
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            OutlinedTextField(
                value = note,
                onValueChange = { if (it.length <= NOTE_MAX_LEN) note = it },
                label = { Text(stringResource(Res.string.vault_form_note)) },
                supportingText = { Text("${note.length} / $NOTE_MAX_LEN") },
                minLines = 2,
                maxLines = 6,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text(stringResource(Res.string.vault_form_password_optional)) },
                singleLine = true,
                visualTransformation = if (passwordVisible) VisualTransformation.None
                else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = { passwordVisible = !passwordVisible }) {
                        Icon(
                            painterResource(
                                if (passwordVisible) Res.drawable.ic_visibility_off
                                else Res.drawable.ic_key,
                            ),
                            contentDescription = stringResource(Res.string.vault_toggle_password),
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = expiryDays,
                onValueChange = { expiryDays = it.filter(Char::isDigit).take(4) },
                label = { Text(stringResource(Res.string.vault_form_expiry_days)) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth(),
            )

            Button(
                onClick = {
                    val chosen = sources.filter { it.id in selected }
                    val days = expiryDays.toIntOrNull() ?: 0
                    val expiresAt = if (days > 0) {
                        System.currentTimeMillis() + days * 86_400_000L
                    } else {
                        null
                    }
                    val form = ZsxSealRequest(
                        configPayload = "",
                        nameEn = displayName.trim(),
                        nameFa = displayName.trim(),
                        note = note,
                        expiresAt = expiresAt,
                        password = password.ifBlank { null },
                    )
                    onCreate(chosen, form, combine && chosen.size > 1)
                },

                enabled = !sealing && selected.isNotEmpty(),
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                if (sealing) {
                    CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.5.dp)
                } else {
                    Text(
                        stringResource(Res.string.vault_create_and_share),
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }
}

@Composable
private fun VaultSheet(onDismiss: () -> Unit, content: @Composable () -> Unit) {
    if (dev.cluvex.zedsecure.ui.noir.Noir.active) {
        dev.cluvex.zedsecure.ui.noir.NoirSheet(onDismiss = onDismiss, sheetState = rememberAppSheetState(), scrollable = false) {
            content()
        }
    } else {
        ModalBottomSheet(onDismissRequest = onDismiss, sheetState = rememberAppSheetState()) {
            content()
        }
    }
}
