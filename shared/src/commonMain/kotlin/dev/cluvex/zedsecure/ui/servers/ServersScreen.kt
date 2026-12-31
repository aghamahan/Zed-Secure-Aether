@file:OptIn(
    androidx.compose.material3.ExperimentalMaterial3Api::class,
    androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class,
    androidx.compose.foundation.ExperimentalFoundationApi::class,
)

package dev.cluvex.zedsecure.ui.servers

import org.jetbrains.compose.resources.StringResource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.rememberLazyGridState
import sh.calvin.reorderable.ReorderableItem
import sh.calvin.reorderable.rememberReorderableLazyGridState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Button
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.foundation.lazy.grid.itemsIndexed as gridItemsIndexed
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.AssistChip
import androidx.compose.material3.SheetValue
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.ui.Modifier
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import org.jetbrains.compose.resources.getString
import org.jetbrains.compose.resources.painterResource
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.data.net.GeoLookup
import dev.cluvex.zedsecure.data.net.PingCoordinator
import dev.cluvex.zedsecure.data.net.PingService
import dev.cluvex.zedsecure.core.AutoSelect
import dev.cluvex.zedsecure.domain.config.AutoSelectIds
import dev.cluvex.zedsecure.domain.config.ConfigParseException
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.ui.onboarding.TourTargets
import dev.cluvex.zedsecure.ui.onboarding.tourTarget
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import dev.cluvex.zedsecure.ui.theme.Personalization
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import dev.cluvex.zedsecure.ui.platform.mouseDragScroll
import dev.cluvex.zedsecure.ui.platform.mouseWheelScroll
import dev.cluvex.zedsecure.ui.platform.onSecondaryClick
import dev.cluvex.zedsecure.ui.platform.GridScrollbar
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.foundation.text.KeyboardActions
import dev.cluvex.zedsecure.ui.platform.mouseDragScrollVertical
import dev.cluvex.zedsecure.ui.noir.noirServersRise
import dev.cluvex.zedsecure.platform.rustBrainCall

@Composable
fun ServersScreen(
    repository: ConfigRepository,
    contentPadding: PaddingValues,
    onServerActivated: () -> Unit,
    modifier: Modifier = Modifier,
    twoColumns: Boolean = false,
    showAllGroup: Boolean = true,
    confirmRemove: Boolean = true,

    realPingConcurrency: Int = 16,
    delayTestUrl: String = "",
    autoTestAfterUpdate: Boolean = false,
    autoRemoveInvalidAfterTest: Boolean = false,
    autoSortAfterTest: Boolean = false,

    personalization: Personalization = Personalization.Default,
    reduceMotion: Boolean = false,
    detectServerLocation: Boolean = false,
    onDetectServerLocation: ((Boolean) -> Unit)? = null,
) {
    val platform = LocalPlatform.current
    val scope = rememberCoroutineScope()
    var query by rememberSaveable { mutableStateOf("") }
    var noirOpenId by rememberSaveable { mutableStateOf<String?>(null) }
    val noirConnection = dev.cluvex.zedsecure.ui.noir.rememberNoirServersConnection()
    val lockedCannotShare = stringResource(Res.string.locked_cannot_share)

    fun toastImportFailure(e: Throwable) {
        if (e is ConfigRepository.SubscriptionNotFetchedException) {
            scope.launch {
                platform.toast(
                    if (e.savedForLater) getString(Res.string.subs_saved_unreachable, e.name)
                    else getString(Res.string.subs_failed),
                )
            }
            return
        }
        val ovpn = (e as? dev.cluvex.zedsecure.domain.config.OvpnConfig.UnsupportedException)?.reason
        val res = when {
            ovpn != null -> when (ovpn) {
                dev.cluvex.zedsecure.domain.config.OvpnConfig.Reason.NoRemote -> Res.string.import_err_ovpn_no_remote
                dev.cluvex.zedsecure.domain.config.OvpnConfig.Reason.Tap -> Res.string.import_err_ovpn_tap
                dev.cluvex.zedsecure.domain.config.OvpnConfig.Reason.ExternalFiles -> Res.string.import_err_ovpn_files
                dev.cluvex.zedsecure.domain.config.OvpnConfig.Reason.UnsupportedCredentials ->
                    Res.string.import_err_ovpn_creds
            }

            e is dev.cluvex.zedsecure.domain.config.AmneziaLink.UnsupportedException -> when (e.reason) {
                dev.cluvex.zedsecure.domain.config.AmneziaLink.Reason.Backup ->
                    Res.string.import_err_amnezia_backup
                dev.cluvex.zedsecure.domain.config.AmneziaLink.Reason.Subscription ->
                    Res.string.import_err_amnezia_subscription
                dev.cluvex.zedsecure.domain.config.AmneziaLink.Reason.NoRunnableContainer ->
                    Res.string.import_err_amnezia_unsupported
            }
            else -> when ((e as? ConfigParseException)?.reason) {
                ConfigParseException.Reason.UnsupportedSsCipher -> Res.string.import_err_ss_cipher
                ConfigParseException.Reason.MissingSsCipher -> Res.string.import_err_ss_no_cipher
                ConfigParseException.Reason.UnsupportedSsPlugin -> Res.string.import_err_ss_plugin
                else -> Res.string.config_invalid
            }
        }
        scope.launch { platform.toast(getString(res)) }
    }

    fun toastRes(res: StringResource, vararg args: Any) {
        scope.launch { platform.toast(getString(res, *args)) }
    }

    val customJsonInvalid = stringResource(Res.string.custom_json_invalid)
    val singBoxJsonInvalid = stringResource(Res.string.singbox_json_invalid)

    var obfuscateCandidates by remember { mutableStateOf<List<String>>(emptyList()) }

    var ovpnPrompt by remember { mutableStateOf<OvpnPrompt?>(null) }

    suspend fun offerObfuscationAfter(block: suspend () -> Unit) {
        val before = repository.profiles.value.map { it.id }.toSet()
        block()
        val fresh = repository.profiles.value.map { it.id }.filterNot { it in before }
        if (fresh.isNotEmpty()) obfuscateCandidates = repository.plainWireguardAmong(fresh)
    }

    fun importScanned(text: String) {
        scope.launch(kotlinx.coroutines.Dispatchers.Default) {
            var outcome: Result<dev.cluvex.zedsecure.data.config.ConfigRepository.PastedImport>? = null
            offerObfuscationAfter { outcome = repository.importPasted(text) }
            outcome!!
                .onSuccess { r ->
                    platform.toast(
                        when {
                            r.subscription -> getString(Res.string.subs_imported, r.subscriptionName, r.count)
                            r.count > 0 -> getString(Res.string.servers_imported, r.count)

                            r.duplicates > 0 -> getString(Res.string.servers_already_added, r.duplicates)
                            else -> getString(Res.string.config_invalid)
                        },
                    )
                }
                .onFailure { toastImportFailure(it) }
        }
    }

    suspend fun importArchive(bytes: ByteArray) {
        val entries = withContext(kotlinx.coroutines.Dispatchers.Default) {
            dev.cluvex.zedsecure.data.config.ConfigArchive.entries(bytes)
        }
        if (entries.isEmpty()) {
            toastRes(Res.string.archive_no_configs)
            return
        }
        var outcome: dev.cluvex.zedsecure.data.config.ConfigRepository.ArchiveImport? = null
        withContext(kotlinx.coroutines.Dispatchers.Default) {
            offerObfuscationAfter { outcome = repository.importArchive(entries) }
        }
        val r = outcome ?: return
        platform.toast(
            when {
                r.added > 0 -> getString(Res.string.archive_imported, r.added, entries.size)
                r.duplicates > 0 -> getString(Res.string.servers_already_added, r.duplicates)
                else -> getString(Res.string.archive_no_configs)
            },
        )
    }

    suspend fun importPicked(picked: dev.cluvex.zedsecure.ui.platform.FilePick) {
        if (dev.cluvex.zedsecure.data.config.ConfigArchive.isZip(picked.bytes)) {
            importArchive(picked.bytes)
            return
        }
        val text = picked.bytes.decodeToString()
        if (text.isBlank()) {
            toastRes(Res.string.config_invalid)
            return
        }
        val fileName = picked.name.substringBeforeLast('.').takeIf { it.isNotBlank() }

        val namedOvpn = picked.name.endsWith(".ovpn", ignoreCase = true)
        val info = runCatching {
            dev.cluvex.zedsecure.domain.config.OvpnConfig
                .takeIf { namedOvpn || it.looksLikeOvpn(text) }?.inspect(text)
        }
        info.onFailure {
            toastImportFailure(it)

            if (namedOvpn) return
        }
        val ovpn = info.getOrNull()
        if (ovpn != null && ovpn.needsCredentials && !ovpn.hasInlineCredentials) {
            ovpnPrompt = OvpnPrompt(text = text, name = fileName ?: ovpn.name)
            return
        }
        if (ovpn != null) {
            repository.addOvpn(text, name = fileName ?: ovpn.name)
                .onSuccess { platform.toast(getString(Res.string.servers_imported, 1)) }
                .onFailure { toastImportFailure(it) }
            return
        }
        withContext(kotlinx.coroutines.Dispatchers.Default) { repository.importPasted(text) }
            .onSuccess { r ->
                platform.toast(
                    when {
                        r.subscription -> getString(Res.string.subs_imported, r.subscriptionName, r.count)
                        r.count > 0 -> getString(Res.string.servers_imported, r.count)
                        r.duplicates > 0 -> getString(Res.string.servers_already_added, r.duplicates)
                        else -> getString(Res.string.config_invalid)
                    },
                )
            }
            .onFailure { toastImportFailure(it) }
    }

    fun importFromFile() {
        scope.launch {
            importPicked(platform.pickFileBytes() ?: return@launch)
        }
    }

    androidx.compose.runtime.LaunchedEffect(platform) {
        platform.droppedFiles.collect { pending ->
            if (pending.isEmpty()) return@collect
            platform.takeDroppedFiles().forEach { file ->
                androidx.compose.runtime.snapshotFlow { ovpnPrompt }.first { it == null }
                importPicked(file)
            }
        }
    }

    fun importFromClipboard() {
        val text = platform.readClipboard()
        // x20_clipboard_parse (see clipboardAction): empty means
        // no non-blank line, exactly the old blank check.
        if (clipboardAction(text) == "empty" || text.isNullOrBlank()) {
            toastRes(Res.string.paste_empty)
            return
        }

        scope.launch(kotlinx.coroutines.Dispatchers.Default) {
            var outcome: Result<dev.cluvex.zedsecure.data.config.ConfigRepository.PastedImport>? = null
            offerObfuscationAfter { outcome = repository.importPasted(text) }
            outcome!!
                .onSuccess { r ->
                    platform.toast(
                        when {
                            r.subscription -> getString(Res.string.subs_imported, r.subscriptionName, r.count)
                            r.count > 0 -> getString(Res.string.servers_imported, r.count)

                            r.duplicates > 0 -> getString(Res.string.servers_already_added, r.duplicates)
                            else -> getString(Res.string.config_invalid)
                        },
                    )
                }
                .onFailure { toastImportFailure(it) }
        }
    }
    val profiles by repository.profiles.collectAsStateWithLifecycle()
    val subscriptions by repository.subscriptions.collectAsStateWithLifecycle()
    val activeId by repository.activeId.collectAsStateWithLifecycle()

    var showAddSheet by remember { mutableStateOf(false) }
    var showManual by remember { mutableStateOf(false) }

    var showSubs by remember { mutableStateOf(false) }
    var renameTarget by remember { mutableStateOf<VpnProfile?>(null) }
    var deleteTarget by remember { mutableStateOf<VpnProfile?>(null) }
    var updating by remember { mutableStateOf(false) }
    var pingMenu by remember { mutableStateOf(false) }

    val pingProgress by PingCoordinator.progress.collectAsStateWithLifecycle()
    val testing = pingProgress != null

    var showRealDelayNote by remember { mutableStateOf(false) }
    var overflowOpen by remember { mutableStateOf(false) }
    var confirmDeleteAll by remember { mutableStateOf(false) }

    var confirmDeleteInvalid by remember { mutableStateOf<Int?>(null) }
    var editTarget by remember { mutableStateOf<VpnProfile?>(null) }
    var editAsJson by remember(editTarget?.id) { mutableStateOf(false) }

    var moveTarget by remember { mutableStateOf<VpnProfile?>(null) }

    var qrTarget by remember { mutableStateOf<Pair<String, String>?>(null) }
    var showCustomJson by remember { mutableStateOf(false) }
    var showPsiphon by remember { mutableStateOf(false) }
    var showGeph by remember { mutableStateOf(false) }
    var gephTarget by remember { mutableStateOf<dev.cluvex.zedsecure.domain.config.Subscription?>(null) }
    var showAether by remember { mutableStateOf(false) }
    var showDnsTunnel by remember { mutableStateOf(false) }
    var showMasterDns by remember { mutableStateOf(false) }
    var showOpenConnect by remember { mutableStateOf(false) }
    var showIkev2 by remember { mutableStateOf(false) }
    var showSsh by remember { mutableStateOf(false) }
    var showSniSpoof by remember { mutableStateOf(false) }
    var showProxyChain by remember { mutableStateOf(false) }
    var showCrossChain by remember { mutableStateOf(false) }
    var showWarp by remember { mutableStateOf(false) }

    // Remembered on the profile list: these filters (rawPayload builds
    // strings for managed profiles) used to re-run on every
    // recomposition, including every ping result during a sweep.
    val servers = remember(profiles) { profiles.filterNot { it.isLocked } }

    // Rust-first (3.4.55, op server_candidates): only profile ids
    // and boolean flags cross; rawPayload presence is a flag, the
    // payload itself never rides the wire. Null/malformed wire or
    // an id the pipe/comma wire cannot carry falls back to the
    // Kotlin filters below, unchanged.
    // 3.4.60: structural key + id lists. Keying on the profile list
    // re-ran this JNI (and rawPayload string builds) on every ping
    // result; ping/name edits do not change candidacy. Ids are mapped
    // back onto the current profiles each recomposition, so rows
    // never show stale ping values.
    val candidatesKey = remember(profiles) {
        var h = profiles.size
        for (profile in profiles) {
            h = 31 * h + profile.id.hashCode()
            h = 31 * h + (profile.source::class.simpleName?.hashCode() ?: 0)
            h = 31 * h + listOf(
                profile.isCustom, profile.isServerless, profile.isManagedTunnel,
                profile.isProxyChain, profile.isSingBoxConfig, profile.isCrossChain,
                profile.isSniSpoof, profile.isIkev2, profile.canCarryChain,
                profile.canDialThroughProxy, profile.isLocked,
            ).hashCode()
        }
        h
    }
    val candidateIds = remember(candidatesKey) {
            fun flag(value: Boolean) = if (value) "1" else "0"
            val wireSafe = profiles.none { profile ->
                profile.id.isEmpty() || profile.id.any { it in "|,\n\r" }
            }
            val rust = if (!wireSafe) {
                null
            } else {
                rustBrainCall(
                    "server_candidates",
                    profiles.joinToString("\n") { profile ->
                        listOf(
                            profile.id,
                            flag(profile.rawPayload() != null),
                            flag(profile.isCustom),
                            flag(profile.isServerless),
                            flag(profile.isManagedTunnel),
                            flag(profile.isProxyChain),
                            flag(profile.isSingBoxConfig),
                            flag(profile.isCrossChain),
                            flag(profile.isSniSpoof),
                            flag(profile.isIkev2),
                            flag(profile.canCarryChain),
                            flag(profile.canDialThroughProxy),
                            flag(profile.isLocked),
                        ).joinToString("|")
                    },
                )?.let { out -> parseServerWireFields(out) }?.let { fields ->
                    if (fields.keys != setOf(
                            "chainCandidates", "spoofCandidates",
                            "crossCarriers", "crossExits",
                        )
                    ) {
                        null
                    } else {
                        listOf(
                            "chainCandidates", "spoofCandidates",
                            "crossCarriers", "crossExits",
                        ).map { key ->
                            fields.getValue(key)
                                .takeIf { it.isNotEmpty() }?.split(',').orEmpty()
                        }.takeIf { lists ->
                            lists.all { ids -> profilesInIdOrder(servers, ids) != null }
                        }
                    }
                }
            }
            rust ?: listOf(
                servers.filter {
                    it.rawPayload() != null && (!it.isCustom || it.isServerless) && !it.isManagedTunnel && !it.isProxyChain &&
                        !it.isSingBoxConfig
                },
                servers.filter {
                    it.rawPayload() != null && !it.isManagedTunnel && !it.isProxyChain &&
                        !it.isCrossChain && !it.isSniSpoof && !it.isIkev2
                },
                servers.filter { it.canCarryChain && !it.isCrossChain },
                servers.filter { it.canDialThroughProxy && !it.isCrossChain },
            ).map { list -> list.map { it.id } }
        }
    val serversById = remember(servers) { servers.associateBy { it.id } }
    val chainCandidates = candidateIds[0].mapNotNull { serversById[it] }
    val spoofCandidates = candidateIds[1].mapNotNull { serversById[it] }
    val crossCarriers = candidateIds[2].mapNotNull { serversById[it] }
    val crossExits = candidateIds[3].mapNotNull { serversById[it] }

    val udpMismatchTemplate = stringResource(Res.string.crosschain_udp_unsupported)
    val crossPairError: (VpnProfile, VpnProfile) -> String? = { inner, outer ->
        repository.udpMismatch(inner, outer)?.let {
            udpMismatchTemplate.replace("%1\$s", it.protocol).replace("%2\$s", it.carrier)
        }
    }

    // Rust-first (3.4.53, op active_group_index); null brain keeps
    // the neutral first tab instead of a second Kotlin decision.
    val activeGroupIndex: () -> Int = {
        val rows = profiles.joinToString("\n") { "${it.id}|${it.subscriptionId}" }
        rustBrainCall(
            "active_group_index",
            "activeId=${activeId.orEmpty()}\nshowAllGroup=${if (showAllGroup) 1 else 0}\nsubIds=${subscriptions.joinToString(",") { it.id }}\n$rows",
        )?.lineSequence()?.firstOrNull { it.startsWith("groupIndex=") }
            ?.substringAfter('=')?.toIntOrNull() ?: if (showAllGroup) 0 else 1
    }

    var groupIndex by rememberSaveable { mutableIntStateOf(activeGroupIndex()) }
    var updatingSubId by remember { mutableStateOf<String?>(null) }
    val openSubscription = subscriptions.getOrNull(groupIndex - 2)
    var openSubscriptionId by remember { mutableStateOf(openSubscription?.id) }
    LaunchedEffect(groupIndex) { openSubscriptionId = subscriptions.getOrNull(groupIndex - 2)?.id }
    LaunchedEffect(subscriptions) {
        val id = openSubscriptionId ?: return@LaunchedEffect
        // Rust-first (3.4.53, op group_index_reconcile).
        rustBrainCall(
            "group_index_reconcile",
            "groupIndex=$groupIndex\nactiveGroupIndex=${activeGroupIndex()}\nsubIds=${subscriptions.joinToString(",") { it.id }}\nopenSubscriptionId=$id\nopenSubscriptionPresent=1",
        )?.lineSequence()?.firstOrNull { it.startsWith("groupIndex=") }
            ?.substringAfter('=')?.toIntOrNull()?.let { groupIndex = it }
    }

    fun afterUpdatePlan() = dev.cluvex.zedsecure.data.config.SubscriptionAutoUpdate.AfterUpdate(
        test = autoTestAfterUpdate,
        removeInvalid = autoRemoveInvalidAfterTest,
        sort = autoSortAfterTest,
        concurrency = realPingConcurrency,
        delayUrl = delayTestUrl,
        detectCountry = detectServerLocation,
    )

    fun updateSubscription(sub: dev.cluvex.zedsecure.domain.config.Subscription) {
        if (updatingSubId != null) return
        updatingSubId = sub.id
        scope.launch {
            repository.updateSubscription(sub.id)
                .onSuccess {
                    platform.toast(getString(Res.string.servers_imported, it))
                    if (autoTestAfterUpdate) {
                        dev.cluvex.zedsecure.data.config.SubscriptionAutoUpdate.startTest(repository, afterUpdatePlan())
                    }
                }
                .onFailure { platform.toast(getString(Res.string.subs_failed)) }
            updatingSubId = null
        }
    }

    LaunchedEffect(Unit) { groupIndex = activeGroupIndex() }
    LaunchedEffect(showAllGroup) {
        if (!showAllGroup && groupIndex == 0) groupIndex = activeGroupIndex()
    }

    // Rust-first (3.4.55, op server_group_plan): shown ids, header
    // count, auto-select scope/id and label kind come from Rust;
    // only ids, subscription ids and locked flags cross.
    // autoMemberCount/activeId are not sent (the member list is
    // derived from the scope below), so autoCardVisible/Active
    // are validated, not used. Null/malformed wire or an id the
    // pipe/comma wire cannot carry falls back to the Kotlin
    // group logic below, unchanged.
    // 3.4.60: structural keys instead of allocating id/Triple lists
    // as remember keys on every recomposition (every ping result).
    val groupPlanKey = remember(profiles, subscriptions) {
        var h = profiles.size
        for (profile in profiles) {
            h = 31 * h + profile.id.hashCode()
            h = 31 * h + profile.subscriptionId.hashCode()
            h = 31 * h + if (profile.isLocked) 1 else 0
        }
        for (sub in subscriptions) h = 31 * h + sub.id.hashCode()
        h
    }
    val groupPlan = remember(groupIndex, groupPlanKey) {
        serverGroupPlan(profiles, subscriptions.map { it.id }, groupIndex)
    }

    val shown = remember(servers, groupPlan, subscriptions, groupIndex) {
        groupPlan?.let { plan ->
            if (plan.shownIds == servers.map { it.id }) {
                servers
            } else {
                profilesInIdOrder(servers, plan.shownIds)
            }
        } ?: when {
            subscriptions.isEmpty() || groupIndex == 0 -> servers
            groupIndex == 1 -> servers.filter { it.subscriptionId.isEmpty() }
            else -> subscriptions.getOrNull(groupIndex - 2)?.let { sub ->
                servers.filter { it.subscriptionId == sub.id }
            } ?: servers
        }
    }

    val headerCount = groupPlan?.headerCount ?: shown.size

    val autoScope: String? = if (groupPlan != null) {
        groupPlan.autoScope
    } else {
        when {
            subscriptions.isEmpty() || groupIndex == 0 -> null
            groupIndex == 1 -> ""
            else -> subscriptions.getOrNull(groupIndex - 2)?.id
        }
    }
    val autoId = groupPlan?.autoId ?: AutoSelectIds.of(autoScope)
    val autoMembers = remember(profiles, autoScope) { repository.autoSelectMembers(autoScope) }
    val autoSession by AutoSelect.session.collectAsStateWithLifecycle()
    val autoLive = autoSession?.takeIf { it.profileId == autoId }
    val autoLabel = when (groupPlan?.autoLabelKind) {
        "group_manual" -> stringResource(Res.string.group_manual)
        "subscription_name" ->
            subscriptions.firstOrNull { it.id == autoScope }?.name.orEmpty()
        "auto_group_all" -> stringResource(Res.string.auto_group_all)
        else -> when (autoScope) {
            null -> stringResource(Res.string.auto_group_all)
            "" -> stringResource(Res.string.group_manual)
            else -> subscriptions.firstOrNull { it.id == autoScope }?.name.orEmpty()
        }
    }

    var selecting by remember { mutableStateOf(false) }
    var selected by remember { mutableStateOf(setOf<String>()) }

    var moveSelectionTo by remember { mutableStateOf(false) }
    var confirmDeleteSelection by remember { mutableStateOf(false) }
    val shownIds = remember(shown) { shown.map { it.id } }

    androidx.compose.runtime.LaunchedEffect(shownIds) {
        if (selecting) {
            // Rust-first (3.4.53, op selection_intersect); null brain
            // leaves the selection untouched.
            rustBrainCall(
                "selection_intersect",
                "selecting=1\nselectedIds=${selected.joinToString(",")}\nshownIds=${shownIds.joinToString(",")}",
            )?.lineSequence()?.firstOrNull { it.startsWith("selectedIds=") }
                ?.substringAfter('=')?.let { selected = if (it.isEmpty()) emptySet() else it.split(',').toSet() }
        }
    }
    var showAutoSheet by remember { mutableStateOf(false) }
    if (showAutoSheet) {
        AutoSelectSheet(
            groupLabel = autoLabel,
            members = autoMembers,
            live = autoLive,
            onDismiss = { showAutoSheet = false },
        )
    }

    if (showRealDelayNote) {
        AlertDialog(
            onDismissRequest = { showRealDelayNote = false },
            confirmButton = {
                TextButton(onClick = { showRealDelayNote = false }) {
                    Text(stringResource(Res.string.action_ok))
                }
            },
            icon = { Icon(painterResource(Res.drawable.ic_speed), contentDescription = null) },
            title = { Text(stringResource(Res.string.real_delay_note_title)) },
            text = {
                Text(
                    stringResource(Res.string.real_delay_note_body),

                    textAlign = androidx.compose.ui.text.style.TextAlign.Start,
                    lineHeight = androidx.compose.material3.MaterialTheme.typography.bodyMedium
                        .fontSize * 1.55f,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
        )
    }

    val pingMenuItems: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit = {
        dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
            text = stringResource(Res.string.ping_tcp_all),
            icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Speed,
            onClick = {
                pingMenu = false

                PingCoordinator.start(
                    profiles = shown,
                    useRealDelay = false,
                    concurrency = realPingConcurrency,
                    delayUrl = delayTestUrl,
                    chainConfig = repository::chainProbeConfig,

                    clearPings = { repository.clearPings(it, persist = false) },
                    detectCountry = detectServerLocation,
                    onResult = { id, ms, cc -> repository.setPing(id, ms, cc, persist = false) },
                    flush = { repository.flushProfiles() },

                    onFinished = { if (autoSortAfterTest) repository.sortByTestResults() },
                )
            },
        )
        dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
            text = stringResource(Res.string.ping_real_all),
            icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Bolt,
            onClick = {
                pingMenu = false
                PingCoordinator.start(
                    profiles = shown,
                    useRealDelay = true,
                    concurrency = realPingConcurrency,
                    delayUrl = delayTestUrl,
                    chainConfig = repository::chainProbeConfig,

                    clearPings = { repository.clearPings(it, persist = false) },
                    detectCountry = detectServerLocation,
                    onResult = { id, ms, cc -> repository.setPing(id, ms, cc, persist = false) },
                    flush = { repository.flushProfiles() },

                    onFinished = {
                        dev.cluvex.zedsecure.data.config.SubscriptionAutoUpdate
                            .afterTest(repository, autoRemoveInvalidAfterTest, autoSortAfterTest)
                    },
                )
            },
        )
    }
    val overflowItems: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit = {
        dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
            text = stringResource(Res.string.subs_update_all),
            icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Sync,
            enabled = subscriptions.isNotEmpty() && !updating,
            onClick = {
                overflowOpen = false
                updating = true

                scope.launch(kotlinx.coroutines.Dispatchers.Default) {
                    val n = repository.updateAllSubscriptions()
                    updating = false
                    toastRes(Res.string.subs_updated, n)
                    if (autoTestAfterUpdate) {
                        dev.cluvex.zedsecure.data.config.SubscriptionAutoUpdate.startTest(repository, afterUpdatePlan())
                    }
                }
            },
        )
        dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
            text = stringResource(Res.string.select_multiple),
            icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.CheckCircle,
            enabled = shown.isNotEmpty(),
            onClick = {
                overflowOpen = false
                selecting = true
                selected = emptySet()
            },
        )
        dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
            text = stringResource(Res.string.sort_by_results),
            icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Sort,
            onClick = {
                overflowOpen = false
                repository.sortByTestResults()
            },
        )
        dev.cluvex.zedsecure.ui.noir.NoirHairline(Modifier.padding(vertical = 4.dp))
        dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
            text = stringResource(Res.string.del_duplicates),
            icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Copy,
            destructive = true,
            onClick = {
                overflowOpen = false
                val n = repository.removeDuplicates()
                toastRes(Res.string.removed_count, n)
            },
        )
        dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
            text = stringResource(Res.string.del_invalid),
            icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Trash,
            destructive = true,
            onClick = {
                overflowOpen = false
                scope.launch {
                    confirmDeleteInvalid = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
                        repository.invalidCount()
                    }
                }
            },
        )
        dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
            text = stringResource(Res.string.export_all),
            icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Share,
            onClick = {
                overflowOpen = false
                val payload = repository.exportAllPayloads()
                if (payload.isBlank()) {
                    toastRes(Res.string.nothing_to_export)
                } else {
                    platform.shareText(payload)
                }
            },
        )
        dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
            text = stringResource(Res.string.del_all),
            icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Trash,
            destructive = true,
            onClick = {
                overflowOpen = false
                confirmDeleteAll = true
            },
        )
    }

    Box(modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize().padding(top = contentPadding.calculateTopPadding())) {
            Spacer(Modifier.height(8.dp))
            dev.cluvex.zedsecure.ui.noir.NoirServersTopBar(
                title = stringResource(Res.string.nav_servers),
                count = if (servers.isEmpty()) null else stringResource(Res.string.servers_count, headerCount),
                testing = testing,
                onPing = { if (testing) PingCoordinator.cancel() else { pingMenu = true } },
                pingMenuOpen = pingMenu,
                onPingMenuDismiss = { pingMenu = false },
                pingMenu = pingMenuItems,
                onAdd = { showAddSheet = true },
                onAddLongPress = { importFromClipboard() },
                moreMenuOpen = overflowOpen,
                onMore = { overflowOpen = true },
                onMoreMenuDismiss = { overflowOpen = false },
                moreMenu = {
                    if (onDetectServerLocation != null) {
                        dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
                            text = stringResource(Res.string.bento_detect_location_title),
                            icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Pin,
                            checked = detectServerLocation,
                            onClick = {
                                overflowOpen = false
                                onDetectServerLocation(!detectServerLocation)
                            },
                        )
                    }
                    dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
                        text = stringResource(Res.string.subs_title),
                        icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Subscriptions,
                        onClick = {
                            overflowOpen = false
                            showSubs = true
                        },
                    )
                    dev.cluvex.zedsecure.ui.noir.NoirHairline(Modifier.padding(vertical = 4.dp))
                    overflowItems()
                },
            )
            if (servers.isNotEmpty()) {
                dev.cluvex.zedsecure.ui.noir.NoirSearchField(
                    value = query,
                    onValueChange = { query = it },
                    placeholder = stringResource(Res.string.bento_search_servers),
                    clearLabel = stringResource(Res.string.action_clear),
                    modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 10.dp, bottom = 6.dp),
                )
            }
        

            pingProgress?.let { p ->
                dev.cluvex.zedsecure.ui.noir.NoirServersPingProgress(real = p.real, done = p.done, total = p.total)
            }

            if (subscriptions.isEmpty()) {
                Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp)) {
                    dev.cluvex.zedsecure.ui.noir.NoirChip(
                        label = stringResource(Res.string.subs_title),
                        selected = false,
                        onClick = { showSubs = true },
                        leading = dev.cluvex.zedsecure.ui.noir.NoirIcons.Subscriptions,
                        modifier = Modifier.tourTarget(TourTargets.SERVERS_SUBS),
                    )
                }
            }
            if (subscriptions.isNotEmpty()) {
                // Rust-first (3.4.55, op x20_config_grouping):
                // index ids only (profile/subscription ids never
                // cross the wire); Rust partitions manual /
                // subscription / geph groups and Kotlin recounts
                // its own tabs from that partition, so a geph
                // profile still counts under its subscription tab
                // exactly as before. Null/malformed wire or a
                // partition that is not every index exactly once
                // falls back to the Kotlin grouping below.
                // 3.4.60: counts depend only on subscriptionId/isGeph;
                // a ping result must not re-run this JNI.
                val countsKey = remember(servers) {
                    var h = servers.size
                    for (profile in servers) {
                        h = 31 * h + profile.subscriptionId.hashCode()
                        h = 31 * h + if (profile.isGeph) 1 else 0
                    }
                    h
                }
                val counts = remember(countsKey) {
                    val subIndex = servers.map { it.subscriptionId }
                        .filter { it.isNotEmpty() }.distinct()
                        .withIndex().associate { (i, id) -> id to i }
                    val rows = servers.mapIndexed { index, profile ->
                        val sub = subIndex[profile.subscriptionId]?.toString().orEmpty()
                        "$index|$sub|${if (profile.isGeph) "geph" else "profile"}"
                    }.joinToString("\n")
                    val rustCounts = rustBrainCall(
                        "x20_config_grouping",
                        "---\n$rows",
                    )?.let { out ->
                        val fields = out.lineSequence().mapNotNull { line ->
                            val i = line.indexOf('=')
                            if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
                        }.toMap()
                        val groups = fields["groups"]?.toIntOrNull() ?: return@let null
                        if (groups < 0) return@let null
                        val seen = mutableListOf<Int>()
                        for (g in 0 until groups) {
                            val key = fields["group$g"] ?: return@let null
                            if (key != "manual" && key != "geph" &&
                                !(key.startsWith("sub:") &&
                                    key.removePrefix("sub:").toIntOrNull()
                                        ?.let { it in subIndex.values } == true)
                            ) {
                                return@let null
                            }
                            val ids = fields["group${g}_ids"] ?: return@let null
                            if (ids.isEmpty()) return@let null
                            seen += ids.split(',').map { it.toIntOrNull() ?: return@let null }
                        }
                        if (seen.size != servers.size ||
                            seen.toSet() != servers.indices.toSet()
                        ) {
                            null
                        } else {
                            seen.groupingBy { servers[it].subscriptionId }.eachCount()
                        }
                    }
                    rustCounts ?: servers.groupingBy { it.subscriptionId }.eachCount()
                }

                val manualCount = counts[""] ?: 0
                LaunchedEffect(showAllGroup) { if (!showAllGroup && groupIndex == 0) groupIndex = if (manualCount > 0) 1 else 2 }

                val groupRow = androidx.compose.foundation.lazy.rememberLazyListState()
                androidx.compose.foundation.lazy.LazyRow(
                    state = groupRow,
                    contentPadding = PaddingValues(horizontal = 16.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth().tourTarget(TourTargets.SERVERS_GROUPS)
                        .mouseDragScroll(groupRow)
                        .mouseWheelScroll(groupRow),
                ) {
                    if (showAllGroup) {
                        item(key = "group-all") {
                            GroupTab(
                                label = stringResource(Res.string.group_all),
                                count = servers.size,
                                selected = groupIndex == 0,
                                onClick = { groupIndex = 0 },
                            )
                        }
                    }
                    if (manualCount > 0 || groupIndex == 1) {
                        item(key = "group-manual") {
                            GroupTab(
                                label = stringResource(Res.string.group_manual),
                                count = manualCount,
                                selected = groupIndex == 1,
                                onClick = { groupIndex = 1 },
                            )
                        }
                    }
                    item(key = "group-subs") {
                        dev.cluvex.zedsecure.ui.noir.NoirChip(
                            label = stringResource(Res.string.subs_title),
                            selected = false,
                            onClick = { showSubs = true },
                            leading = dev.cluvex.zedsecure.ui.noir.NoirIcons.Subscriptions,
                            modifier = Modifier.tourTarget(TourTargets.SERVERS_SUBS),
                        )
                    }
                    itemsIndexed(subscriptions, key = { _, sub -> sub.id }) { index, sub ->
                        var menuOpen by remember { mutableStateOf(false) }
                        Box {
                            GroupTab(
                                label = sub.name,
                                count = counts[sub.id] ?: 0,
                                selected = groupIndex == index + 2,
                                onClick = { groupIndex = index + 2 },
                                onMenu = { menuOpen = true },
                            )
                            DropdownMenu(
                                expanded = menuOpen,
                                onDismissRequest = { menuOpen = false },
                                shape = RoundedCornerShape(dev.cluvex.zedsecure.ui.noir.Noir.corner * 0.8f),
                                containerColor = dev.cluvex.zedsecure.ui.noir.Noir.colors.menu,
                            ) {
                                dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
                                    text = stringResource(Res.string.subs_update),
                                    icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Sync,
                                    enabled = updatingSubId == null,
                                    onClick = {
                                        menuOpen = false
                                        updateSubscription(sub)
                                    },
                                )
                                dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
                                    text = stringResource(Res.string.subs_title),
                                    icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Pencil,
                                    onClick = {
                                        menuOpen = false
                                        showSubs = true
                                    },
                                )
                            }
                        }
                    }
                }
            }

            dev.cluvex.zedsecure.ui.noir.NoirServersSelectionBar(
                visible = selecting,
                count = selected.size,
                allSelected = selected.size == shownIds.size && shownIds.isNotEmpty(),
                canMove = subscriptions.isNotEmpty(),
                onToggleAll = { selected = if (selected.size == shownIds.size) emptySet() else shownIds.toSet() },
                onMove = { moveSelectionTo = true },
                onDelete = { confirmDeleteSelection = true },
                onClose = {
                    selecting = false
                    selected = emptySet()
                },
            )

            Spacer(Modifier.height(8.dp))

            val swipeLtr = LocalLayoutDirection.current == LayoutDirection.Ltr
            val swipeThreshold = with(LocalDensity.current) { 64.dp.toPx() }
            val groupSwipe = if (subscriptions.isEmpty()) {
                Modifier
            } else {
                Modifier.pointerInput(subscriptions.size, showAllGroup, swipeLtr) {
                    var travelled = 0f
                    detectHorizontalDragGestures(
                        onDragStart = { _: androidx.compose.ui.geometry.Offset -> travelled = 0f },
                        onDragEnd = {
                            val lowest = if (showAllGroup) 0 else 1
                            val highest = subscriptions.size + 1
                            val forward = if (swipeLtr) travelled <= -swipeThreshold else travelled >= swipeThreshold
                            val back = if (swipeLtr) travelled >= swipeThreshold else travelled <= -swipeThreshold
                            when {
                                forward -> groupIndex = (groupIndex + 1).coerceAtMost(highest)
                                back -> groupIndex = (groupIndex - 1).coerceAtLeast(lowest)
                            }
                        },
                    ) { _: androidx.compose.ui.input.pointer.PointerInputChange, delta: Float ->
                        travelled += delta
                    }
                }
            }

            if (shown.isEmpty()) {
                dev.cluvex.zedsecure.ui.noir.NoirServersEmptyState(
                    onAdd = { showAddSheet = true },
                    onPaste = { importFromClipboard() },
                    modifier = Modifier.fillMaxSize().then(groupSwipe)
                        .padding(bottom = contentPadding.calculateBottomPadding()),
                )
            } else {
                val gridPadding = PaddingValues(
                    start = 16.dp,
                    end = 16.dp,
                    top = 4.dp,
                    bottom = contentPadding.calculateBottomPadding() + 16.dp,
                )

                val card: @Composable (VpnProfile, Int, Int) -> Unit = { profile, position, count ->
                    val onCardClick = {
                        if (selecting) {
                            selected = toggleSelectedId(selected, profile.id)
                        } else {
                            repository.setActive(profile.id)
                            onServerActivated()
                        }
                    }
                    val shareLink = remember(profile.id, profile) {
                        runCatching { repository.shareLinkOf(profile) }.getOrNull()
                    }
                    val onShare = {
                        val pl = runCatching { repository.shareLinkOf(profile) }.getOrNull()
                        if (pl == null) platform.toast(lockedCannotShare) else platform.shareText(pl)
                    }
                    val onShareQr = {
                        qrTarget = runCatching { repository.shareLinkOf(profile) }.getOrNull()
                            ?.let { profile.name to it }
                    }
                    val onRename = { renameTarget = profile }
                    val onEdit = { editTarget = profile }
                    val onMoveGroup = { moveTarget = profile }
                    val onPingTcp: () -> Unit = {
                        scope.launch(kotlinx.coroutines.Dispatchers.Default) {
                            repository.clearPings(listOf(profile.id), persist = false)
                            val ms = PingService.tcpPing(profile.address, profile.port)
                            val cc = if (ms > 0 && detectServerLocation) GeoLookup.countryOf(profile.address) else null
                            repository.setPing(profile.id, if (ms > 0) ms.toInt() else PingService.FAILED_PING, cc)
                        }
                    }
                    val onPingReal: () -> Unit = {
                        scope.launch(kotlinx.coroutines.Dispatchers.Default) {
                            repository.clearPings(listOf(profile.id), persist = false)
                            val ms = PingService.realDelay(
                                profile,
                                url = delayTestUrl.ifBlank { dev.cluvex.zedsecure.data.net.NetworkInfoRepository.DELAY_TEST_URL },
                            )
                            val cc = if (ms > 0 && detectServerLocation) GeoLookup.countryOf(profile.address) else null
                            repository.setPing(profile.id, if (ms > 0) ms.toInt() else PingService.FAILED_PING, cc)
                        }
                    }
                    val onDelete = {
                        if (confirmRemove) deleteTarget = profile else repository.remove(profile.id)
                    }
                    val subscriptionName = subscriptions.firstOrNull { it.id == profile.subscriptionId }?.name
                    val typeLabel = if (profile.isCustom) stringResource(Res.string.servers_custom_config) else profile.transportLabel
                    val moveGroup = if (subscriptions.isNotEmpty()) onMoveGroup else null
                    dev.cluvex.zedsecure.ui.noir.NoirServersRow(
                        profile = profile,
                        detail = if (groupIndex == 0 && subscriptionName != null) {
                            typeLabel.removeSuffix(" · sing-box") + " · " + subscriptionName +
                                if (typeLabel.endsWith(" · sing-box")) " · sing-box" else ""
                        } else {
                            typeLabel
                        },
                        country = if (detectServerLocation) dev.cluvex.zedsecure.domain.config.ProfileCountry.of(profile) else null,
                        subscription = subscriptionName,
                        active = profile.id == activeId,
                        connection = noirConnection,
                        selecting = selecting,
                        selected = profile.id in selected,
                        expanded = noirOpenId == profile.id,
                        onExpandedChange = { noirOpenId = if (it) profile.id else null },
                        onClick = onCardClick,
                        canShare = shareLink != null,
                        onPingReal = onPingReal,
                        onPingTcp = onPingTcp,
                        onShare = onShare,
                        onShareQr = onShareQr,
                        onEdit = onEdit,
                        onRename = onRename,
                        onMoveGroup = moveGroup,
                        onDelete = onDelete,
                    ) { close ->
                        ServerMenuItems(
                            profile = profile,
                            shareLink = shareLink,
                            onShare = onShare,
                            onShareQr = onShareQr,
                            onEdit = onEdit,
                            onRename = onRename,
                            onMoveGroup = moveGroup,
                            onPingTcp = onPingTcp,
                            onPingReal = onPingReal,
                            onDelete = onDelete,
                            close = close,
                        )
                    }
                
                }

                val gridState = rememberLazyGridState()
                val noirEntrance = remember(groupIndex) { System.currentTimeMillis() }
                var order by remember { mutableStateOf(shown) }
                LaunchedEffect(shown) { order = shown }
                val reorderState = rememberReorderableLazyGridState(gridState) { from, to ->

                    // Rust-first (3.4.53, op server_reorder_move); null
                    // brain leaves the order untouched.
                    rustBrainCall(
                        "server_reorder_move",
                        "ids=${order.joinToString(",") { it.id }}\nfromKey=${from.key}\ntoKey=${to.key}",
                    )?.lineSequence()?.firstOrNull { it.startsWith("ids=") }
                        ?.substringAfter('=')?.takeIf { it.isNotEmpty() }?.let { ids ->
                            val byId = order.associateBy { it.id }
                            val next = ids.split(',').mapNotNull { byId[it] }
                            if (next.size == order.size) order = next
                        }
                }
                // Rust-first (3.4.53, op server_search_filter); null
                // brain shows the unfiltered order. 3.4.60: hoisted out
                // of the grid content lambda and remembered on a
                // structural key — it used to rebuild every row string
                // and cross JNI on the main thread at every
                // recomposition, including every ping result. Ping
                // values are not part of the key; visible rows are
                // mapped back onto the current order below.
                val searchKey = remember(order) {
                    var h = order.size
                    for (profile in order) {
                        h = 31 * h + profile.id.hashCode()
                        h = 31 * h + profile.name.hashCode()
                        h = 31 * h + profile.address.hashCode()
                        h = 31 * h + profile.transportLabel.hashCode()
                        h = 31 * h + profile.protocol.hashCode()
                    }
                    h
                }
                val (searchKeepIds, searchNoMatch) = remember(searchKey, query, selecting) {
                    val searchRows = order.joinToString("\n") { profile ->
                        listOf(
                            profile.id, profile.name, profile.address,
                            profile.transportLabel, profile.protocol,
                        ).joinToString("|") { it.replace('|', ' ').replace('\n', ' ') }
                    }
                    val searchOut = rustBrainCall(
                        "server_search_filter",
                        "query=${query.replace('\n', ' ')}\nselecting=${if (selecting) 1 else 0}\n$searchRows",
                    )
                    val visibleIds = searchOut?.lineSequence()
                        ?.firstOrNull { it.startsWith("visibleIds=") }?.substringAfter('=')
                    val keep = visibleIds?.let {
                        if (it.isEmpty()) emptySet() else it.split(',').toSet()
                    }
                    val noMatch = searchOut?.lineSequence()
                        ?.firstOrNull { it.startsWith("noMatch=") }?.substringAfter('=') == "1"
                    keep to noMatch
                }
                val visibleOrder = if (searchKeepIds == null) order else {
                    order.filter { it.id in searchKeepIds }
                }
                Box(Modifier.fillMaxSize()) {
                    LazyVerticalGrid(
                        state = gridState,
                        columns = dev.cluvex.zedsecure.ui.noir.NoirServersColumns(twoColumns),
                        modifier = Modifier.fillMaxSize().then(groupSwipe).mouseDragScrollVertical(gridState),
                        contentPadding = gridPadding,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(dev.cluvex.zedsecure.ui.noir.noirServersGap()),
                    ) {
                        if (openSubscription != null) {
                            item(key = "provider-${openSubscription.id}", span = { GridItemSpan(maxLineSpan) }) {
                                dev.cluvex.zedsecure.ui.noir.NoirServersProviderCard(
                                    sub = openSubscription,
                                    serverCount = shown.size,
                                    updatedAgo = dev.cluvex.zedsecure.ui.noir.noirUpdatedAgo(openSubscription.lastUpdated),
                                    updating = updatingSubId == openSubscription.id,
                                    onUpdate = { updateSubscription(openSubscription) },
                                    onManage = { showSubs = true },
                                    onOpenUrl = { platform.openUri(it) },
                                    modifier = Modifier.padding(bottom = 8.dp),
                                )
                            }
                        }

                        if (autoMembers.size >= 2) {
                            item(key = "auto-select", span = { GridItemSpan(maxLineSpan) }) {
                                AutoSelectCard(
                                    groupLabel = autoLabel,
                                    memberCount = autoMembers.size,
                                    active = activeId == autoId,
                                    live = autoLive,
                                    memberName = { id -> profiles.firstOrNull { it.id == id }?.name },
                                    onSelect = {
                                        repository.setActive(autoId)
                                        onServerActivated()
                                    },
                                    onDetails = { showAutoSheet = true },
                                    personalization = personalization,
                                    modifier = Modifier.padding(bottom = 8.dp),
                                )
                            }
                        }
                        if (searchNoMatch) {
                            item(key = "noir-no-match", span = { GridItemSpan(maxLineSpan) }) {
                                dev.cluvex.zedsecure.ui.noir.NoirServersNoMatch(onClear = { query = "" })
                            }
                        }
                        gridItemsIndexed(visibleOrder, key = { _, p -> p.id }) { position, profile ->
                            ReorderableItem(reorderState, key = profile.id) {
                                Box(

                                    Modifier
                                        .then(Modifier.noirServersRise(position, noirEntrance))

                                        .then(if (position == 0) Modifier.tourTarget(TourTargets.SERVER_CARD) else Modifier)
                                        .then(

                                            if (selecting || query.isNotBlank()) Modifier
                                            else Modifier.longPressDraggableHandle(
                                                onDragStopped = { repository.reorder(order.map { it.id }) },
                                            ),
                                        ),
                                ) {
                                    card(profile, position, visibleOrder.size)
                                }
                            }
                        }
                    }
                    GridScrollbar(
                        state = gridState,
                        modifier = Modifier
                            .align(Alignment.CenterEnd)
                            .fillMaxHeight()
                            .padding(
                                top = gridPadding.calculateTopPadding(),
                                bottom = gridPadding.calculateBottomPadding(),
                                end = 2.dp,
                            ),
                    )
                }
            }
        }

    }

    ovpnPrompt?.let { prompt ->
        var username by remember(prompt) { mutableStateOf("") }
        var password by remember(prompt) { mutableStateOf("") }
        val save = {
            val text = prompt.text
            val name = prompt.name
            val user = username
            val pass = password
            ovpnPrompt = null
            scope.launch {
                repository.addOvpn(text, name = name, username = user, password = pass)
                    .onSuccess { platform.toast(getString(Res.string.servers_imported, 1)) }
                    .onFailure { toastImportFailure(it) }
            }
            Unit
        }
        AlertDialog(
            onDismissRequest = { ovpnPrompt = null },
            title = { Text(stringResource(Res.string.ovpn_credentials_title)) },
            text = {
                Column {
                    Text(stringResource(Res.string.ovpn_credentials_body, prompt.name))
                    Spacer(Modifier.height(12.dp))
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it },
                        singleLine = true,
                        label = { Text(stringResource(Res.string.ovpn_username)) },
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        singleLine = true,
                        label = { Text(stringResource(Res.string.ovpn_password)) },
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { save() }),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = save) { Text(stringResource(Res.string.action_save)) }
            },
            dismissButton = {
                TextButton(onClick = { ovpnPrompt = null }) { Text(stringResource(Res.string.action_cancel)) }
            },
        )
    }

    if (showAddSheet) {
        AddServerSheet(
            onDismiss = { showAddSheet = false },
            onPasteLink = {
                showAddSheet = false
                importFromClipboard()
            },
            onImportFile = {
                showAddSheet = false
                importFromFile()
            },
            onScanQr = {
                showAddSheet = false
                platform.scanQrCode { text -> if (text != null) importScanned(text) }
            },
            onScanQrImage = {
                showAddSheet = false
                platform.scanQrFromImage { text -> if (text != null) importScanned(text) }
            },
            onManual = {
                showAddSheet = false
                showManual = true
            },
            onCustom = {
                showAddSheet = false
                showCustomJson = true
            },
            onPsiphon = {
                showAddSheet = false
                showPsiphon = true
            },
            onGeph = {
                showAddSheet = false
                gephTarget = subscriptions.firstOrNull { it.isGeph }
                showGeph = true
            },
            onAether = {
                showAddSheet = false
                showAether = true
            },
            onDnsTunnel = {
                showAddSheet = false
                showDnsTunnel = true
            },
            onMasterDns = {
                showAddSheet = false
                showMasterDns = true
            },
            onOpenConnect = {
                showAddSheet = false
                showOpenConnect = true
            },
            onIkev2 = {
                showAddSheet = false
                showIkev2 = true
            },
            onTor = {
                showAddSheet = false
                repository.addTor("Tor")

                toastRes(Res.string.tor_added)
            },
            onSsh = {
                showAddSheet = false
                showSsh = true
            },
            onWarp = {
                showAddSheet = false
                showWarp = true
            },
            onSniSpoof = {
                showAddSheet = false
                showSniSpoof = true
            },
            onProxyChain = {
                showAddSheet = false
                showProxyChain = true
            },
            onCrossChain = {
                showAddSheet = false
                showCrossChain = true
            },
            onSubscription = {
                showAddSheet = false
                showSubs = true
            },
        )
    }

    if (showWarp) {
        WarpDialog(
            onDismiss = { showWarp = false },
            onRegistered = { link ->
                showWarp = false
                repository.importText(link)
                    .onSuccess { toastRes(Res.string.warp_added) }
                    .onFailure { toastImportFailure(it) }
            },
        )
    }

    if (showManual) {
        ManualConfigSheet(
            onDismiss = { showManual = false },
            onSave = { link ->
                showManual = false
                repository.importText(link)
                    .onSuccess { toastRes(Res.string.servers_imported, it) }
                    .onFailure { toastImportFailure(it) }
            },
        )
    }

    if (showDnsTunnel) {
        DnsTunnelSheet(
            repository = repository,
            onDismiss = { showDnsTunnel = false },
            onSave = { name, settings ->
                showDnsTunnel = false
                repository.addDnsTunnel(settings, name)
                onServerActivated()
            },
        )
    }

    if (showMasterDns) {
        MasterDnsSheet(
            repository = repository,
            onDismiss = { showMasterDns = false },
            onSave = { name, settings ->
                showMasterDns = false
                repository.addMasterDns(settings, name)
                onServerActivated()
            },
        )
    }

    if (showOpenConnect) {
        OpenConnectSheet(
            onDismiss = { showOpenConnect = false },
            onSave = { name, settings ->
                showOpenConnect = false
                repository.addOpenConnect(settings, name)
                onServerActivated()
            },
        )
    }

    if (showIkev2) {
        Ikev2Sheet(
            onDismiss = { showIkev2 = false },
            onSave = { name, settings ->
                showIkev2 = false
                repository.addIkev2(settings, name)
                onServerActivated()
            },
        )
    }

    if (showSsh) {
        SshSheet(
            onDismiss = { showSsh = false },
            onSave = { name, settings ->
                showSsh = false
                repository.addSsh(settings, name)
                onServerActivated()
            },
        )
    }

    if (showSniSpoof) {
        SniSpoofSheet(
            candidates = spoofCandidates,
            onDismiss = { showSniSpoof = false },
            onSave = { name, settings ->
                showSniSpoof = false
                repository.addSniSpoof(settings, name)
                onServerActivated()
            },
        )
    }

    if (showProxyChain) {
        ProxyChainSheet(
            candidates = chainCandidates,
            onDismiss = { showProxyChain = false },
            onSave = { name, memberIds ->
                showProxyChain = false
                repository.addProxyChain(memberIds, name)
                onServerActivated()
            },
        )
    }

    if (showCrossChain) {
        CrossChainSheet(
            exits = crossExits,
            carriers = crossCarriers,
            pairError = crossPairError,
            onDismiss = { showCrossChain = false },
            onSave = { name, innerId, outerId ->
                showCrossChain = false
                repository.addCrossChain(innerId = innerId, outerId = outerId, name = name)
                onServerActivated()
            },
        )
    }

    if (showAether) {
        AetherSheet(
            onDismiss = { showAether = false },
            onSave = { name, settings ->
                showAether = false
                repository.addAether(settings, name)
                onServerActivated()
            },
        )
    }

    if (showPsiphon) {
        PsiphonSheet(
            onDismiss = { showPsiphon = false },
            onSave = { name, settings ->
                showPsiphon = false
                repository.addPsiphon(settings, name)
                onServerActivated()
            },
        )
    }

    if (showGeph) {
        GephSheet(
            repository = repository,
            existingSubId = gephTarget?.id,
            onDismiss = {
                showGeph = false
                gephTarget = null
            },
            onAdded = {
                showGeph = false
                gephTarget = null
                toastRes(Res.string.geph_added)
                onServerActivated()
            },
        )
    }

    if (showSubs) {
        SubscriptionsSheet(
            repository = repository,
            onDismiss = { showSubs = false },
        )
    }

    if (showCustomJson) {
        RawJsonSheet(
            title = stringResource(Res.string.servers_add_custom),
            initial = "",
            onDismiss = { showCustomJson = false },
            onSave = { text ->
                repository.importText(text).fold(
                    onSuccess = { count ->
                        if (count > 0) {
                            toastRes(Res.string.servers_imported, count)
                            showCustomJson = false
                            null
                        } else {
                            customJsonInvalid
                        }
                    },
                    onFailure = { it.message?.take(160)?.ifBlank { null } ?: customJsonInvalid },
                )
            },
            allowList = true,
        )
    }

    if (obfuscateCandidates.isNotEmpty()) {
        val pending = obfuscateCandidates
        AlertDialog(
            onDismissRequest = { obfuscateCandidates = emptyList() },
            title = { Text(stringResource(Res.string.wg_obfuscate_title)) },
            text = { Text(stringResource(Res.string.wg_obfuscate_body, pending.size)) },
            confirmButton = {
                TextButton(onClick = {
                    val n = repository.enableWireguardObfuscation(pending)
                    obfuscateCandidates = emptyList()
                    toastRes(Res.string.wg_obfuscate_done, n)
                }) { Text(stringResource(Res.string.wg_obfuscate_enable)) }
            },
            dismissButton = {
                TextButton(onClick = { obfuscateCandidates = emptyList() }) {
                    Text(stringResource(Res.string.wg_obfuscate_keep))
                }
            },
        )
    }

    qrTarget?.let { (qrTitle, qrText) ->
        dev.cluvex.zedsecure.ui.components.QrDialog(
            title = qrTitle,
            text = qrText,
            copyLabel = stringResource(Res.string.action_copy),
            shareLabel = stringResource(Res.string.action_share),
            closeLabel = stringResource(Res.string.action_close),
            unsupportedLabel = stringResource(Res.string.qr_too_large),
            onCopy = { platform.copyToClipboard(qrText); toastRes(Res.string.copied) },
            onShare = { platform.shareText(qrText) },
            onDismiss = { qrTarget = null },
        )
    }

    editTarget?.let { target ->
        val singBoxFormLink = remember(target.id, editAsJson) { if (editAsJson) null else singBoxFormLinkOf(target) }
        val singBoxExtras = remember(target.id, editAsJson) {
            if (editAsJson) {
                null
            } else {
                (target.source as? dev.cluvex.zedsecure.domain.config.ProfileSource.SingBox)?.json
                    ?.let { dev.cluvex.zedsecure.domain.config.SingBoxLinks.fragmentExtras(it) }
            }
        }
        when {
            singBoxFormLink != null -> {
                ManualConfigSheet(
                    initialSingBoxLink = singBoxFormLink,
                    onEditJson = { editAsJson = true },
                    onDismiss = { editTarget = null },
                    onSave = { link ->
                        val updated = runCatching {
                            VpnProfile.fromAnyLink(
                                link = link,
                                id = target.id,
                                addedAt = target.addedAt,
                                subscriptionId = target.subscriptionId,
                            )
                        }.getOrNull()
                        if (updated == null) {
                            toastRes(Res.string.config_invalid)
                        } else {
                            val kept = singBoxExtras?.let { extras ->
                                (updated.source as? dev.cluvex.zedsecure.domain.config.ProfileSource.SingBox)?.let { src ->
                                    updated.copy(source = src.copy(json = dev.cluvex.zedsecure.domain.config.SingBoxLinks.withExtras(src.json, extras)))
                                }
                            } ?: updated
                            repository.update(kept.copy(lastPingMs = target.lastPingMs, countryCode = target.countryCode))
                            toastRes(Res.string.saved)
                        }
                        editTarget = null
                    },
                )
            }
            target.isSingBox && target.standardLink == null || target.isSingBoxConfig -> {
                val source = target.source
                RawJsonSheet(
                    title = stringResource(Res.string.singbox_json_title),
                    initial = when (source) {
                        is dev.cluvex.zedsecure.domain.config.ProfileSource.SingBox -> source.json
                        is dev.cluvex.zedsecure.domain.config.ProfileSource.SingBoxConfig -> source.json
                        else -> ""
                    },
                    onDismiss = { editTarget = null },
                    onSave = { text ->
                        repository.updateSingBox(target.id, text).fold(
                            onSuccess = {
                                toastRes(Res.string.saved)
                                editTarget = null
                                null
                            },
                            onFailure = { it.message?.take(160)?.ifBlank { null } ?: singBoxJsonInvalid },
                        )
                    },
                    flavour = JsonFlavour.SingBox,
                )
            }
            target.isCustom -> {
                RawJsonSheet(
                    title = stringResource(Res.string.custom_json_title),
                    initial = target.rawPayload().orEmpty(),
                    onDismiss = { editTarget = null },
                    onSave = { text ->
                        repository.updateRawJson(target.id, text).fold(
                            onSuccess = {
                                toastRes(Res.string.saved)
                                editTarget = null
                                null
                            },
                            onFailure = { it.message?.take(160)?.ifBlank { null } ?: customJsonInvalid },
                        )
                    },
                )
            }

            target.isAether -> {
                AetherSheet(
                    initial = target.aetherSettings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->
                        repository.addAether(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isGeph -> {
                GephSheet(
                    repository = repository,
                    existingSubId = target.subscriptionId.takeIf { it.isNotBlank() },
                    onDismiss = { editTarget = null },
                    onAdded = { editTarget = null },
                )
            }
            target.isPsiphon -> {
                PsiphonSheet(
                    initial = target.psiphonSettings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->
                        repository.addPsiphon(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isDnsTunnel -> {
                DnsTunnelSheet(
                    initial = target.dnsTunnelSettings(),
                    initialName = target.name,
                    repository = repository,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->

                        repository.addDnsTunnel(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isMasterDns -> {
                MasterDnsSheet(
                    initial = target.masterDnsSettings(),
                    initialName = target.name,
                    repository = repository,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->
                        repository.addMasterDns(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isOpenConnect -> {
                OpenConnectSheet(
                    initial = target.openConnectSettings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->
                        repository.addOpenConnect(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isIkev2 -> {
                Ikev2Sheet(
                    initial = target.ikev2Settings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->
                        repository.addIkev2(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isSniSpoof -> {
                SniSpoofSheet(
                    candidates = spoofCandidates,
                    initial = target.sniSpoofSettings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->
                        repository.addSniSpoof(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isProxyChain -> {
                ProxyChainSheet(
                    candidates = chainCandidates,
                    initialName = target.name,
                    initialMemberIds = target.proxyChainSettings().orEmpty(),
                    onDismiss = { editTarget = null },
                    onSave = { name, memberIds ->
                        repository.addProxyChain(memberIds, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isCrossChain -> {
                val (inId, outId) = target.crossChainSettings() ?: ("" to "")
                CrossChainSheet(
                    exits = crossExits,
                    carriers = crossCarriers,
                    pairError = crossPairError,
                    initialName = target.name,
                    initialInnerId = inId,
                    initialOuterId = outId,
                    onDismiss = { editTarget = null },
                    onSave = { name, innerId, outerId ->
                        repository.addCrossChain(innerId, outerId, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isSsh -> {
                SshSheet(
                    initial = target.sshSettings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->
                        repository.update(
                            VpnProfile.fromSsh(settings = settings, id = target.id, addedAt = target.addedAt, name = name),
                        )
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            else -> {
                val parsed = remember(target.id) { target.linkServer }
                if (parsed == null) {
                    LaunchedEffect(target.id) {
                        toastRes(Res.string.edit_unsupported)
                        editTarget = null
                    }
                } else {
                    ManualConfigSheet(
                        initial = parsed,
                        onDismiss = { editTarget = null },
                        onSave = { link ->
                            val updated = runCatching {
                                VpnProfile.fromAnyLink(
                                    link = link,
                                    id = target.id,
                                    addedAt = target.addedAt,
                                    subscriptionId = target.subscriptionId,
                                )
                            }.getOrNull()
                            if (updated == null) {
                                toastRes(Res.string.config_invalid)
                            } else {
                                repository.update(updated.copy(lastPingMs = target.lastPingMs))
                                toastRes(Res.string.saved)
                            }
                            editTarget = null
                        },
                    )
                }
            }
        }
    }

    renameTarget?.let { target ->
        var name by remember(target.id) { mutableStateOf(target.name) }
        val save = {
            // Rust-first (3.4.55, op x20_name_validation): Rust
            // validates/trims the candidate name only (no config
            // or secret crosses). A name Rust rejects (over 64
            // chars, separator/bidi/control chars) or null/
            // malformed wire keeps the previous Kotlin candidate
            // unchanged, so no previously accepted name is lost.
            val candidate = name.trim().ifBlank { target.name }
            val rustName = rustBrainCall(
                "x20_name_validation",
                "---\n$candidate\n",
            )?.let { out ->
                val fields = out.lineSequence().mapNotNull { line ->
                    val i = line.indexOf('=')
                    if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
                }.toMap()
                fields["name"]?.takeIf {
                    fields["ok"] == "1" && fields["errors"].isNullOrEmpty() &&
                        fields["desc_len"] == "0" && it == candidate
                }
            }
            repository.rename(target.id, rustName ?: candidate)
            renameTarget = null
        }
        AlertDialog(
            onDismissRequest = { renameTarget = null },
            title = { Text(stringResource(Res.string.servers_rename)) },
            text = {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                    keyboardActions = KeyboardActions(onDone = { save() }),
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                TextButton(onClick = save) { Text(stringResource(Res.string.action_save)) }
            },
            dismissButton = {
                TextButton(onClick = { renameTarget = null }) {
                    Text(stringResource(Res.string.action_cancel))
                }
            },
        )
    }

    confirmDeleteInvalid?.let { count ->
        AlertDialog(
            onDismissRequest = { confirmDeleteInvalid = null },
            icon = { Icon(painterResource(Res.drawable.ic_delete), null) },
            title = { Text(stringResource(Res.string.del_invalid)) },
            text = { Text(stringResource(Res.string.del_invalid_confirm, count)) },
            confirmButton = {
                TextButton(
                    enabled = count > 0,
                    onClick = {
                        confirmDeleteInvalid = null
                        scope.launch {
                            val removed = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
                                repository.removeInvalid()
                            }
                            toastRes(Res.string.removed_count, removed)
                        }
                    },
                ) { Text(stringResource(Res.string.action_delete)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteInvalid = null }) {
                    Text(stringResource(Res.string.action_cancel))
                }
            },
        )
    }

    if (confirmDeleteAll) {
        AlertDialog(
            onDismissRequest = { confirmDeleteAll = false },
            icon = { Icon(painterResource(Res.drawable.ic_delete), null) },
            title = { Text(stringResource(Res.string.del_all)) },
            text = { Text(stringResource(Res.string.del_all_confirm)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmDeleteAll = false

                    val removed = servers.size
                    repository.removeAll { !it.isLocked }
                    toastRes(Res.string.removed_count, removed)
                }) { Text(stringResource(Res.string.action_delete)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteAll = false }) {
                    Text(stringResource(Res.string.action_cancel))
                }
            },
        )
    }

    if (moveSelectionTo) {
        AlertDialog(
            onDismissRequest = { moveSelectionTo = false },
            title = { Text(stringResource(Res.string.groups_move)) },
            text = {
                Column {
                    listOf("" to stringResource(Res.string.groups_manual)).plus(
                        subscriptions.map { it.id to it.name },
                    ).forEach { (id, label) ->
                        TextButton(
                            onClick = {
                                val moved = selected.size
                                repository.moveToGroup(selected, id)
                                moveSelectionTo = false
                                selecting = false
                                selected = emptySet()
                                toastRes(Res.string.select_moved, moved)
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(label, modifier = Modifier.weight(1f))
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { moveSelectionTo = false }) {
                    Text(stringResource(Res.string.action_cancel))
                }
            },
        )
    }

    if (confirmDeleteSelection) {
        AlertDialog(
            onDismissRequest = { confirmDeleteSelection = false },
            title = { Text(stringResource(Res.string.action_delete)) },
            text = { Text(stringResource(Res.string.select_delete_confirm, selected.size)) },
            confirmButton = {
                TextButton(onClick = {
                    val n = selected.size
                    repository.removeAll(selected)
                    confirmDeleteSelection = false
                    selecting = false
                    selected = emptySet()
                    toastRes(Res.string.removed_count, n)
                }) { Text(stringResource(Res.string.action_delete)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteSelection = false }) {
                    Text(stringResource(Res.string.action_cancel))
                }
            },
        )
    }

    moveTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { moveTarget = null },
            title = { Text(stringResource(Res.string.groups_move)) },
            text = {
                Column {
                    listOf("" to stringResource(Res.string.groups_manual)).plus(
                        subscriptions.map { it.id to it.name },
                    ).forEach { (id, label) ->
                        TextButton(
                            onClick = {
                                repository.moveToGroup(target.id, id)
                                moveTarget = null
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                label,
                                modifier = Modifier.weight(1f),
                                fontWeight = if (target.subscriptionId == id) FontWeight.Bold else FontWeight.Normal,
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { moveTarget = null }) { Text(stringResource(Res.string.action_cancel)) }
            },
        )
    }

    deleteTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { deleteTarget = null },
            icon = { Icon(painterResource(Res.drawable.ic_delete), null) },
            title = { Text(stringResource(Res.string.servers_delete_confirm_title)) },
            text = { Text(stringResource(Res.string.servers_delete_confirm_body, target.name)) },
            confirmButton = {
                TextButton(onClick = {
                    repository.remove(target.id)
                    deleteTarget = null
                }) { Text(stringResource(Res.string.action_delete)) }
            },
            dismissButton = {
                TextButton(onClick = { deleteTarget = null }) {
                    Text(stringResource(Res.string.action_cancel))
                }
            },
        )
    }
}


private data class ServerGroupPlan(
    val shownIds: List<String>,
    val headerCount: Int,
    val autoScope: String?,
    val autoId: String,
    val autoLabelKind: String,
)

// Strict key=value wire parse for the 3.4.55 server ops: a
// duplicate or malformed line makes the whole reply malformed.
private fun parseServerWireFields(out: String): Map<String, String>? {
    val fields = mutableMapOf<String, String>()
    for (line in out.split('\n')) {
        val i = line.indexOf('=')
        if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
            return null
        }
    }
    return fields
}

// Rust-first (3.4.56, op x20_favorites_history): the multi-select
// id list has exactly the favorites-list toggle semantics (append
// when absent, remove when present); there is no separate
// favorites/history store in the app. Ids only cross the wire.
// Null brain, wire-unsafe ids, malformed wire, or a list
// disagreeing with the Kotlin toggle falls back to Kotlin.
private fun toggleSelectedId(selected: Set<String>, id: String): Set<String> {
    val kotlin = if (id in selected) selected - id else selected + id
    fun wireSafe(value: String) = value.isNotEmpty() && value.length <= 128 &&
        value.all { it.isLetterOrDigit() && it.code < 128 || it in "-_.:" }
    if (!wireSafe(id) || selected.any { !wireSafe(it) }) return kotlin
    val fields = rustBrainCall(
        "x20_favorites_history",
        "op=toggle_fav\nid=$id\nfavorites=${selected.joinToString(",")}\nhistory=\ncap=20",
    )?.let { parseServerWireFields(it) } ?: return kotlin
    if (fields.keys != setOf("favorites", "history", "is_favorite") ||
        fields["history"] != "" ||
        fields["is_favorite"] != if (id in kotlin) "1" else "0"
    ) {
        return kotlin
    }
    val rust = fields.getValue("favorites")
        .takeIf { it.isNotEmpty() }?.split(',').orEmpty()
    return if (rust == kotlin.toList()) rust.toSet() else kotlin
}

// Rust-first (3.4.56, op x20_clipboard_parse): classify only.
// The clipboard text is a secret and never crosses; Kotlin
// classifies each line locally and only synthetic placeholder
// lines (scheme/kind markers) ride the wire. The returned
// action decides the empty-clipboard branch; import itself
// stays with importPasted, which also handles the text forms
// (WireGuard/JSON/Clash/OVPN) this classifier calls ignore.
// Null brain, oversized text, malformed wire, or a reply
// disagreeing with the Kotlin classification falls back to the
// Kotlin action.
private fun clipboardAction(text: String?): String {
    val kotlinEmpty = text.isNullOrBlank()
    if (text == null || text.length > 64 * 1024) {
        return if (kotlinEmpty) "empty" else "import"
    }
    val schemes = setOf(
        "vless", "vmess", "trojan", "ss", "hysteria", "hysteria2", "hy2",
        "wireguard", "wg", "awg", "socks", "socks5", "snispoof",
        "zedsecure", "ssh", "tor", "psiphon", "geph",
    )
    val kinds = ArrayList<String>()
    val synthetic = ArrayList<String>()
    var firstScheme = ""
    for (raw in text.lines()) {
        val line = raw.trim()
        if (line.isEmpty()) continue
        val scheme = if ("://" in line) {
            line.substringBefore("://").lowercase()
        } else {
            null
        }
        val kind = when {
            scheme != null && scheme in schemes -> "config"
            scheme == "https" -> "subscription"
            scheme == "http" -> "insecure_http"
            scheme != null -> "unknown"
            line.length >= 16 && line.all {
                it.isLetterOrDigit() && it.code < 128 || it in "+/=-_"
            } -> "base64_blob"
            else -> "text"
        }
        kinds += kind
        synthetic += when (kind) {
            "config" -> {
                if (firstScheme.isEmpty()) firstScheme = scheme.orEmpty()
                "$scheme://x"
            }
            "subscription" -> "https://x"
            "insecure_http" -> "http://x"
            "unknown" -> "zzz://x"
            "base64_blob" -> "AAAAAAAAAAAAAAAA"
            else -> "x"
        }
        if (kinds.size > 200) return if (kotlinEmpty) "empty" else "import"
    }
    val importable = kinds.count { it in setOf("config", "subscription", "base64_blob") }
    val kotlinAction = when {
        kinds.isEmpty() -> "empty"
        importable > 0 -> "import"
        else -> "ignore"
    }
    val fields = rustBrainCall(
        "x20_clipboard_parse",
        "---\n" + synthetic.joinToString("\n"),
    )?.let { parseServerWireFields(it) } ?: return kotlinAction
    if (fields.keys != setOf("action", "lines", "importable", "kinds", "first_scheme") ||
        fields["lines"] != kinds.size.toString() ||
        fields["importable"] != importable.toString() ||
        fields["kinds"] != kinds.joinToString(",") ||
        fields["first_scheme"] != firstScheme
    ) {
        return kotlinAction
    }
    return fields.getValue("action").takeIf { it == kotlinAction } ?: kotlinAction
}

// The ids must be a subsequence of the server ids (duplicates
// included), so a malformed reply can never invent or reorder
// a profile; anything else returns null for the Kotlin fallback.
private fun profilesInIdOrder(
    servers: List<VpnProfile>,
    ids: List<String>,
): List<VpnProfile>? {
    val out = ArrayList<VpnProfile>(ids.size)
    var index = 0
    for (id in ids) {
        while (index < servers.size && servers[index].id != id) index++
        if (index >= servers.size) return null
        out += servers[index]
        index++
    }
    return out
}

private fun serverGroupPlan(
    profiles: List<VpnProfile>,
    subIds: List<String>,
    groupIndex: Int,
): ServerGroupPlan? {
    val wireSafe = profiles.none { profile ->
        profile.id.isEmpty() ||
            profile.id.any { it in "|,\n\r" } ||
            profile.subscriptionId.any { it in "|\n\r" }
    } && subIds.none { subId ->
        subId.isEmpty() || subId.any { it in "|,\n\r" }
    }
    if (!wireSafe) return null
    val rows = profiles.joinToString("\n") { profile ->
        "${profile.id}|${profile.subscriptionId}|${if (profile.isLocked) 1 else 0}"
    }
    val fields = rustBrainCall(
        "server_group_plan",
        "groupIndex=$groupIndex\nsubIds=${subIds.joinToString(",")}" +
            "\nautoMemberCount=0\nactiveId=\n$rows",
    )?.let { parseServerWireFields(it) } ?: return null
    if (fields.keys != setOf(
            "shownIds", "headerCount", "autoScopeKind", "autoScopeId",
            "autoId", "autoLabelKind", "autoCardVisible", "autoCardActive",
        ) ||
        fields["autoCardVisible"] !in setOf("0", "1") ||
        fields["autoCardActive"] !in setOf("0", "1")
    ) {
        return null
    }
    val shownIds = fields.getValue("shownIds")
        .takeIf { it.isNotEmpty() }?.split(',').orEmpty()
    val headerCount = fields["headerCount"]?.toIntOrNull() ?: return null
    if (headerCount != shownIds.size) return null
    val servers = profiles.filterNot { it.isLocked }
    if (profilesInIdOrder(servers, shownIds) == null) return null
    val scopeKind = fields.getValue("autoScopeKind")
    val scopeId = fields.getValue("autoScopeId")
    val autoScope: String? = when (scopeKind) {
        "all" -> if (scopeId.isEmpty()) null else return null
        "manual" -> if (scopeId.isEmpty()) "" else return null
        "sub" -> if (scopeId in subIds) scopeId else return null
        else -> return null
    }
    val expectedAutoId = when (scopeKind) {
        "manual" -> "auto:manual"
        "sub" -> "auto:sub:$scopeId"
        else -> "auto:all"
    }
    if (fields["autoId"] != expectedAutoId) return null
    val expectedLabelKind = when (scopeKind) {
        "manual" -> "group_manual"
        "sub" -> "subscription_name"
        else -> "auto_group_all"
    }
    if (fields["autoLabelKind"] != expectedLabelKind) return null
    return ServerGroupPlan(
        shownIds = shownIds,
        headerCount = headerCount,
        autoScope = autoScope,
        autoId = expectedAutoId,
        autoLabelKind = expectedLabelKind,
    )
}

@Composable
private fun GroupTab(
    label: String,
    count: Int,
    selected: Boolean,
    onClick: () -> Unit,
    onMenu: (() -> Unit)? = null,
) {
    dev.cluvex.zedsecure.ui.noir.NoirChip(
        label = label,
        selected = selected,
        onClick = onClick,
        count = count,
        onLongClick = onMenu,
        modifier = if (onMenu != null) Modifier.onSecondaryClick(onMenu) else Modifier,
    )

}

@Composable
private fun AddServerSheet(
    onDismiss: () -> Unit,
    onPasteLink: () -> Unit,
    onImportFile: () -> Unit,
    onScanQr: () -> Unit,
    onScanQrImage: () -> Unit,
    onManual: () -> Unit,
    onCustom: () -> Unit,
    onPsiphon: () -> Unit,
    onAether: () -> Unit,
    onDnsTunnel: () -> Unit,
    onMasterDns: () -> Unit,
    onOpenConnect: () -> Unit,
    onIkev2: () -> Unit,
    onTor: () -> Unit,
    onSsh: () -> Unit,
    onWarp: () -> Unit,
    onSniSpoof: () -> Unit,
    onProxyChain: () -> Unit,
    onCrossChain: () -> Unit,
    onSubscription: () -> Unit,
    onGeph: () -> Unit = {},
) {
    dev.cluvex.zedsecure.ui.noir.NoirServersAddSheet(
        onDismiss, onPasteLink, onImportFile, onScanQr, onScanQrImage, onManual, onCustom, onPsiphon, onAether, onDnsTunnel,
        onMasterDns, onOpenConnect, onIkev2, onTor, onSsh, onWarp, onSniSpoof, onProxyChain, onCrossChain, onSubscription,
        onGeph = onGeph,
    )

}

@Composable
private fun RawJsonSheet(
    title: String,
    initial: String,
    onDismiss: () -> Unit,

    onSave: (String) -> String?,

    flavour: JsonFlavour = JsonFlavour.Xray,

    allowList: Boolean = false,
) {
    val platform = LocalPlatform.current
    var text by remember { mutableStateOf(initial) }

    val parsed = remember(text) {
        runCatching { JsonEditor.json.parseToJsonElement(dev.cluvex.zedsecure.domain.config.Jsonc.strip(text)) }
    }
    val lines = remember(text) { text.count { it == '\n' } + 1 }

    var saveError by remember { mutableStateOf<String?>(null) }
    androidx.compose.runtime.LaunchedEffect(text) { saveError = null }

    val usable = remember(text, flavour) {
        parsed.isSuccess && when (flavour) {
            JsonFlavour.Xray -> dev.cluvex.zedsecure.domain.config.CustomConfig.looksLikeCustomJson(text) &&
                (allowList || parsed.getOrNull() is kotlinx.serialization.json.JsonObject)
            JsonFlavour.SingBox ->
                dev.cluvex.zedsecure.domain.config.SingBoxJson.shapeOf(text) !=
                    dev.cluvex.zedsecure.domain.config.SingBoxJson.Shape.None
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,

        sheetState = rememberBottomSheetState(SheetValue.Hidden, setOf(SheetValue.Hidden, SheetValue.Expanded)),
    ) {
        Column(
            Modifier
                .fillMaxSize()
                .imePadding()
                .padding(start = 20.dp, end = 20.dp, bottom = 20.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)

            androidx.compose.foundation.layout.FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                AssistChip(
                    onClick = { parsed.getOrNull()?.let { text = JsonEditor.pretty.encodeToString(it) } },
                    enabled = parsed.isSuccess,
                    label = { Text(stringResource(Res.string.json_format)) },
                )
                AssistChip(
                    onClick = { parsed.getOrNull()?.let { text = JsonEditor.json.encodeToString(it) } },
                    enabled = parsed.isSuccess,
                    label = { Text(stringResource(Res.string.json_minify)) },
                )
                AssistChip(
                    onClick = { platform.copyToClipboard(text) },
                    label = { Text(stringResource(Res.string.action_copy)) },
                )
                AssistChip(
                    onClick = { platform.readClipboard()?.takeIf { it.isNotBlank() }?.let { text = it } },
                    label = { Text(stringResource(Res.string.json_paste)) },
                )
            }

            Text(
                text = saveError ?: parsed.fold(
                    onSuccess = {
                        if (usable) {
                            stringResource(Res.string.json_valid, lines)
                        } else when (flavour) {
                            JsonFlavour.Xray -> stringResource(Res.string.custom_json_invalid)
                            JsonFlavour.SingBox -> stringResource(Res.string.singbox_json_invalid)
                        }
                    },
                    onFailure = {
                        stringResource(Res.string.json_broken, it.message?.take(120).orEmpty())
                    },
                ),
                style = MaterialTheme.typography.labelSmall,
                color = if (usable && saveError == null) MaterialTheme.colorScheme.primary
                else MaterialTheme.colorScheme.error,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
            )

            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                label = { Text(stringResource(Res.string.custom_json_hint)) },
                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                keyboardOptions = KeyboardOptions(
                    capitalization = KeyboardCapitalization.None,
                    autoCorrectEnabled = false,
                ),
                isError = text.isNotBlank() && !usable,

                modifier = Modifier.fillMaxWidth().weight(1f),
            )

            Button(
                onClick = { saveError = onSave(text.trim()) },
                enabled = usable,
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Text(stringResource(Res.string.action_save), fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

private enum class JsonFlavour { Xray, SingBox }

private object JsonEditor {
    val json = kotlinx.serialization.json.Json { prettyPrint = false }
    val pretty = kotlinx.serialization.json.Json { prettyPrint = true }
}

private data class OvpnPrompt(val text: String, val name: String)

private fun singBoxFormLinkOf(profile: VpnProfile): String? {
    val source = profile.source as? dev.cluvex.zedsecure.domain.config.ProfileSource.SingBox ?: return null
    source.link?.let { link -> return link.takeIf { dev.cluvex.zedsecure.domain.config.SingBoxLinks.handles(it) } }
    val root = runCatching {
        kotlinx.serialization.json.Json.parseToJsonElement(dev.cluvex.zedsecure.domain.config.Jsonc.strip(source.json))
    }.getOrNull() as? kotlinx.serialization.json.JsonObject ?: return null
    if (root.containsKey("endpoints")) return null
    val outbound = (root["outbounds"] as? kotlinx.serialization.json.JsonArray)?.singleOrNull()
        as? kotlinx.serialization.json.JsonObject ?: return null
    if (!dev.cluvex.zedsecure.domain.config.SingBoxLinks.formEditable(outbound)) return null
    val tag = (outbound["tag"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: profile.name
    return dev.cluvex.zedsecure.domain.config.SingBoxLinks.build(outbound, tag)
}

@Composable
private fun androidx.compose.foundation.layout.ColumnScope.ServerMenuItems(
    profile: VpnProfile,
    shareLink: String?,
    onShare: () -> Unit,
    onShareQr: () -> Unit,
    onEdit: () -> Unit,
    onRename: () -> Unit,
    onMoveGroup: (() -> Unit)?,
    onPingTcp: () -> Unit,
    onPingReal: () -> Unit,
    onDelete: () -> Unit,
    close: () -> Unit,
) {
    dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
        text = stringResource(Res.string.action_share),
        icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Share,

        enabled = shareLink != null,
        onClick = { close(); onShare() },
    )
    dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
        text = stringResource(Res.string.action_share_qr),
        icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Qr,
        enabled = shareLink != null,
        onClick = { close(); onShareQr() },
    )
    dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
        text = stringResource(Res.string.action_edit),
        icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Pencil,
        enabled = profile.isEditable,
        onClick = { close(); onEdit() },
    )
    dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
        text = stringResource(Res.string.servers_rename),
        icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Doc,
        onClick = { close(); onRename() },
    )
    onMoveGroup?.let { move ->
        dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
            text = stringResource(Res.string.groups_move),
            icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Folder,
            onClick = { close(); move() },
        )
    }

    if ((!profile.isManagedTunnel || profile.isSingBoxConfig) && !profile.isDnsBasedTunnel) {
        dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
            text = stringResource(Res.string.ping_tcp),
            icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Speed,
            onClick = { close(); onPingTcp() },
        )
        dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
            text = stringResource(Res.string.ping_real),
            icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Bolt,
            onClick = { close(); onPingReal() },
        )
    }
    dev.cluvex.zedsecure.ui.noir.NoirHairline(Modifier.padding(vertical = 4.dp))
    dev.cluvex.zedsecure.ui.noir.NoirMenuItem(
        text = stringResource(Res.string.action_delete),
        icon = dev.cluvex.zedsecure.ui.noir.NoirIcons.Trash,
        destructive = true,
        onClick = { close(); onDelete() },
    )
}
