@file:OptIn(
    androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class,
    androidx.compose.foundation.layout.ExperimentalLayoutApi::class,
)

package dev.cluvex.zedsecure.ui.onboarding

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.cluvex.zedsecure.domain.model.AppLanguage
import dev.cluvex.zedsecure.domain.model.nativeName
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.domain.model.NoirConnect
import dev.cluvex.zedsecure.domain.model.RoutingPresets
import dev.cluvex.zedsecure.domain.model.RulesetItem
import dev.cluvex.zedsecure.domain.model.ThemeMode
import dev.cluvex.zedsecure.platform.rustBrainCall
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.components.MorphingBlob
import dev.cluvex.zedsecure.ui.noir.Noir
import dev.cluvex.zedsecure.ui.noir.NoirCard
import dev.cluvex.zedsecure.ui.noir.NoirFlagBase
import dev.cluvex.zedsecure.ui.noir.NoirPalette
import dev.cluvex.zedsecure.ui.noir.NoirSearchField
import dev.cluvex.zedsecure.ui.noir.NoirShapes
import dev.cluvex.zedsecure.ui.noir.NoirSwitch
import dev.cluvex.zedsecure.ui.noir.NoirType
import androidx.compose.foundation.shape.CircleShape
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import org.jetbrains.compose.resources.painterResource
import org.jetbrains.compose.resources.stringResource

const val ONBOARDING_VERSION = 2

private const val LAST_STEP = 4

private enum class RegionSource { Sim, MobileNetwork, Network, Language }

private data class RegionGuess(val code: String, val source: RegionSource)

private fun localGuesses(platform: dev.cluvex.zedsecure.ui.platform.Platform): List<RegionGuess> = buildList {
    platform.simCountry?.let { add(RegionGuess(it, RegionSource.Sim)) }
    platform.mobileNetworkCountry?.let { add(RegionGuess(it, RegionSource.MobileNetwork)) }
    java.util.Locale.getDefault().country.uppercase()
        .takeIf { it.length == 2 && it.all { ch -> ch in 'A'..'Z' } }
        ?.let { add(RegionGuess(it, RegionSource.Language)) }
}

@Composable
private fun rememberRegionGuesses(): List<RegionGuess> {
    val platform = dev.cluvex.zedsecure.ui.platform.LocalPlatform.current
    var guesses by remember { mutableStateOf(localGuesses(platform)) }
    androidx.compose.runtime.LaunchedEffect(Unit) {
        val viaVpn = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            dev.cluvex.zedsecure.core.VpnManager.deviceVpnActive()
        }
        if (viaVpn) return@LaunchedEffect
        val info = kotlinx.coroutines.withTimeoutOrNull(NETWORK_LOOKUP_MS) {
            runCatching { dev.cluvex.zedsecure.data.net.NetworkInfoRepository().fetchInfo(force = true) }.getOrNull()
        } ?: return@LaunchedEffect
        if (info.underVpn) return@LaunchedEffect
        val code = info.countryCode?.trim()?.uppercase()?.takeIf { it.length == 2 } ?: return@LaunchedEffect
        guesses = guesses + RegionGuess(code, RegionSource.Network)
    }
    return guesses
}

private const val NETWORK_LOOKUP_MS = 8_000L

private data class OnboardingDecision(
    val nextStep: Int,
    val commit: Boolean,
    val startTour: Boolean,
)

// Rust-first (3.4.55, op final8_onboarding_state): step/region
// codes/flags only — no settings values or secrets cross the
// wire, and Compose still renders and persists. Skip must not
// commit, finish/start-tour must commit first, exactly as the
// Kotlin flow below. Null/malformed wire, an invalid region
// code, or a reply inconsistent with the Kotlin transition
// returns null and the Kotlin transition stays in charge.
private fun onboardingDecision(
    action: String,
    step: Int,
    region: String,
    picked: Boolean,
    replay: Boolean,
    settings: AppSettings,
    guesses: List<RegionGuess>,
    applyRules: Boolean,
    directLocal: Boolean,
    blockAds: Boolean,
    blockQuic: Boolean,
    directTorrent: Boolean,
    proxyAll: Boolean,
): OnboardingDecision? {
    fun codeOk(v: String) = v.isEmpty() ||
        (v.length == 2 && v.all { it in 'A'..'Z' })
    if (!codeOk(region) || !codeOk(settings.regionCode) ||
        guesses.any { !codeOk(it.code) }
    ) {
        return null
    }
    fun guess(source: RegionSource) =
        guesses.firstOrNull { it.source == source }?.code.orEmpty()
    fun bit(v: Boolean) = if (v) 1 else 0
    val input = listOf(
        "stored_version=${settings.onboardingVersion}",
        "current_version=$ONBOARDING_VERSION",
        "step=$step",
        "replay=${bit(replay)}",
        "app_locked=0",
        "region=$region",
        "stored_region=${settings.regionCode}",
        "picked=${bit(picked)}",
        "guess_sim=${guess(RegionSource.Sim)}",
        "guess_mobile=${guess(RegionSource.MobileNetwork)}",
        "guess_network=${guess(RegionSource.Network)}",
        "guess_language=${guess(RegionSource.Language)}",
        "action=$action",
        "apply_rules=${bit(applyRules)}",
        "direct_local=${bit(directLocal)}",
        "block_ads=${bit(blockAds)}",
        "block_quic=${bit(blockQuic)}",
        "direct_torrent=${bit(directTorrent)}",
        "proxy_all=${bit(proxyAll)}",
    ).joinToString("\n")
    val out = rustBrainCall("final8_onboarding_state", input) ?: return null
    val fields = mutableMapOf<String, String>()
    for (line in out.split('\n')) {
        val i = line.indexOf('=')
        if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
            return null
        }
    }
    val kotlinAllowed = when (action) {
        "next" -> step < LAST_STEP && (step != 1 || region.isNotBlank())
        "back" -> step > 0
        "skip" -> step < LAST_STEP
        "finish", "start_tour" -> step == LAST_STEP
        else -> return null
    }
    val kotlinNext = when {
        action == "next" && kotlinAllowed -> step + 1
        action == "back" && kotlinAllowed -> step - 1
        else -> step
    }
    val kotlinCommit = kotlinAllowed && (action == "finish" || action == "start_tour")
    if (fields["stage"] != "onboarding" || fields["design"] != "noir" ||
        fields["execute_kotlin"] != "1" || fields["lock_bypass"] != "0" ||
        fields["step"] != step.toString() ||
        fields["action_allowed"] != bit(kotlinAllowed).toString() ||
        fields["next_step"] != kotlinNext.toString() ||
        fields["commit"] != bit(kotlinCommit).toString() ||
        fields["start_tour"] != bit(kotlinAllowed && action == "start_tour").toString() ||
        fields["apply_rules"] != bit(applyRules).toString() ||
        !codeOk(fields["region"].orEmpty()) ||
        (kotlinAllowed && (action == "skip" || kotlinCommit) &&
            fields["persist_version"] !=
            maxOf(settings.onboardingVersion, ONBOARDING_VERSION).toString())
    ) {
        return null
    }
    return OnboardingDecision(
        nextStep = kotlinNext,
        commit = kotlinCommit,
        startTour = kotlinAllowed && action == "start_tour",
    )
}

@Composable
fun OnboardingFlow(
    settings: AppSettings,
    onUpdate: ((AppSettings) -> AppSettings) -> Unit,
    onLanguage: (AppLanguage) -> Unit,
    onStartTour: () -> Unit,
    onFinish: () -> Unit,
    replay: Boolean = false,
) {
    val c = Noir.colors
    var step by rememberSaveable { mutableIntStateOf(0) }
    var region by rememberSaveable { mutableStateOf(settings.regionCode) }
    var picked by rememberSaveable { mutableStateOf(settings.regionCode.isNotBlank()) }
    val guesses = rememberRegionGuesses()
    val best = guesses.minByOrNull { it.source.ordinal }
    androidx.compose.runtime.LaunchedEffect(best) {
        if (!picked && best != null) region = best.code
    }
    var directLocal by rememberSaveable { mutableStateOf(true) }
    var blockAds by rememberSaveable { mutableStateOf(true) }
    var blockQuic by rememberSaveable { mutableStateOf(true) }
    var directTorrent by rememberSaveable { mutableStateOf(true) }
    var proxyAll by rememberSaveable { mutableStateOf(false) }
    var applyRules by rememberSaveable { mutableStateOf(!replay) }

    val options = RoutingPresets.RegionOptions(directLocal, blockAds, blockQuic, directTorrent, proxyAll)
    val preview = remember(region, options) { RoutingPresets.forRegion(region, options) }

    fun commit() {
        onUpdate {
            val next = it.copy(
                regionCode = region,
                geoFilesSource = if (it.regionCode.equals(region, ignoreCase = true)) it.geoFilesSource
                else dev.cluvex.zedsecure.domain.model.GeoFilesSource.forCountry(region),
                geoSourceMatched = true,
            )
            if (!applyRules) next
            else next.copy(
                rulesets = RoutingPresets.apply(it.rulesets, RoutingPresets.forRegion(region, options)),
                routingSeeded = true,
                routingMigrated = true,
            )
        }
    }

    fun decision(action: String) = onboardingDecision(
        action = action,
        step = step,
        region = region,
        picked = picked,
        replay = replay,
        settings = settings,
        guesses = guesses,
        applyRules = applyRules,
        directLocal = directLocal,
        blockAds = blockAds,
        blockQuic = blockQuic,
        directTorrent = directTorrent,
        proxyAll = proxyAll,
    )

    Box(Modifier.fillMaxSize().background(c.ground)) {
        Column(
            Modifier
                .fillMaxSize()
                .windowInsetsPadding(WindowInsets.safeDrawing)
                .padding(top = 12.dp, bottom = 12.dp),
        ) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 20.dp), verticalAlignment = Alignment.CenterVertically) {
                StepTrail(step, LAST_STEP + 1, Modifier.weight(1f))
                if (step < LAST_STEP) {
                    Text(
                        stringResource(Res.string.onb_skip_tour),
                        style = MaterialTheme.typography.labelLarge,
                        color = c.text2,
                        modifier = Modifier
                            .clip(RoundedCornerShape(16.dp))
                            .clickable(role = Role.Button, onClick = {
                            // Rust-first (3.4.55, op
                            // final8_onboarding_state): skip never
                            // commits; null wire = Kotlin onFinish.
                            val d = decision("skip")
                            if (d == null || !d.commit) onFinish()
                        })
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            AnimatedContent(
                targetState = step,
                transitionSpec = {
                    val forward = targetState > initialState
                    (slideInHorizontally { w -> if (forward) w / 5 else -w / 5 } + fadeIn()) togetherWith
                        (slideOutHorizontally { w -> if (forward) -w / 5 else w / 5 } + fadeOut())
                },
                label = "onboarding-step",
                modifier = Modifier.weight(1f),
            ) { current ->
                when (current) {
                    0 -> WelcomeStep(settings, onLanguage)
                    1 -> RegionStep(
                        region = region,
                        detectedBy = if (picked) null else guesses.filter { it.code == region }.minByOrNull { it.source.ordinal }?.source,
                        guesses = guesses,
                    ) {
                        region = it
                        picked = true
                    }
                    2 -> RulesStep(
                        region = region,
                        preview = preview,
                        replay = replay,
                        applyRules = applyRules,
                        onApplyRules = { applyRules = it },
                        directLocal = directLocal,
                        onDirectLocal = { directLocal = it },
                        blockAds = blockAds,
                        onBlockAds = { blockAds = it },
                        blockQuic = blockQuic,
                        onBlockQuic = { blockQuic = it },
                        directTorrent = directTorrent,
                        onDirectTorrent = { directTorrent = it },
                        proxyAll = proxyAll,
                        onProxyAll = { proxyAll = it },
                    )
                    3 -> LookStep(settings, onUpdate)
                    else -> ReadyStep(region, applyRules, preview.size)
                }
            }
            Spacer(Modifier.height(10.dp))
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 20.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (step > 0) {
                    FlowButton(stringResource(Res.string.onb_back), primary = false) {
                        // Rust-first (3.4.55, op
                        // final8_onboarding_state); null = step--.
                        step = decision("back")?.nextStep ?: (step - 1)
                    }
                }
                Spacer(Modifier.weight(1f))
                if (step == LAST_STEP) {
                    FlowButton(stringResource(Res.string.onb_finish), primary = false) {
                        // Rust-first (3.4.55, op
                        // final8_onboarding_state): commit first;
                        // null wire = Kotlin commit + onFinish.
                        val d = decision("finish")
                        if (d == null || d.commit) commit()
                        onFinish()
                    }
                    FlowButton(stringResource(Res.string.onb_start_tour), primary = true) {
                        val d = decision("start_tour")
                        if (d == null || (d.commit && d.startTour)) commit()
                        onStartTour()
                    }
                } else {
                    FlowButton(stringResource(Res.string.onb_next), primary = true, enabled = step != 1 || region.isNotBlank()) {
                        // Rust-first (3.4.55, op
                        // final8_onboarding_state); null = step++.
                        step = decision("next")?.nextStep ?: (step + 1)
                    }
                }
            }
        }
    }
}

@Composable
private fun StepTrail(current: Int, total: Int, modifier: Modifier) {
    val c = Noir.colors
    Row(modifier, horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
        repeat(total) { i ->
            val width by animateDpAsState(if (i == current) 34.dp else 10.dp, spring(dampingRatio = 0.6f, stiffness = Spring.StiffnessMediumLow), label = "trail-width")
            val color by animateColorAsState(if (i <= current) c.accent else c.raised2, label = "trail-color")
            Box(Modifier.height(10.dp).width(width).clip(RoundedCornerShape(5.dp)).background(color))
        }
    }
}

@Composable
private fun FlowButton(label: String, primary: Boolean, enabled: Boolean = true, onClick: () -> Unit) {
    val c = Noir.colors
    val container by animateColorAsState(
        when {
            !enabled -> c.raised2
            primary -> c.accent
            else -> c.raised
        },
        label = "flow-button-bg",
    )
    Box(
        Modifier
            .heightIn(min = 54.dp)
            .clip(RoundedCornerShape(27.dp))
            .background(container)
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .padding(horizontal = 26.dp, vertical = 15.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            label,
            style = MaterialTheme.typography.titleMedium,
            color = when {
                !enabled -> c.text2
                primary -> c.onAccent
                else -> c.text
            },
        )
    }
}

@Composable
private fun StepTitle(title: String, body: String) {
    val c = Noir.colors
    Column(Modifier.padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(title, style = NoirType.title(34.sp), color = c.text)
        Text(body, style = NoirType.body().copy(fontSize = 15.sp, lineHeight = 22.sp), color = c.text2)
    }
}

@Composable
private fun WelcomeStep(settings: AppSettings, onLanguage: (AppLanguage) -> Unit) {
    val c = Noir.colors
    Column(
        Modifier.fillMaxSize().appVerticalScroll(rememberScrollState()).padding(horizontal = 20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        NoirCard(
            color = c.raised,
            shape = NoirShapes.card(),
            contentPadding = PaddingValues(22.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Image(
                painterResource(Res.drawable.ic_z_security),
                contentDescription = null,
                contentScale = ContentScale.FillBounds,
                modifier = Modifier.size(76.dp).clip(RoundedCornerShape(18.dp)),
            )
            Text(stringResource(Res.string.app_name), style = NoirType.title(40.sp), color = c.text)
            Text(stringResource(Res.string.onb_welcome_body), style = NoirType.body().copy(fontSize = 15.sp, lineHeight = 22.sp), color = c.text.copy(alpha = 0.88f))
        }
        Text(NoirType.caps(stringResource(Res.string.onb_lang_title)), style = NoirType.eyebrow(), color = Noir.colors.text2)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp), maxItemsInEachRow = 2) {
            listOf(
                AppLanguage.System to stringResource(Res.string.settings_language_system),
                // Rust-first (3.4.54, op extra12_language_rtl,
                // names only); Kotlin names are the fallback.
                AppLanguage.Persian to AppLanguage.Persian.nativeName(),
                AppLanguage.English to AppLanguage.English.nativeName(),
                AppLanguage.Chinese to AppLanguage.Chinese.nativeName(),
                AppLanguage.Russian to AppLanguage.Russian.nativeName(),
                AppLanguage.Spanish to AppLanguage.Spanish.nativeName(),
            ).forEach { (lang, label) ->
                ChoiceTile(label, settings.language == lang, Modifier.weight(1f)) {
                    if (settings.language != lang) onLanguage(lang)
                }
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun ChoiceTile(label: String, selected: Boolean, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val c = Noir.colors
    val container by animateColorAsState(if (selected) c.accent else c.raised, label = "choice-bg")
    val content by animateColorAsState(if (selected) c.onAccent else c.text, label = "choice-fg")
    Box(
        modifier
            .heightIn(min = 58.dp)
            .clip(NoirShapes.small())
            .background(container)
            .semantics { this.selected = selected }
            .clickable(role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        contentAlignment = Alignment.CenterStart,
    ) {
        Text(label, style = MaterialTheme.typography.titleMedium, color = content, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun regionSourceLabel(source: RegionSource): String = stringResource(
    when (source) {
        RegionSource.Sim -> Res.string.onb_region_from_sim
        RegionSource.MobileNetwork -> Res.string.onb_region_from_mobile
        RegionSource.Network -> Res.string.onb_region_from_network
        RegionSource.Language -> Res.string.onb_region_from_language
    },
)

@Composable
private fun RegionStep(region: String, detectedBy: RegionSource?, guesses: List<RegionGuess>, onPick: (String) -> Unit) {
    val c = Noir.colors
    var query by rememberSaveable { mutableStateOf("") }
    val all = remember { java.util.Locale.getISOCountries().toList() }
    val named = remember(all) { all.map { it to dev.cluvex.zedsecure.ui.servers.countryName(it) }.sortedBy { it.second.lowercase() } }
    val needle = query.trim().lowercase()
    val shown = if (needle.isEmpty()) named else named.filter { (code, name) -> name.lowercase().contains(needle) || code.lowercase() == needle }
    Column(Modifier.fillMaxSize()) {
        StepTitle(stringResource(Res.string.onb_region_title), stringResource(Res.string.onb_region_body))
        Spacer(Modifier.height(12.dp))
        if (region.isBlank()) {
            Text(
                stringResource(Res.string.onb_region_needed),
                style = NoirType.body(),
                color = c.accent,
                modifier = Modifier.padding(horizontal = 20.dp),
            )
            Spacer(Modifier.height(10.dp))
        } else {
            NoirCard(
                color = c.raised,
                modifier = Modifier.padding(horizontal = 20.dp),
                shape = NoirShapes.small(),
                contentPadding = PaddingValues(14.dp),
                verticalArrangement = Arrangement.spacedBy(0.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    NoirFlagBase(region, size = 46.dp, corner = 15.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            detectedBy?.let { stringResource(Res.string.onb_region_detected, regionSourceLabel(it)) }
                                ?: stringResource(Res.string.onb_region_picked),
                            style = NoirType.eyebrow(),
                            color = c.text.copy(alpha = 0.8f),
                        )
                        Text(dev.cluvex.zedsecure.ui.servers.countryName(region), style = NoirType.title(22.sp), color = c.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        if (detectedBy != null) {
                            Text(stringResource(Res.string.onb_region_change_hint), style = NoirType.body().copy(fontSize = 12.5.sp), color = c.text.copy(alpha = 0.75f))
                        }
                    }
                    OnboardingPill(region, c.accent, c.onAccent, numeric = true)
                }
            }
            Spacer(Modifier.height(10.dp))
        }
        val others = guesses.distinctBy { it.code }.filter { it.code != region }
        if (others.isNotEmpty()) {
            FlowRow(
                Modifier.padding(horizontal = 20.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                others.forEach { guess ->
                    Row(
                        Modifier
                            .clip(RoundedCornerShape(18.dp))
                            .background(c.raised)
                            .clickable(role = Role.Button) { onPick(guess.code) }
                            .padding(start = 6.dp, end = 12.dp, top = 6.dp, bottom = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        NoirFlagBase(guess.code, size = 26.dp, corner = 9.dp)
                        Spacer(Modifier.width(8.dp))
                        Column {
                            Text(dev.cluvex.zedsecure.ui.servers.countryName(guess.code), style = MaterialTheme.typography.labelLarge, color = c.text, maxLines = 1)
                            Text(regionSourceLabel(guess.source), style = MaterialTheme.typography.labelSmall, color = c.text2, maxLines = 1)
                        }
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
        }
        NoirSearchField(query, { query = it }, stringResource(Res.string.onb_region_search), Modifier.padding(horizontal = 20.dp), clearLabel = stringResource(Res.string.action_cancel))
        Spacer(Modifier.height(8.dp))
        val list = rememberLazyListState()
        LazyColumn(
            state = list,
            modifier = Modifier.fillMaxWidth().weight(1f),
            contentPadding = PaddingValues(start = 20.dp, end = 20.dp, bottom = 8.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            items(shown, key = { it.first }) { (code, name) ->
                val active = code == region
                Row(
                    Modifier
                        .fillMaxWidth()
                        .clip(NoirShapes.small())
                        .background(if (active) c.raised3 else c.raised)
                        .semantics { selected = active }
                        .clickable(role = Role.RadioButton) { onPick(code) }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    NoirFlagBase(code, size = 34.dp, corner = 11.dp)
                    Spacer(Modifier.width(12.dp))
                    Text(name, style = MaterialTheme.typography.bodyLarge, color = c.text, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(code, style = NoirType.mono(13.sp), color = c.text2)
                }
            }
        }
    }
}

@Composable
private fun RulesStep(
    region: String,
    preview: List<RulesetItem>,
    replay: Boolean,
    applyRules: Boolean,
    onApplyRules: (Boolean) -> Unit,
    directLocal: Boolean,
    onDirectLocal: (Boolean) -> Unit,
    blockAds: Boolean,
    onBlockAds: (Boolean) -> Unit,
    blockQuic: Boolean,
    onBlockQuic: (Boolean) -> Unit,
    directTorrent: Boolean,
    onDirectTorrent: (Boolean) -> Unit,
    proxyAll: Boolean,
    onProxyAll: (Boolean) -> Unit,
) {
    val c = Noir.colors
    val country = if (region.isBlank()) "" else dev.cluvex.zedsecure.ui.servers.countryName(region)
    Column(
        Modifier.fillMaxSize().appVerticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        StepTitle(stringResource(Res.string.onb_rules_title), stringResource(Res.string.onb_rules_body))
        Column(Modifier.padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (replay) {
                RuleSwitch(stringResource(Res.string.onb_rules_apply), stringResource(Res.string.onb_rules_apply_sum), applyRules, true, onApplyRules)
            }
            val live = applyRules
            RuleSwitch(
                stringResource(Res.string.onb_rules_proxy_all),
                stringResource(Res.string.onb_rules_proxy_all_sum),
                proxyAll,
                live,
                onProxyAll,
            )
            if (region.isNotBlank()) {
                RuleSwitch(
                    stringResource(Res.string.onb_rules_local, country),
                    stringResource(Res.string.onb_rules_local_sum),
                    directLocal && !proxyAll,
                    live && !proxyAll,
                    onDirectLocal,
                    flag = region,
                )
            }
            RuleSwitch(stringResource(Res.string.onb_rules_ads), stringResource(Res.string.onb_rules_ads_sum), blockAds, live, onBlockAds)
            RuleSwitch(stringResource(Res.string.onb_rules_quic), stringResource(Res.string.onb_rules_quic_sum), blockQuic, live, onBlockQuic)
            RuleSwitch(stringResource(Res.string.onb_rules_torrent), stringResource(Res.string.onb_rules_torrent_sum), directTorrent && !proxyAll, live && !proxyAll, onDirectTorrent)
            if (live) {
                NoirCard(color = c.raised, shape = NoirShapes.small(), contentPadding = PaddingValues(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(Res.string.onb_rules_preview, preview.size), style = NoirType.eyebrow(), color = c.text2)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        preview.forEach { rule ->
                            val (bg, fg) = when (rule.outboundTag) {
                                RulesetItem.OUTBOUND_BLOCK -> c.bad to c.onChalk
                                RulesetItem.OUTBOUND_DIRECT -> c.good to c.onChalk
                                else -> c.accent to c.onAccent
                            }
                            OnboardingPill(rule.remarks, bg, fg)
                        }
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
        }
    }
}

@Composable
private fun RuleSwitch(
    title: String,
    summary: String,
    checked: Boolean,
    enabled: Boolean,
    onChange: (Boolean) -> Unit,
    flag: String? = null,
) {
    val c = Noir.colors
    Row(
        Modifier
            .fillMaxWidth()
            .clip(NoirShapes.small())
            .background(c.raised)
            .clickable(enabled = enabled, role = Role.Switch) { onChange(!checked) }
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (flag != null) {
            NoirFlagBase(flag, size = 36.dp, corner = 12.dp)
            Spacer(Modifier.width(12.dp))
        }
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLargeEmphasized, color = if (enabled) c.text else c.text2)
            Text(summary, style = NoirType.body().copy(fontSize = 12.5.sp), color = c.text2)
        }
        Spacer(Modifier.width(8.dp))
        NoirSwitch(
            checked = checked,
            onCheckedChange = onChange,
            enabled = enabled,
        )
    }
}

@Composable
private fun LookStep(settings: AppSettings, onUpdate: ((AppSettings) -> AppSettings) -> Unit) {
    Column(
        Modifier.fillMaxSize().appVerticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        StepTitle(stringResource(Res.string.onb_look_title), stringResource(Res.string.onb_look_body))
        Column(Modifier.padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(NoirType.caps(stringResource(Res.string.onb_theme_title)), style = NoirType.eyebrow(), color = Noir.colors.text2)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(
                    ThemeMode.System to stringResource(Res.string.settings_theme_system),
                    ThemeMode.Light to stringResource(Res.string.settings_theme_light),
                    ThemeMode.Dark to stringResource(Res.string.settings_theme_dark),
                ).forEach { (mode, label) ->
                    ChoiceTile(label, settings.themeMode == mode, Modifier.weight(1f)) { onUpdate { it.copy(themeMode = mode) } }
                }
            }
        }
        Column(Modifier.padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                NoirType.caps(stringResource(Res.string.noir_customize_accent)),
                style = NoirType.eyebrow(),
                color = Noir.colors.text2,
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                NoirPalette.accents.forEach { (accent, color) ->
                    val selected = settings.noir.accent == accent
                    Box(
                        Modifier
                            .size(48.dp)
                            .clip(CircleShape)
                            .background(color)
                            .border(if (selected) 2.dp else 1.dp, if (selected) Noir.colors.text else Noir.colors.line, CircleShape)
                            .semantics { this.selected = selected }
                            .clickable(role = Role.RadioButton) {
                                onUpdate { it.copy(noir = it.noir.copy(accent = accent)) }
                            },
                    )
                }
            }
        }
        Column(Modifier.padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                NoirType.caps(stringResource(Res.string.noir_customize_connect)),
                style = NoirType.eyebrow(),
                color = Noir.colors.text2,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(
                    NoirConnect.Pill to stringResource(Res.string.noir_customize_connect_pill),
                    NoirConnect.Ring to stringResource(Res.string.noir_customize_connect_ring),
                    NoirConnect.Slide to stringResource(Res.string.noir_customize_connect_slide),
                ).forEach { (style, label) ->
                    ChoiceTile(label, settings.noir.connect == style, Modifier.weight(1f)) {
                        onUpdate { it.copy(noir = it.noir.copy(connect = style)) }
                    }
                }
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun ReadyStep(region: String, applyRules: Boolean, rules: Int) {
    val c = Noir.colors
    Column(
        Modifier.fillMaxSize().appVerticalScroll(rememberScrollState()).padding(horizontal = 20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        NoirCard(
            color = c.accent,
            shape = NoirShapes.card(),
            contentPadding = PaddingValues(22.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Box(
                Modifier.size(58.dp).clip(CircleShape).background(c.onAccent),
                contentAlignment = Alignment.Center,
            ) {
                Icon(painterResource(Res.drawable.ic_check), contentDescription = null, tint = c.accent, modifier = Modifier.size(28.dp))
            }
            Text(stringResource(Res.string.onb_ready_title), style = NoirType.title(34.sp), color = c.onAccent)
            Text(stringResource(Res.string.onb_tour_body), style = NoirType.body().copy(fontSize = 15.sp, lineHeight = 22.sp), color = c.onAccent.copy(alpha = 0.85f))
        }
        if (region.isNotBlank()) {
            NoirCard(color = c.raised, shape = NoirShapes.small(), contentPadding = PaddingValues(14.dp), verticalArrangement = Arrangement.spacedBy(0.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    NoirFlagBase(region, size = 40.dp, corner = 13.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(dev.cluvex.zedsecure.ui.servers.countryName(region), style = MaterialTheme.typography.titleMedium, color = c.text)
                        Text(
                            if (applyRules) stringResource(Res.string.onb_ready_rules, rules) else stringResource(Res.string.onb_ready_kept),
                            style = NoirType.body(),
                            color = c.text2,
                        )
                    }
                }
            }
        }
        Text(stringResource(Res.string.onb_tour_note), style = NoirType.body(), color = c.text2)
    }
}

@Composable
private fun OnboardingPill(text: String, container: androidx.compose.ui.graphics.Color, content: androidx.compose.ui.graphics.Color, numeric: Boolean = false) {
    Box(
        Modifier.clip(NoirShapes.pill).background(container).padding(horizontal = 10.dp, vertical = 4.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text,
            style = if (numeric) NoirType.mono(12.sp) else NoirType.label(12.sp),
            color = content,
            maxLines = 1,
        )
    }
}
