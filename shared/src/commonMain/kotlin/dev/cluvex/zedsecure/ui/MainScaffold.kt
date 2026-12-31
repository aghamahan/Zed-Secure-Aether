package dev.cluvex.zedsecure.ui

import dev.cluvex.zedsecure.ui.platform.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.FloatingToolbarDefaults
import androidx.compose.material3.HorizontalFloatingToolbar
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import com.kyant.backdrop.backdrops.layerBackdrop
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import org.jetbrains.compose.resources.painterResource
import org.jetbrains.compose.resources.stringResource
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.domain.config.effectiveLocalProxyPort
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.auto_group_all
import dev.cluvex.zedsecure.shared.resources.auto_title_for
import dev.cluvex.zedsecure.shared.resources.tour_done
import dev.cluvex.zedsecure.shared.resources.tour_next
import dev.cluvex.zedsecure.shared.resources.tour_skip
import dev.cluvex.zedsecure.domain.model.AppLanguage
import dev.cluvex.zedsecure.domain.model.englishName
import dev.cluvex.zedsecure.domain.model.nativeName
import dev.cluvex.zedsecure.platform.rustBrainCall
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.ui.servers.ServersScreen
import dev.cluvex.zedsecure.ui.theme.toPersonalization
import dev.cluvex.zedsecure.ui.connection.ConnectionViewModel
import dev.cluvex.zedsecure.ui.easteregg.SpaceScreen
import dev.cluvex.zedsecure.ui.home.HomeScreen
import dev.cluvex.zedsecure.ui.motion.transitionDecoration
import dev.cluvex.zedsecure.ui.navigation.TopDestination
import dev.cluvex.zedsecure.ui.settings.SettingsScreen
import dev.cluvex.zedsecure.ui.update.NudgeHost
import dev.cluvex.zedsecure.ui.vault.VaultImportHost
import dev.cluvex.zedsecure.ui.vault.VaultScreen

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun MainScaffold(
    settings: AppSettings,
    configRepository: ConfigRepository,
    onToggleConnection: () -> Unit,

    onActiveServerChanged: () -> Unit = {},
    onImportZsx: () -> Unit,
    onUpdateSettings: ((AppSettings) -> AppSettings) -> Unit,
    onLanguage: (AppLanguage) -> Unit,

    aiBridge: dev.cluvex.zedsecure.domain.ai.AiAppBridge? = null,
    appVersion: String = "",
) {
    val platform = dev.cluvex.zedsecure.ui.platform.LocalPlatform.current
    var current by rememberSaveable { mutableStateOf(TopDestination.Home) }

    var setupDone by rememberSaveable {
        mutableStateOf(settings.onboardingVersion >= dev.cluvex.zedsecure.ui.onboarding.ONBOARDING_VERSION)
    }
    var tourStep by rememberSaveable { mutableStateOf(-1) }
    var replaySetup by rememberSaveable { mutableStateOf(false) }
    var spaceUnlocked by rememberSaveable { mutableStateOf(false) }

    var deepLinkOrigin by rememberSaveable { mutableStateOf<TopDestination?>(null) }

    var pendingSettingsPage by rememberSaveable {
        mutableStateOf(dev.cluvex.zedsecure.ui.settings.SettingsPage.Root)
    }
    val noir = settings.appDesign == dev.cluvex.zedsecure.domain.model.AppDesign.Noir
    val tabs = androidx.compose.runtime.remember(settings.navTabs, platform.supportsPerAppProxy) {
        val available = dev.cluvex.zedsecure.domain.model.NavTab.entries
            .filter { it != dev.cluvex.zedsecure.domain.model.NavTab.Apps || platform.supportsPerAppProxy }
            .toSet()
        dev.cluvex.zedsecure.domain.model.NavTabs.parse(settings.navTabs, available).map { TopDestination.of(it) }
    }
    fun orderOf(destination: TopDestination): Int = tabs.indexOf(destination).takeIf { it >= 0 } ?: (tabs.size + destination.ordinal)
    var dockShown by rememberSaveable { mutableStateOf(true) }
    androidx.compose.runtime.LaunchedEffect(current) {
        dockShown = true
    }
    androidx.compose.runtime.LaunchedEffect(platform) {
        platform.droppedFiles.collect { if (it.isNotEmpty()) current = TopDestination.Servers }
    }
    androidx.compose.runtime.LaunchedEffect(Unit) {
        var seen = dev.cluvex.zedsecure.core.VpnManager.openPerAppRequests.value
        dev.cluvex.zedsecure.core.VpnManager.openPerAppRequests.collect { count ->
            if (count != seen) {
                seen = count
                current = TopDestination.Apps
            }
        }
    }
    val noirAutoHide = settings.noir.dockAutoHide
    val noirScroll = androidx.compose.runtime.remember(noirAutoHide) {
        object : androidx.compose.ui.input.nestedscroll.NestedScrollConnection {
            override fun onPostScroll(
                consumed: androidx.compose.ui.geometry.Offset,
                available: androidx.compose.ui.geometry.Offset,
                source: androidx.compose.ui.input.nestedscroll.NestedScrollSource,
            ): androidx.compose.ui.geometry.Offset {
                if (noirAutoHide) {
                    if (consumed.y < -4f) dockShown = false else if (consumed.y > 4f || available.y > 24f) dockShown = true
                }
                return androidx.compose.ui.geometry.Offset.Zero
            }
        }
    }
    val connectionVm: ConnectionViewModel = viewModel { ConnectionViewModel() }
    val homeVm: dev.cluvex.zedsecure.ui.home.HomeViewModel = viewModel { dev.cluvex.zedsecure.ui.home.HomeViewModel() }
    val effectsSpec = MaterialTheme.motionScheme.defaultEffectsSpec<Float>()

    val profiles by configRepository.profiles.collectAsStateWithLifecycle()
    val subscriptions by configRepository.subscriptions.collectAsStateWithLifecycle()
    val activeId by configRepository.activeId.collectAsStateWithLifecycle()

    val activeProfile = androidx.compose.runtime.remember(profiles, subscriptions, activeId) {
        activeId?.let { configRepository.profile(it) }
    }
    val autoSession by dev.cluvex.zedsecure.core.AutoSelect.session.collectAsStateWithLifecycle()
    val exitGeneration = autoSession?.takeIf { it.profileId == activeProfile?.id }?.exitGeneration ?: 0

    val lockedNote = activeProfile?.takeIf { it.isLocked }?.note

    val mtuHint = androidx.compose.runtime.remember(activeProfile) {
        val parsed = activeProfile?.linkServer
        val host = parsed?.address?.takeIf { it.isNotBlank() } ?: activeProfile?.address.orEmpty()
        dev.cluvex.zedsecure.data.net.MtuServerHint(
            host = host,
            overhead = parsed
                ?.let { dev.cluvex.zedsecure.data.net.MtuOverheads.ofServer(it) }
                ?: dev.cluvex.zedsecure.data.net.MtuOverheads.worstCase(),
        )
    }

    VaultImportHost(
        repository = configRepository,
        onImported = { current = TopDestination.Vault },
    )

    dev.cluvex.zedsecure.ui.servers.DeepLinkImportHost(
        repository = configRepository,
        onImported = { current = TopDestination.Servers },
    )

    NudgeHost(settings = settings, onUpdateSettings = onUpdateSettings)

    BackHandler(enabled = current != TopDestination.Home) { current = TopDestination.Home }

    BackHandler(enabled = tourStep >= 0) {
        // Rust-first (3.4.54, op final8_help_tips_display).
        val decision = helpTipsDecision("back", tourStep, null, setupDone)
        if (decision != null && decision.tourStep == -1 && decision.goHome) {
            tourStep = decision.tourStep
            current = TopDestination.Home
        } else {
            tourStep = -1
            current = TopDestination.Home
        }
    }

    if (spaceUnlocked) {
        SpaceScreen(onExit = { spaceUnlocked = false })
        return
    }

    if (!setupDone) {
        dev.cluvex.zedsecure.ui.onboarding.OnboardingFlow(
            settings = settings,
            onUpdate = onUpdateSettings,
            onLanguage = onLanguage,
            replay = replaySetup || settings.onboardingVersion > 0,
            onStartTour = {
                onUpdateSettings {
                    it.copy(onboardingVersion = dev.cluvex.zedsecure.ui.onboarding.ONBOARDING_VERSION)
                }
                setupDone = true
                replaySetup = false
                // Rust-first (3.4.54, op final8_help_tips_display).
                val decision = helpTipsDecision("start", -1, null, true)
                if (decision != null && decision.tourStep == 0 && decision.goHome) {
                    current = TopDestination.Home
                    tourStep = decision.tourStep
                } else {
                    current = TopDestination.Home
                    tourStep = 0
                }
            },
            onFinish = {
                onUpdateSettings {
                    it.copy(onboardingVersion = dev.cluvex.zedsecure.ui.onboarding.ONBOARDING_VERSION)
                }
                setupDone = true
                replaySetup = false
            },
        )
        return
    }

    val serverTargets = androidx.compose.runtime.remember(profiles) {
        profiles.filter { it.standardLink != null }.map { it.id to it.name }
    }
    // 3.4.60: remembered — this list was rebuilt (with string
    // formatting) on every recomposition of the scaffold root,
    // including every ping result.
    val autoAllLabel = stringResource(Res.string.auto_title_for, stringResource(Res.string.auto_group_all))
    val groupTargetLabels = subscriptions.map { sub ->
        stringResource(Res.string.auto_title_for, sub.name)
    }
    val groupTargets = androidx.compose.runtime.remember(subscriptions, autoAllLabel, groupTargetLabels) {
        listOf(
            dev.cluvex.zedsecure.domain.config.AutoSelectIds.ALL to autoAllLabel,
        ) + subscriptions.mapIndexed { index, sub ->
            dev.cluvex.zedsecure.domain.config.AutoSelectIds.of(sub.id) to groupTargetLabels[index]
        }
    }

    val noirBackdrop = if (noir && settings.noir.blur && com.kyant.backdrop.isRenderEffectSupported()) {
        com.kyant.backdrop.backdrops.rememberLayerBackdrop()
    } else {
        null
    }
    Box(Modifier.fillMaxSize()) {
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentColor = MaterialTheme.colorScheme.onBackground,
    ) { scaffoldPadding ->
      val layoutDirection = androidx.compose.ui.platform.LocalLayoutDirection.current
      val innerPadding = if (noir) {
          PaddingValues(
              start = scaffoldPadding.calculateStartPadding(layoutDirection),
              top = scaffoldPadding.calculateTopPadding(),
              end = scaffoldPadding.calculateEndPadding(layoutDirection),
              bottom = scaffoldPadding.calculateBottomPadding() +
                  dev.cluvex.zedsecure.ui.noir.NoirDockMetrics.reserve(
                      settings.noir.statusPill && current != TopDestination.Home && activeProfile != null,
                  ),
          )
      } else {
          scaffoldPadding
      }
      androidx.compose.foundation.layout.Box(
          Modifier
              .fillMaxSize()
              .then(
                  if (noir) {
                      Modifier
                          .nestedScroll(noirScroll)
                          .then(if (noirBackdrop != null) Modifier.layerBackdrop(noirBackdrop) else Modifier)
                  } else {
                      Modifier
                  },
              ),
      ) {
        val sign = dev.cluvex.zedsecure.ui.motion.layoutSign()
        // 3.4.60: keep each tab's saveable state (scroll position,
        // search query, group) across tab switches instead of
        // rebuilding it from scratch on every return.
        val tabStateHolder = rememberSaveableStateHolder()
        AnimatedContent(
            targetState = current,
            transitionSpec = {
                dev.cluvex.zedsecure.ui.motion.screenTransition(
                    style = settings.screenTransition,
                    forward = orderOf(targetState) >= orderOf(initialState),
                    direction = sign,
                    reduceMotion = settings.reduceMotion,
                ).using(SizeTransform(clip = false))
            },
            label = "top-destination",
            modifier = Modifier.fillMaxSize(),
        ) { dest ->

            val decoration = transitionDecoration(
                style = settings.screenTransition,
                forward = orderOf(dest) >= orderOf(current),
                direction = sign,
                reduceMotion = settings.reduceMotion,
            )
            Box(decoration) {
            tabStateHolder.SaveableStateProvider(dest) {
            when (dest) {
                TopDestination.Home -> {
                  val homeName = activeProfile?.let { p ->
                      if (p.isAutoSelect) {
                          stringResource(
                              Res.string.auto_title_for,
                              dev.cluvex.zedsecure.ui.servers.autoSelectGroupLabel(p),
                          )
                      } else p.name
                  }
                  val homeDetail = activeProfile?.takeIf { it.isAutoSelect }?.let { p ->
                      autoSession?.takeIf { it.profileId == p.id }?.let { session ->
                          dev.cluvex.zedsecure.ui.servers.autoSelectLiveLine(session) { id ->
                              profiles.firstOrNull { it.id == id }?.name
                          }
                      }
                  }
                  HomeScreen(
                    connectionVm = connectionVm,
                    homeVm = homeVm,
                    exitGeneration = exitGeneration,
                    lockedNote = lockedNote,
                    localProxyAddress = if (settings.runMode == dev.cluvex.zedsecure.domain.model.RunMode.ProxyOnly) {
                        "127.0.0.1:${dev.cluvex.zedsecure.core.VpnManager.activeSocksPort ?: settings.effectiveLocalProxyPort}"
                    } else null,
                    reduceMotion = settings.reduceMotion,

                    showConnectionInfo = activeProfile?.isDnsTunnel != true,
                    ipApiUrl = settings.ipApiUrl,
                    delayTestUrl = settings.delayTestUrl,

                    originCode = settings.verifiedOriginCode,
                    showLocation = settings.detectServerLocation,
                    contentPadding = innerPadding,
                    onToggleConnection = onToggleConnection,

                    onBrowseConfigs = {
                        current = if (activeProfile?.isLocked == true) TopDestination.Vault
                        else TopDestination.Servers
                    },
                    onSecretUnlocked = { spaceUnlocked = true },
                    noirActive = activeProfile?.let { p ->
                        dev.cluvex.zedsecure.ui.noir.NoirActiveServer(
                            name = homeName ?: p.name,
                            detail = homeDetail ?: p.transportLabel.removeSuffix(" · sing-box"),
                            country = if (settings.detectServerLocation) dev.cluvex.zedsecure.domain.config.ProfileCountry.of(p) else null,
                            engine = autoSession
                                ?.takeIf { p.isAutoSelect && it.profileId == p.id }
                                ?.selectedProfileId
                                ?.let { id -> profiles.firstOrNull { it.id == id } }
                                ?.engineLabel
                                ?: p.engineLabel,
                            locked = p.isLocked,
                            subscription = p.subscriptionId.ifBlank { p.autoSelectSettings()?.subscriptionId.orEmpty() }
                                .takeIf { it.isNotBlank() }
                                ?.let { id -> subscriptions.firstOrNull { it.id == id } },
                        )
                    },
                    noirPicks = androidx.compose.runtime.remember(profiles, activeId, settings.detectServerLocation) {
                        profiles
                            .filter { !it.isLocked && it.id != activeId && (it.lastPingMs ?: 0) > 0 }
                            .sortedBy { it.lastPingMs }
                            .take(3)
                            .map {
                                dev.cluvex.zedsecure.ui.noir.NoirServerPick(
                                    id = it.id,
                                    name = it.name,
                                    detail = it.transportLabel.removeSuffix(" · sing-box"),
                                    country = if (settings.detectServerLocation) dev.cluvex.zedsecure.domain.config.ProfileCountry.of(it) else null,
                                    pingMs = it.lastPingMs,
                                )
                            }
                    },
                    onPickServer = { id ->
                        configRepository.setActive(id)
                        onActiveServerChanged()
                    },
                    onOpenSpeedTest = {
                        if (TopDestination.SpeedTest in tabs) {
                            current = TopDestination.SpeedTest
                        } else {
                            deepLinkOrigin = current
                            pendingSettingsPage = dev.cluvex.zedsecure.ui.settings.SettingsPage.SpeedTest
                            current = TopDestination.Settings
                        }
                    },
                    onOpenMap = {
                        if (TopDestination.Map in tabs) {
                            current = TopDestination.Map
                        } else {
                            deepLinkOrigin = current
                            pendingSettingsPage = dev.cluvex.zedsecure.ui.settings.SettingsPage.Map
                            current = TopDestination.Settings
                        }
                    },
                  )
                }
                TopDestination.Servers -> ServersScreen(
                    repository = configRepository,
                    contentPadding = innerPadding,
                    twoColumns = settings.doubleColumnDisplay,
                    showAllGroup = settings.groupAllDisplay,
                    confirmRemove = settings.confirmRemove,
                    realPingConcurrency = settings.realPingConcurrency,
                    delayTestUrl = settings.delayTestUrl,
                    autoTestAfterUpdate = settings.autoTestAfterUpdate,
                    autoRemoveInvalidAfterTest = settings.autoRemoveInvalidAfterTest,
                    autoSortAfterTest = settings.autoSortAfterTest,
                    personalization = settings.toPersonalization(),
                    reduceMotion = settings.reduceMotion,
                    onServerActivated = {
                        if (settings.homeAfterSelect) current = TopDestination.Home

                        onActiveServerChanged()
                    },
                    detectServerLocation = settings.detectServerLocation,
                    onDetectServerLocation = { v -> onUpdateSettings { it.copy(detectServerLocation = v) } },
                )
                TopDestination.Vault -> VaultScreen(
                    repository = configRepository,
                    contentPadding = innerPadding,
                    onImportRequested = onImportZsx,
                    onActiveChanged = onActiveServerChanged,
                )
                TopDestination.Subscriptions -> dev.cluvex.zedsecure.ui.navigation.SubscriptionsTabPage(configRepository, innerPadding)
                TopDestination.Logs -> dev.cluvex.zedsecure.ui.navigation.LogsTabPage(innerPadding)
                TopDestination.SpeedTest -> dev.cluvex.zedsecure.ui.components.ProvidePageBack(null) {
                    dev.cluvex.zedsecure.ui.speedtest.SpeedTestScreen(
                        contentPadding = innerPadding,
                        unsupported = activeProfile?.isDnsBasedTunnel == true,
                    )
                }
                TopDestination.Map -> dev.cluvex.zedsecure.ui.components.ProvidePageBack(null) {
                    dev.cluvex.zedsecure.ui.map.MapScreen(
                        contentPadding = innerPadding,
                        reduceMotion = settings.reduceMotion,
                        ipApiUrl = settings.ipApiUrl,
                        personalization = settings.toPersonalization(),
                        savedOriginCode = settings.verifiedOriginCode,
                        savedOriginLabel = settings.verifiedOriginLabel,
                        onRealLocation = { code, label ->
                            if (code != settings.verifiedOriginCode || label != settings.verifiedOriginLabel) {
                                onUpdateSettings { it.copy(verifiedOriginCode = code, verifiedOriginLabel = label) }
                            }
                        },
                    )
                }
                TopDestination.Routing -> dev.cluvex.zedsecure.ui.components.ProvidePageBack(null) {
                    dev.cluvex.zedsecure.ui.settings.RoutingScreen(
                        settings,
                        innerPadding,
                        onUpdateSettings,
                        Modifier,
                        serverTargets,
                        groupTargets,
                    )
                }
                TopDestination.Apps -> dev.cluvex.zedsecure.ui.components.ProvidePageBack(null) {
                    dev.cluvex.zedsecure.ui.settings.PerAppProxyScreen(settings, innerPadding, onUpdateSettings, Modifier, profiles)
                }
                TopDestination.Settings -> SettingsScreen(
                    settings = settings,
                    configRepository = configRepository,
                    contentPadding = innerPadding,
                    onUpdate = onUpdateSettings,
                    onLanguage = onLanguage,
                    initialPage = pendingSettingsPage,
                    onDeepLinkBack = deepLinkOrigin?.let { origin ->
                        {
                            current = origin
                            deepLinkOrigin = null
                        }
                    },
                    onInitialPageConsumed = {
                        pendingSettingsPage = dev.cluvex.zedsecure.ui.settings.SettingsPage.Root
                    },

                    serverTargets = serverTargets,
                    autoCountries = androidx.compose.runtime.remember(profiles) {
                        profiles.mapNotNull { dev.cluvex.zedsecure.domain.config.ProfileCountry.of(it) }.distinct()
                    },
                    groupTargets = groupTargets,
                    dnsTunnelActive = activeProfile?.isDnsBasedTunnel == true,

                    onReplayTour = {
                        // Rust-first (3.4.54, op
                        // final8_help_tips_display).
                        val decision = helpTipsDecision(
                            "replay_tour", tourStep, null, true,
                        )
                        if (decision != null && decision.tourStep == 0 &&
                            decision.goHome
                        ) {
                            current = TopDestination.Home
                            tourStep = decision.tourStep
                        } else {
                            current = TopDestination.Home
                            tourStep = 0
                        }
                    },
                    onReplaySetup = {
                        replaySetup = true
                        setupDone = false
                    },
                    onOpenVault = if (TopDestination.Vault in tabs) null else ({ current = TopDestination.Vault }),

                    mtuHint = mtuHint,
                    ai = aiBridge?.let { bridge ->
                        dev.cluvex.zedsecure.ui.settings.AiSection(
                            settings = settings.ai,
                            onUpdate = { next -> onUpdateSettings { it.copy(ai = next) } },
                            bridge = bridge,
                            onOpenUrl = { url -> platform.openUri(url) },

                            // Rust-first (3.4.54, op
                            // extra12_language_rtl, names only).
                            languageName = settings.language.englishName(),
                            languageNative = settings.language.nativeName(),
                            platform = "Android",
                            appVersion = appVersion,
                        )
                    },
                )
            }
            }
            }
        }
      }
    }

    if (noir) {
        dev.cluvex.zedsecure.ui.noir.NoirDockChrome(
            tabs = tabs,
            current = current,
            onSelect = { current = it },
            dockVisible = dockShown || !settings.noir.dockAutoHide,
            backdrop = noirBackdrop,
            ui = connectionVm.ui,
            info = homeVm.info,
            serverName = activeProfile?.let { p ->
                if (p.isAutoSelect) {
                    stringResource(
                        Res.string.auto_title_for,
                        dev.cluvex.zedsecure.ui.servers.autoSelectGroupLabel(p),
                    )
                } else {
                    p.name
                }
            },
            serverCountry = activeProfile?.takeIf { settings.detectServerLocation }?.let {
                dev.cluvex.zedsecure.domain.config.ProfileCountry.of(it)
            },
            exitGeneration = exitGeneration,
            locatesExit = activeProfile?.isDnsTunnel != true,
            onLocate = { key -> homeVm.refresh(settleDelayMs = 300, exitKey = key) },
            onOpenHome = { current = TopDestination.Home },
            modifier = Modifier.fillMaxSize(),
        )
    }

    val tourSteps = dev.cluvex.zedsecure.ui.onboarding.rememberTourSteps()
    if (tourStep in tourSteps.indices) {
        val step = tourSteps[tourStep]
        // Rust-first (3.4.54, op final8_help_tips_display); the
        // decision must agree with the Kotlin step list (target,
        // destination, total) or the Kotlin display below is used.
        // Setup is done here (onboarding returns above) and there
        // is no app-lock state at this site, so app_locked is not
        // sent.
        val display = androidx.compose.runtime.remember(tourStep, tourSteps.size) {
            helpTipsDecision("none", tourStep, tourSteps.size, true)
        }?.takeIf {
            it.showTip && it.tourStep == tourStep &&
                it.total == tourSteps.size && it.target == step.target &&
                it.destination == step.destination.name.lowercase()
        }

        val finish = {
            val decision = helpTipsDecision(
                "skip", tourStep, tourSteps.size, true,
            )
            if (decision != null && decision.tourStep == -1 && decision.goHome) {
                tourStep = decision.tourStep
                current = TopDestination.Home
            } else {
                tourStep = -1
                current = TopDestination.Home
            }
        }
        val advance = {
            val decision = helpTipsDecision(
                "advance", tourStep, tourSteps.size, true,
            )
            if (decision != null &&
                (decision.tourStep in tourSteps.indices && !decision.goHome ||
                    decision.tourStep == -1 && decision.goHome)
            ) {
                tourStep = decision.tourStep
                if (decision.goHome) current = TopDestination.Home
            } else if (tourStep >= tourSteps.lastIndex) {
                finish()
            } else {
                tourStep += 1
            }
        }
        androidx.compose.runtime.LaunchedEffect(tourStep) {
            current = when (display?.destination ?: step.destination.name.lowercase()) {
                "servers" -> TopDestination.Servers
                "settings" -> TopDestination.Settings
                else -> TopDestination.Home
            }
        }
        dev.cluvex.zedsecure.ui.onboarding.TourOverlay(
            step = step,
            index = tourStep,
            total = display?.total ?: tourSteps.size,
            nextLabel = when (display?.nextLabelKey) {
                "tour_done" -> stringResource(Res.string.tour_done)
                "tour_next" -> stringResource(Res.string.tour_next)
                else -> if (tourStep == tourSteps.lastIndex) {
                    stringResource(Res.string.tour_done)
                } else {
                    stringResource(Res.string.tour_next)
                }
            },
            skipLabel = when (display?.skipLabelKey) {
                "tour_skip" -> stringResource(Res.string.tour_skip)
                else -> stringResource(Res.string.tour_skip)
            },
            onNext = advance,
            onSkip = finish,

            onTargetMissing = advance,
        )
    }
    }
}

private data class HelpTipsDecision(
    val showTip: Boolean,
    val tourStep: Int,
    val total: Int,
    val target: String,
    val destination: String,
    val nextLabelKey: String,
    val skipLabelKey: String,
    val goHome: Boolean,
)

// Rust-first (3.4.54, op final8_help_tips_display); null or
// malformed wire returns null and the Kotlin tour logic above
// stays in charge. A null total omits the field, so Rust applies
// its built-in 19-step list; the overlay always passes the real
// Kotlin total, and a changed step list makes Rust return null.
private fun helpTipsDecision(
    action: String,
    tourStep: Int,
    total: Int?,
    setupDone: Boolean,
): HelpTipsDecision? {
    val input = buildString {
        appendLine("action=$action")
        appendLine("tour_step=$tourStep")
        if (total != null) appendLine("total=$total")
        append("setup_done=${if (setupDone) 1 else 0}")
    }
    val out = rustBrainCall("final8_help_tips_display", input) ?: return null
    val fields = mutableMapOf<String, String>()
    for (line in out.split('\n')) {
        val i = line.indexOf('=')
        if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
            return null
        }
    }
    if (fields.keys != setOf(
            "stage", "design", "execute_kotlin", "lock_bypass",
            "show_tip", "deferred_by_lock", "suppressed_by_onboarding",
            "tour_step", "total", "target", "destination",
            "next_label_key", "skip_label_key", "go_home",
            "replay_setup", "help_entry", "target_wait_ms", "settle_ms",
        ) || fields["stage"] != "help" || fields["design"] != "noir" ||
        fields["execute_kotlin"] != "1" || fields["lock_bypass"] != "0" ||
        fields["skip_label_key"] != "tour_skip" ||
        fields["help_entry"] != "support" ||
        fields["target_wait_ms"] != "1600" || fields["settle_ms"] != "450" ||
        fields["destination"] !in setOf("home", "servers", "settings") ||
        fields["next_label_key"] !in setOf("tour_next", "tour_done") ||
        listOf(
            "show_tip", "deferred_by_lock", "suppressed_by_onboarding",
            "go_home", "replay_setup",
        ).any { fields[it] !in setOf("0", "1") }
    ) return null
    val stepOut = fields.getValue("tour_step").toIntOrNull() ?: return null
    val totalOut = fields.getValue("total").toIntOrNull() ?: return null
    if (totalOut <= 0 || stepOut < -1 || stepOut >= totalOut) return null
    if ((stepOut >= 0) == (fields.getValue("target") == "none")) return null
    return HelpTipsDecision(
        showTip = fields.getValue("show_tip") == "1",
        tourStep = stepOut,
        total = totalOut,
        target = fields.getValue("target"),
        destination = fields.getValue("destination"),
        nextLabelKey = fields.getValue("next_label_key"),
        skipLabelKey = fields.getValue("skip_label_key"),
        goHome = fields.getValue("go_home") == "1",
    )
}
