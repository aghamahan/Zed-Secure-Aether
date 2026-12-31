package dev.cluvex.zedsecure

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.core.content.IntentCompat
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.remember
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import dev.cluvex.zedsecure.core.AndroidVpn
import dev.cluvex.zedsecure.core.StartPlanner
import dev.cluvex.zedsecure.core.VaultImportBus
import dev.cluvex.zedsecure.core.VpnManager
import dev.cluvex.zedsecure.core.platform.LocaleManager
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.data.settings.SettingsRepository
import dev.cluvex.zedsecure.domain.model.RunMode
import dev.cluvex.zedsecure.domain.model.ThemeMode
import dev.cluvex.zedsecure.platform.AndroidPlatform
import dev.cluvex.zedsecure.platform.rustBrainCall
import dev.cluvex.zedsecure.ui.MainScaffold
import dev.cluvex.zedsecure.ui.platform.FilePick
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import dev.cluvex.zedsecure.ui.theme.ZedSecureTheme
import kotlinx.coroutines.CompletableDeferred

class MainActivity : ComponentActivity() {
    private val configRepository: ConfigRepository
        get() = (application as ZedSecureApp).container.configRepository

    private val settingsRepository: SettingsRepository
        get() = (application as ZedSecureApp).container.settingsRepository

    private var pendingStart: StartPlanner.Plan.Start? = null
    private var pendingStartRemark: String? = null

    private val planner by lazy { StartPlanner(this) }

    private var planning = false

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val start = pendingStart
            pendingStart = null
            if (result.resultCode == RESULT_OK && start != null) {
                AndroidVpn.start(this, start.configJson, start.remark, start.socksPort, start.kind, start.engine)
            } else if (result.resultCode == RESULT_OK && pendingStartRemark != null) {
                // FIX: process died during the permission dialog;
                // rebuild the plan for the saved profile instead of
                // silently dropping the granted start.
                pendingStartRemark = null
                lifecycleScope.launch(Dispatchers.IO) {
                    val plan = planner.planActive(allowProxyOnly = true)
                    if (plan is StartPlanner.Plan.Start) {
                        AndroidVpn.start(this@MainActivity, plan.configJson, plan.remark, plan.socksPort, plan.kind, plan.engine)
                    }
                }
            } else if (result.resultCode != RESULT_OK) {
                toast(getString(R.string.vpn_permission_denied))
            }
        }

    private var pendingIkev2Remark: String? = null
    private val ikev2ConsentLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val remark = pendingIkev2Remark
            pendingIkev2Remark = null
            if (result.resultCode == RESULT_OK && remark != null) {
                lifecycleScope.launch(Dispatchers.IO) {
                    dev.cluvex.zedsecure.core.Ikev2Controller.startProvisioned(this@MainActivity, remark)
                }
            } else {
                dev.cluvex.zedsecure.core.Ikev2Controller.forgetProvisionedProfile(this)
                VpnManager.onDisconnected()
                if (result.resultCode != RESULT_OK) toast(getString(R.string.vpn_permission_denied))
            }
        }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    private val openZsxLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            lifecycleScope.launch { offerLockedConfig(uri) }
        }

    private fun importZsx() {
        openZsxLauncher.launch(arrayOf("*/*"))
    }

    private var filePickPending: CompletableDeferred<FilePick?>? = null
    private val filePickLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            val pending = filePickPending
            filePickPending = null
            if (uri == null) { pending?.complete(null); return@registerForActivityResult }
            lifecycleScope.launch {
                val bytes = readFile(uri, MAX_PICKED_BYTES)
                val name = displayNameOf(uri) ?: uri.lastPathSegment?.substringAfterLast('/') ?: "file"
                pending?.complete(if (bytes != null) FilePick(name, bytes) else null)
            }
        }

    private suspend fun readFile(uri: Uri, limit: Int): ByteArray? {
        val read = withContext(Dispatchers.IO) {
            runCatching {
                contentResolver.openInputStream(uri)?.use { input ->
                    val out = java.io.ByteArrayOutputStream()
                    val buffer = ByteArray(64 * 1024)
                    while (out.size() <= limit) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        out.write(buffer, 0, count)
                    }
                    out
                }
            }.getOrNull()
        } ?: return null
        if (read.size() <= limit) return read.toByteArray()
        toast(getString(R.string.file_too_large, limit / (1024 * 1024)))
        return null
    }

    private fun displayNameOf(uri: Uri): String? = runCatching {
        contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0)?.takeIf { it.isNotBlank() } else null
        }
    }.getOrNull()

    private var qrScanPending: ((String?) -> Unit)? = null
    private val qrScanLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val pending = qrScanPending
            qrScanPending = null
            pending?.invoke(
                result.data?.getStringExtra(dev.cluvex.zedsecure.qr.QrScanActivity.EXTRA_RESULT)
                    ?.takeIf { result.resultCode == RESULT_OK },
            )
        }

    private var imagePickPending: CompletableDeferred<ByteArray?>? = null
    private val imagePickLauncher =
        registerForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
            val pending = imagePickPending
            imagePickPending = null
            lifecycleScope.launch { pending?.complete(uri?.let { readFile(it, MAX_PICKED_BYTES) }) }
        }

    private suspend fun pickImage(): ByteArray? {
        imagePickPending?.complete(null)
        val deferred = CompletableDeferred<ByteArray?>()
        imagePickPending = deferred
        imagePickLauncher.launch(
            androidx.activity.result.PickVisualMediaRequest(
                ActivityResultContracts.PickVisualMedia.ImageOnly,
            ),
        )
        return deferred.await()
    }

    private fun scanQr(onResult: (String?) -> Unit) {
        qrScanPending?.invoke(null)
        qrScanPending = onResult
        qrScanLauncher.launch(Intent(this, dev.cluvex.zedsecure.qr.QrScanActivity::class.java))
    }

    private suspend fun pickFile(): FilePick? {
        filePickPending?.complete(null)
        val deferred = CompletableDeferred<FilePick?>()
        filePickPending = deferred
        filePickLauncher.launch(arrayOf("*/*"))
        return deferred.await()
    }

    private var certInstallPending: CompletableDeferred<dev.cluvex.zedsecure.ui.servers.CertInstallResult>? = null
    private val certInstallLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val pending = certInstallPending
            certInstallPending = null
            pending?.complete(
                if (result.resultCode == RESULT_OK) {
                    dev.cluvex.zedsecure.ui.servers.CertInstallResult.Installed
                } else {
                    dev.cluvex.zedsecure.ui.servers.CertInstallResult.Cancelled
                }
            )
        }

    private suspend fun installCredential(
        bytes: ByteArray,
        suggestedName: String,
    ): dev.cluvex.zedsecure.ui.servers.CertInstallResult {
        certInstallPending?.complete(dev.cluvex.zedsecure.ui.servers.CertInstallResult.Cancelled)
        val deferred = CompletableDeferred<dev.cluvex.zedsecure.ui.servers.CertInstallResult>()
        certInstallPending = deferred
        val intent = android.security.KeyChain.createInstallIntent().apply {
            putExtra(android.security.KeyChain.EXTRA_PKCS12, bytes)
            if (suggestedName.isNotBlank()) {
                putExtra(android.security.KeyChain.EXTRA_NAME, suggestedName)
            }
        }
        return runCatching { certInstallLauncher.launch(intent); deferred.await() }
            .getOrElse {
                certInstallPending = null
                dev.cluvex.zedsecure.ui.servers.CertInstallResult.Unsupported
            }
    }

    private val androidPlatform by lazy { AndroidPlatform(this, ::pickFile, ::scanQr, ::pickImage) }

    override fun attachBaseContext(newBase: Context) {
        val tag = SettingsRepository.readLanguageTag(newBase)
        super.attachBaseContext(LocaleManager.wrap(newBase, tag))
    }

    override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {
        super.onConfigurationChanged(newConfig)
        LocaleManager.reassert(SettingsRepository.readLanguageTag(this))
    }

    override fun onResume() {
        super.onResume()
        runCatching { dev.cluvex.zedsecure.core.Ikev2Controller.resync(this) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (!handleDeepLink(intent)) handleIncomingZsx(intent)
        handleConnectRequest(intent)
    }

    private fun handleDeepLink(intent: Intent?): Boolean {
        if (intent?.action != Intent.ACTION_VIEW) return false
        val data = intent.data ?: return false
        val scheme = data.scheme?.lowercase() ?: return false
        if (scheme !in dev.cluvex.zedsecure.domain.config.DeepLinkParser.SCHEMES) return false
        val request = dev.cluvex.zedsecure.domain.config.DeepLinkParser.parse(intent.dataString.orEmpty())
        if (request == null) {
            toast(getString(R.string.config_invalid))
        } else {
            dev.cluvex.zedsecure.core.DeepLinkBus.request(request)
        }
        return true
    }

    private fun handleConnectRequest(intent: Intent?) {
        if (intent?.action != dev.cluvex.zedsecure.core.VpnNotifications.ACTION_CONNECT) return
        val trusted = dev.cluvex.zedsecure.core.LocalSecrets.isConnectRequest(this, intent)
        intent.action = null
        dev.cluvex.zedsecure.core.LocalSecrets.forget(intent)
        if (!trusted || VpnManager.status.value.state.isActive) return
        toggleConnection()
    }

    private fun handleIncomingZsx(intent: Intent?) {
        val uri = when (intent?.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> IntentCompat.getParcelableExtra(
                intent, Intent.EXTRA_STREAM, Uri::class.java,
            )
            else -> null
        } ?: return

        lifecycleScope.launch { offerLockedConfig(uri) }
    }

    private suspend fun offerLockedConfig(uri: Uri) {
        val bytes = readFile(uri, MAX_LOCKED_BYTES)
        if (bytes == null) {
            toast(getString(R.string.zsx_invalid))
            return
        }
        val peeked = runCatching { configRepository.peekLocked(bytes) }
        val meta = peeked.getOrNull()
        if (meta == null) {
            val legacy = peeked.exceptionOrNull() is dev.cluvex.zedsecure.crypto.ZsxLegacyException
            toast(getString(if (legacy) R.string.zsx_legacy else R.string.zsx_invalid))
            return
        }
        if (meta.isExpired) {
            toast(getString(R.string.zsx_expired))
            return
        }
        VaultImportBus.request(bytes, meta)
    }

    /** FLAG_SECURE on = screenshots blocked (default); off only
     *  when the user allowed screenshots in settings. */
    private fun applyScreenshotPolicy(allowScreenshots: Boolean) {
        // Rust-first (3.4.55, op x20_lock_screenshot): the
        // allow-screenshots flag and entry kind only, no profile
        // or setting value crosses the wire. There is no app-lock
        // feature or unlock state in the app, so lock_enabled is
        // truthfully 0 and Rust must not require an unlock or
        // allow an entry bypass. Null/malformed wire or a
        // decision disagreeing with the Kotlin policy below
        // falls back to that policy unchanged, so FLAG_SECURE is
        // never weakened.
        val rustSecure = rustBrainCall(
            "x20_lock_screenshot",
            "allow_screenshots=${if (allowScreenshots) 1 else 0}\n" +
                "lock_enabled=0\n" +
                "now_ms=${System.currentTimeMillis()}\n" +
                "entry=app",
        )?.let { out ->
            val fields = mutableMapOf<String, String>()
            for (line in out.split('\n')) {
                val i = line.indexOf('=')
                if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                    return@let null
                }
            }
            val flagSecure = fields["flag_secure"]
            if ((flagSecure != "0" && flagSecure != "1") ||
                (flagSecure == "1") == allowScreenshots ||
                fields["require_unlock"] != "0" ||
                fields["entry_bypass"] != "0"
            ) {
                null
            } else {
                flagSecure == "1"
            }
        }
        if (rustSecure ?: !allowScreenshots) {
            window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString("pending_start_remark", pendingStartRemark)
        outState.putString("pending_ikev2_remark", pendingIkev2Remark)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pendingStartRemark = savedInstanceState?.getString("pending_start_remark")
        pendingIkev2Remark = savedInstanceState?.getString("pending_ikev2_remark")
        // The whole UI can show profiles, keys and logs; block
        // screenshots, screen recording and recents thumbnails
        // unless the user allowed screenshots in settings
        // (3.4.17, default blocked). Applied live below whenever
        // the setting changes, no restart needed.
        applyScreenshotPolicy(settingsRepository.settings.value.allowScreenshots)
        lifecycleScope.launch {
            settingsRepository.settings.collect {
                applyScreenshotPolicy(it.allowScreenshots)
            }
        }
        window.decorView.filterTouchesWhenObscured = true
        // The Geph sheet's core actions (shared UI has no Context):
        // free-account registration, the broker exit list and secret
        // validation, all through a temporary dry-run query engine.
        dev.cluvex.zedsecure.platform.GephBridge.isSupported = {
            dev.cluvex.zedsecure.core.GephController.isSupported(this@MainActivity)
        }
        dev.cluvex.zedsecure.platform.GephBridge.register = { onProgress ->
            dev.cluvex.zedsecure.core.GephController.registerFreeAccount(
                this@MainActivity,
                onProgress = onProgress,
            )
        }
        dev.cluvex.zedsecure.platform.GephBridge.fetchExits = {
            dev.cluvex.zedsecure.core.GephController.fetchExits(this@MainActivity)
        }
        dev.cluvex.zedsecure.platform.GephBridge.validateSecret = { secret ->
            when (val check = dev.cluvex.zedsecure.core.GephController
                .validateSecret(this@MainActivity, secret)) {
                is dev.cluvex.zedsecure.core.GephController.SecretCheck.Valid ->
                    dev.cluvex.zedsecure.platform.GephSecretCheck.Valid(check.account)
                is dev.cluvex.zedsecure.core.GephController.SecretCheck.WrongSecret ->
                    dev.cluvex.zedsecure.platform.GephSecretCheck.WrongSecret
                is dev.cluvex.zedsecure.core.GephController.SecretCheck.Unreachable ->
                    dev.cluvex.zedsecure.platform.GephSecretCheck.Unreachable(check.reason)
            }
        }
        dev.cluvex.zedsecure.core.Ikev2CertBridgeAndroid.install(this)
        dev.cluvex.zedsecure.core.CertImportAndroid.installer = ::installCredential
        dev.cluvex.zedsecure.core.CertImportAndroid.install()
        maybeRequestNotificationPermission()

        if (savedInstanceState == null) {
            if (!handleDeepLink(intent)) handleIncomingZsx(intent)
            handleConnectRequest(intent)
        }
        val repo = (application as ZedSecureApp).container.settingsRepository
        enableEdgeToEdge()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) window.isNavigationBarContrastEnforced = false
        setContent {
            val settings by repo.settings.collectAsStateWithLifecycle()
            val systemDark = isSystemInDarkTheme()
            // Rust-first (3.4.54, op x20_theme_appearance): dark
            // decision only; accent/profile/icon stay Kotlin. Null
            // or malformed wire falls back to the Kotlin when below.
            val dark = rustBrainCall(
                "x20_theme_appearance",
                "mode=${settings.themeMode.name.lowercase()}\nsystem_dark=${if (systemDark) 1 else 0}",
            )?.lineSequence()?.firstOrNull { it.startsWith("dark=") }
                ?.removePrefix("dark=")
                ?.let { if (it == "1") true else if (it == "0") false else null }
                ?: when (settings.themeMode) {
                    ThemeMode.System -> systemDark
                    ThemeMode.Light -> false
                    ThemeMode.Dark -> true
                }
            val langTag = settings.language.tag ?: resources.configuration.locales[0].language
            val noirBars = settings.appDesign == dev.cluvex.zedsecure.domain.model.AppDesign.Noir
            var noirBarsApplied by androidx.compose.runtime.saveable.rememberSaveable { androidx.compose.runtime.mutableStateOf(false) }
            androidx.compose.runtime.LaunchedEffect(noirBars, systemDark) {
                if (noirBars || noirBarsApplied) {
                    val bars = androidx.core.view.WindowCompat.getInsetsController(window, window.decorView)
                    bars.isAppearanceLightStatusBars = !noirBars && !systemDark
                    bars.isAppearanceLightNavigationBars = !noirBars && !systemDark
                    noirBarsApplied = noirBars
                }
            }
            ZedSecureTheme(
                darkTheme = dark,
                dynamicColor = settings.dynamicColor,
                accentColor = settings.accentColor,
                amoledBlack = settings.amoledBlack,
                colorStyle = settings.colorStyle,
                colorContrast = settings.colorContrast,
                design = settings.appDesign,
                noir = settings.noir,
                reduceMotion = settings.reduceMotion,
                animateColors = !settings.reduceMotion,
                languageTag = langTag,
                fontScale = settings.uiFontScale.scale,
                font = settings.uiFont,
                uiScale = settings.uiScale,
            ) {
                CompositionLocalProvider(
                    LocalPlatform provides androidPlatform,
                    dev.cluvex.zedsecure.ui.theme.LocalMotionBudget provides rememberMotionBudget(),
                ) {
                    val aiBridge = androidx.compose.runtime.remember {
                        dev.cluvex.zedsecure.ai.AndroidAiBridge.create(
                            repository = configRepository,
                            settings = repo,
                            toggleConnection = ::toggleConnection,
                            mtuHint = {
                                val active = configRepository.activeProfile()
                                val parsed = active?.linkServer
                                val host = parsed?.address?.takeIf { it.isNotBlank() }
                                    ?: active?.address.orEmpty()
                                if (host.isBlank()) {
                                    null
                                } else {
                                    dev.cluvex.zedsecure.data.net.MtuServerHint(
                                        host = host,
                                        overhead = parsed
                                            ?.let { dev.cluvex.zedsecure.data.net.MtuOverheads.ofServer(it) }
                                            ?: dev.cluvex.zedsecure.data.net.MtuOverheads.worstCase(),
                                    )
                                }
                            },
                        )
                    }
                    MainScaffold(
                        settings = settings,
                        configRepository = configRepository,
                        onToggleConnection = ::toggleConnection,
                        onActiveServerChanged = ::switchActiveServer,
                        onImportZsx = ::importZsx,
                        onUpdateSettings = repo::update,
                        onLanguage = { lang ->
                            repo.update { it.copy(language = lang) }
                            recreate()
                        },
                        aiBridge = aiBridge,
                        appVersion = dev.cluvex.zedsecure.BuildConfig.VERSION_NAME,
                    )

                    dev.cluvex.zedsecure.ui.OpenConnectAuthDialog()
                    dev.cluvex.zedsecure.ui.OpenConnectCertTrustDialog(
                        onRemember = { hash ->
                            configRepository.activeProfile()?.let {
                                configRepository.rememberOpenConnectCert(it.id, hash)
                            }
                        },
                    )
                    dev.cluvex.zedsecure.ui.OpenConnectSsoDialog()
                }
            }
        }
    }

    private val switchStopTimeoutMs = 8_000L

    private val switchSettleMs = 350L

    private var switchJob: kotlinx.coroutines.Job? = null
    @Volatile private var switchGeneration = 0

    private fun switchActiveServer() {
        if (!VpnManager.status.value.state.isActive) return
        // FIX: one switch at a time; a manual stop cancels it.
        switchJob?.cancel()
        val gen = ++switchGeneration
        switchJob = lifecycleScope.launch {
            toggleConnection()
            val stopped = withTimeoutOrNull(switchStopTimeoutMs) {
                VpnManager.status.first { !it.state.isActive && !it.state.isTransitioning }
                true
            } != null
            if (!stopped) {
                toast(getString(R.string.switch_server_timeout))
                return@launch
            }

            delay(switchSettleMs)
            if (gen != switchGeneration) return@launch
            toggleConnection()
        }
    }

    private fun toggleConnection() {
        val state = VpnManager.status.value.state
        if (state.isActive || state.isTransitioning) {
            if (dev.cluvex.zedsecure.core.Ikev2Controller.isActive) {
                dev.cluvex.zedsecure.core.Ikev2Controller.stop(this)
                return
            }
            AndroidVpn.stop(this)
            return
        }
        if (planning) return
        val splitSettings = settingsRepository.settings.value
        val kotlinEmptySplit = (splitSettings.perAppProxyEnabled && !splitSettings.perAppBypassMode &&
            splitSettings.perAppPackages.isEmpty()) ||
            (splitSettings.perAppConfigEnabled && splitSettings.perAppConfigRoutes.isEmpty())
        // Rust-first (3.4.56, op m15o_empty_split_gate): flags
        // and counts only; package names and route profile ids
        // never cross the wire. Block is OR: either Kotlin or a
        // well-formed Rust empty-split decision shows the dialog
        // below, so Rust can only add the block, never remove
        // it. Null/malformed wire falls back to Kotlin alone.
        val rustEmptySplit = rustBrainCall(
            "m15o_empty_split_gate",
            "perAppProxyEnabled=${if (splitSettings.perAppProxyEnabled) 1 else 0}\n" +
                "perAppBypassMode=${if (splitSettings.perAppBypassMode) 1 else 0}\n" +
                "perAppPackageCount=${splitSettings.perAppPackages.size}\n" +
                "perAppConfigEnabled=${if (splitSettings.perAppConfigEnabled) 1 else 0}\n" +
                "perAppConfigRouteCount=${splitSettings.perAppConfigRoutes.size}",
        )?.let { out ->
            val fields = mutableMapOf<String, String>()
            for (line in out.split('\n')) {
                if (line.isEmpty()) continue
                val i = line.indexOf('=')
                if (i <= 0 ||
                    fields.put(line.substring(0, i), line.substring(i + 1)) != null
                ) {
                    return@let null
                }
            }
            val empty = fields["emptySplit"]
            val action = fields["action"]
            if (fields.keys != setOf("emptySplit", "action") ||
                (empty != "0" && empty != "1") ||
                (empty == "1") != (action == "dialog_pick_disable_or_cancel") ||
                (empty == "0" && action != "proceed")
            ) {
                null
            } else {
                empty == "1"
            }
        }
        // Rust-first (3.4.57, op extra12b_split_match): block gate
        // only, with a synthetic query/self package and an empty
        // body, so no package name and no route profile id ever
        // crosses the wire; the empty body reproduces exactly the
        // empty-split condition. Block is OR: a well-formed Rust
        // block_empty_split_dialog decision shows the dialog
        // below, Rust can only add the block, never remove it.
        // Null/malformed wire falls back to the gates above.
        val rustSplitBlock = rustBrainCall(
            "extra12b_split_match",
            "perAppEnabled=${if (splitSettings.perAppProxyEnabled) 1 else 0}\n" +
                "bypassMode=${if (splitSettings.perAppBypassMode) 1 else 0}\n" +
                "perAppConfigEnabled=${if (splitSettings.perAppConfigEnabled) 1 else 0}\n" +
                "selfInTunnel=0\n" +
                "queryPackage=query.app\nselfPackage=self.app",
        )?.let { out ->
            val fields = mutableMapOf<String, String>()
            for (line in out.split('\n')) {
                if (line.isEmpty()) continue
                val i = line.indexOf('=')
                if (i <= 0 ||
                    fields.put(line.substring(0, i), line.substring(i + 1)) != null
                ) {
                    return@let null
                }
            }
            if (fields.keys != setOf("decision", "directWindow") ||
                fields["directWindow"] != "0" ||
                fields["decision"] !in setOf(
                    "block_empty_split_dialog", "tunnel_default_exit",
                )
            ) {
                null
            } else {
                fields["decision"] == "block_empty_split_dialog"
            }
        }
        if (kotlinEmptySplit || rustEmptySplit == true || rustSplitBlock == true) {
            // Split tunnel on with zero apps silently blackholes user
            // traffic; never connect in that state without a choice.
            android.app.AlertDialog.Builder(this)
                .setTitle(R.string.empty_split_title)
                .setMessage(R.string.empty_split_warning)
                .setNegativeButton(R.string.action_cancel, null)
                .setNeutralButton(R.string.empty_split_pick_apps) { _, _ ->
                    VpnManager.requestOpenPerApp()
                }
                .setPositiveButton(R.string.empty_split_disable_connect) { _, _ ->
                    settingsRepository.update {
                        it.copy(perAppProxyEnabled = false, perAppConfigEnabled = false)
                    }
                    toggleConnection()
                }
                .show()
            return
        }
        // Rust-first (3.4.55, op x20_warning_dialog): kind/flags
        // only — the Private DNS host name never crosses the wire,
        // and a remembered acknowledgement never bypasses this
        // dialog (remembered=0, as in the service gate). Only an
        // explicit Rust show+block decision takes this path;
        // null/malformed wire falls back to the Kotlin check.
        val privateDnsHost = androidPlatform.privateDnsServerName()
        val rustWarn = if (privateDnsHost == null) {
            null
        } else {
            rustBrainCall(
                "x20_warning_dialog",
                "kind=private_dns\nacknowledged=0\nremembered=0",
            )?.let { out ->
                val fields = out.lineSequence().mapNotNull { line ->
                    val i = line.indexOf('=')
                    if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
                }.toMap()
                if (fields["show"] == "1" && fields["block_action"] == "1" &&
                    fields["allow_remember"] == "1"
                ) {
                    true
                } else {
                    null
                }
            }
        }
        if (rustWarn == true || (rustWarn == null && privateDnsHost != null)) {
            // Blocking confirmation: manual Private DNS (DoT) can resolve
            // outside the tunnel and may never enter the TUN, so a toast
            // is not enough. User must explicitly accept the leak risk.
            android.app.AlertDialog.Builder(this)
                .setTitle(R.string.private_dns_warning_title)
                .setMessage(R.string.private_dns_warning)
                .setNegativeButton(R.string.action_cancel, null)
                .setPositiveButton(R.string.private_dns_connect_anyway) { _, _ ->
                        getSharedPreferences("security_ack", MODE_PRIVATE).edit()
                            .putString("private_dns_host", androidPlatform.privateDnsServerName()).apply()
                        connectAfterChecks()
                    }
                .show()
            return
        }
        connectAfterChecks()
    }

    private fun connectAfterChecks() {
        if (planning) return
        val profile = configRepository.activeProfile()
        if (profile == null) {
            toast(getString(R.string.select_config_first))
            return
        }
        planning = true
        lifecycleScope.launch {
            val plan = try {
                withContext(Dispatchers.IO) { planner.plan(profile) }
            } finally {
                planning = false
            }
            when (plan) {
                is StartPlanner.Plan.Ikev2 -> startIkev2(plan.remark, plan.profile)
                is StartPlanner.Plan.Failure -> toast(plan.message)
                is StartPlanner.Plan.Start -> {
                    if (plan.proxyOnly) {
                        AndroidVpn.start(this@MainActivity, plan.configJson, plan.remark, plan.socksPort, plan.kind, plan.engine, proxyOnly = true)
                        return@launch
                    }
                    val consent = VpnService.prepare(this@MainActivity)
                    if (consent != null) {
                        pendingStart = plan
                        pendingStartRemark = plan.remark
                        vpnPermissionLauncher.launch(consent)
                    } else {
                        AndroidVpn.start(this@MainActivity, plan.configJson, plan.remark, plan.socksPort, plan.kind, plan.engine)
                    }
                }
            }
        }
    }

    private fun startIkev2(remark: String, ikev2: dev.cluvex.zedsecure.domain.config.Ikev2Profile) {
        val controller = dev.cluvex.zedsecure.core.Ikev2Controller
        if (!controller.isSupportedSdk) {
            toast(getString(R.string.ikev2_requires_android11))
            return
        }
        if (!controller.isSupported(this)) {
            toast(getString(R.string.ikev2_requires_ipsec))
            return
        }

        if (VpnManager.status.value.state.isActive) AndroidVpn.stop(this)
        VpnManager.onStarting(remark)

        controller.note("connect requested for $remark (server=${ikev2.server}, auth=${ikev2.effectiveAuth})")
        lifecycleScope.launch(Dispatchers.IO) {
            val consent = try {
                controller.provision(this@MainActivity, ikev2)
            } catch (e: dev.cluvex.zedsecure.core.Ikev2Exception) {
                controller.note("provision refused", e.cause ?: e)
                withContext(Dispatchers.Main) { VpnManager.onError(getString(e.messageRes)) }
                return@launch
            } catch (e: Exception) {
                controller.note("provision threw", e)
                withContext(Dispatchers.Main) {
                    VpnManager.onError(e.message ?: getString(R.string.ikev2_failed_generic))
                }
                return@launch
            }
            if (consent != null) {
                withContext(Dispatchers.Main) {
                    pendingIkev2Remark = remark
                    ikev2ConsentLauncher.launch(consent)
                }
            } else {
                controller.startProvisioned(this@MainActivity, remark)
            }
        }
    }

    private fun maybeRequestNotificationPermission() {
        // Rust-first (3.4.55, op x20_permission_battery): permission
        // and battery flags only, no profile/config crosses the
        // wire. run_mode maps by consent requirement: Kotlin also
        // requires VPN consent for SystemProxy, so only ProxyOnly
        // is consent-exempt here (as in BootReceiver). The camera
        // is only wanted in QrScanActivity, so want_camera is 0
        // at this site and Rust must not block on it; the battery
        // warning is validated but stays a warning, never a gate.
        // Null/malformed wire or a decision disagreeing with the
        // Kotlin ask list below falls back to that list unchanged.
        val sdk = Build.VERSION.SDK_INT
        val notifGranted = sdk < Build.VERSION_CODES.TIRAMISU ||
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED
        val vpnGranted = VpnService.prepare(this) == null
        val cameraGranted = checkSelfPermission(android.Manifest.permission.CAMERA) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED
        val batteryExempt = androidPlatform.isIgnoringBatteryOptimizations
        val powerSave = getSystemService(android.os.PowerManager::class.java)
            ?.isPowerSaveMode == true
        val runMode = settingsRepository.settings.value.runMode
        val kotlinAsk = buildList {
            if (runMode != RunMode.ProxyOnly && !vpnGranted) add("vpn")
            if (sdk >= Build.VERSION_CODES.TIRAMISU && !notifGranted) add("notifications")
        }
        val rustAsk = rustBrainCall(
            "x20_permission_battery",
            "vpn_granted=${if (vpnGranted) 1 else 0}\n" +
                "notif_granted=${if (notifGranted) 1 else 0}\n" +
                "sdk=$sdk\n" +
                "camera_granted=${if (cameraGranted) 1 else 0}\n" +
                "want_camera=0\n" +
                "battery_exempt=${if (batteryExempt) 1 else 0}\n" +
                "power_save=${if (powerSave) 1 else 0}\n" +
                "run_mode=${if (runMode == RunMode.ProxyOnly) "proxy_only" else "vpn"}",
        )?.let { out ->
            val fields = mutableMapOf<String, String>()
            for (line in out.split('\n')) {
                val i = line.indexOf('=')
                if (i <= 0 || fields.put(line.substring(0, i), line.substring(i + 1)) != null) {
                    return@let null
                }
            }
            val askField = fields["ask"] ?: return@let null
            val ask = askField.takeIf { it.isNotEmpty() }?.split(',') ?: emptyList()
            if (ask != kotlinAsk ||
                fields["block_connect"] !=
                (if (runMode != RunMode.ProxyOnly && !vpnGranted) "1" else "0") ||
                fields["warn_battery"] !=
                (if (!batteryExempt || powerSave) "1" else "0") ||
                fields["camera_blocked"] != "0"
            ) {
                null
            } else {
                ask
            }
        }
        if ("notifications" in (rustAsk ?: kotlinAsk)) {
            notificationPermissionLauncher.launch(android.Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    private companion object {
        const val MAX_PICKED_BYTES = 64 * 1024 * 1024
        const val MAX_LOCKED_BYTES = 8 * 1024 * 1024
    }
}

@androidx.compose.runtime.Composable
private fun rememberMotionBudget(): dev.cluvex.zedsecure.ui.theme.MotionBudget {
    val context = androidx.compose.ui.platform.LocalContext.current
    val power = remember(context) { context.getSystemService(android.os.PowerManager::class.java) }
    var saver by androidx.compose.runtime.remember { androidx.compose.runtime.mutableStateOf(power?.isPowerSaveMode == true) }
    androidx.compose.runtime.DisposableEffect(context, power) {
        val receiver = object : android.content.BroadcastReceiver() {
            override fun onReceive(c: android.content.Context, intent: android.content.Intent) {
                saver = power?.isPowerSaveMode == true
            }
        }
        val registered = runCatching {
            androidx.core.content.ContextCompat.registerReceiver(
                context,
                receiver,
                android.content.IntentFilter(android.os.PowerManager.ACTION_POWER_SAVE_MODE_CHANGED),
                androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED,
            )
        }.isSuccess
        saver = power?.isPowerSaveMode == true
        onDispose { if (registered) runCatching { context.unregisterReceiver(receiver) } }
    }
    return if (saver) dev.cluvex.zedsecure.ui.theme.MotionBudget.Paused else dev.cluvex.zedsecure.ui.theme.MotionBudget.Throttled
}
