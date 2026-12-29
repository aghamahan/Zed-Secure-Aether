package dev.cluvex.zedsecure

import android.app.Application
import android.content.Context
import android.content.res.Configuration
import coil3.ImageLoader
import coil3.PlatformContext
import coil3.SingletonImageLoader
import coil3.svg.SvgDecoder
import dev.cluvex.zedsecure.core.platform.LocaleManager
import dev.cluvex.zedsecure.data.settings.SettingsRepository
import dev.cluvex.zedsecure.di.AppContainer

class ZedSecureApp : Application(), SingletonImageLoader.Factory {
    lateinit var container: AppContainer
        private set

    override fun attachBaseContext(base: Context) {
        super.attachBaseContext(LocaleManager.wrap(base, SettingsRepository.readLanguageTag(base)))
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        LocaleManager.reassert(SettingsRepository.readLanguageTag(this))
    }

    override fun onCreate() {
        super.onCreate()
        dev.cluvex.zedsecure.core.PlatformHttpGuard.install()
        dev.cluvex.zedsecure.core.EphemeralMode.init(this)
        runCatching {
            val report = dev.cluvex.zedsecure.core.SecurityGuard.check(this)
            if (report.unsafe) {
                dev.cluvex.zedsecure.core.LogBus.append(
                    "W/Security: unsafe device state (${report.reasons.joinToString()}); " +
                        "sensitive features are disabled",
                )
            }
        }

        container = AppContainer(this)

        // 3.4.34: no core warm-up at app start; only the engaged
        // core loads, when its connection actually starts.
        runCatching {
            getSystemService(android.app.NotificationManager::class.java)
                ?.cancel(dev.cluvex.zedsecure.core.VpnNotifications.NOTIFICATION_ID)
        }
        runCatching { dev.cluvex.zedsecure.core.Ikev2Controller.reconcileAtLaunch(this) }
    }

    override fun newImageLoader(context: PlatformContext): ImageLoader =
        ImageLoader.Builder(context)
            .components { add(SvgDecoder.Factory()) }
            .build()
}
