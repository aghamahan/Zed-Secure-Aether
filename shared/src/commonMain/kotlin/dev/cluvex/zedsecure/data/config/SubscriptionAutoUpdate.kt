package dev.cluvex.zedsecure.data.config

import dev.cluvex.zedsecure.data.net.PingCoordinator
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

object SubscriptionAutoUpdate {
    data class AfterUpdate(
        val test: Boolean,
        val removeInvalid: Boolean,
        val sort: Boolean,
        val concurrency: Int,
        val delayUrl: String,
        val detectCountry: Boolean,
    )

    private val lock = Mutex()

    // Rust-first (3.4.54, op m15_subscription_after_update):
    // decision flags only; delayUrl never crosses (it may carry a
    // query secret) and stays Kotlin. Null or malformed wire
    // falls back to the Kotlin settings copy at every site.
    private fun rustPlan(
        autoTest: Boolean,
        pingRunning: Boolean = false,
        profilesEmpty: Boolean = false,
        autoRemoveInvalid: Boolean = false,
        anyReachable: Boolean = false,
        autoSort: Boolean = false,
        concurrency: Int = 0,
        detectCountry: Boolean = false,
        autoUpdate: Boolean = false,
    ): Map<String, String>? {
        val out = rustBrainCall(
            "m15_subscription_after_update",
            "autoTestAfterUpdate=${if (autoTest) 1 else 0}" +
                "\npingRunning=${if (pingRunning) 1 else 0}" +
                "\nprofilesEmpty=${if (profilesEmpty) 1 else 0}" +
                "\nautoRemoveInvalidAfterTest=${if (autoRemoveInvalid) 1 else 0}" +
                "\nanyReachable=${if (anyReachable) 1 else 0}" +
                "\nautoSortAfterTest=${if (autoSort) 1 else 0}" +
                "\nrealPingConcurrency=$concurrency" +
                "\ndetectServerLocation=${if (detectCountry) 1 else 0}" +
                "\nautoUpdateSubscriptions=${if (autoUpdate) 1 else 0}",
        ) ?: return null
        val map = out.lineSequence().mapNotNull { line ->
            val i = line.indexOf('=')
            if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
        }.toMap()
        val flags = listOf(
            "test", "startTest", "removeInvalid", "sort", "detectCountry", "runDue",
        )
        return if (flags.all { map[it] == "0" || map[it] == "1" }) map else null
    }

    private fun Map<String, String>.flag(name: String): Boolean = this[name] == "1"

    fun afterUpdateOf(settings: AppSettings): AfterUpdate {
        val rust = rustPlan(
            autoTest = settings.autoTestAfterUpdate,
            autoSort = settings.autoSortAfterTest,
            concurrency = settings.realPingConcurrency,
            detectCountry = settings.detectServerLocation,
        )
        val rustConcurrency = rust?.get("concurrency")?.toIntOrNull()
            ?.takeIf { it == settings.realPingConcurrency }
        return AfterUpdate(
            test = rust?.flag("test") ?: settings.autoTestAfterUpdate,
            // Raw setting: reachability is only known in afterTest,
            // where the Rust removeInvalid gate is applied.
            removeInvalid = settings.autoRemoveInvalidAfterTest,
            sort = rust?.flag("sort") ?: settings.autoSortAfterTest,
            concurrency = rustConcurrency ?: settings.realPingConcurrency,
            delayUrl = settings.delayTestUrl,
            detectCountry = rust?.flag("detectCountry") ?: settings.detectServerLocation,
        )
    }

    suspend fun runDue(repository: ConfigRepository, settings: AppSettings): Int = lock.withLock {
        val runDue = rustPlan(
            autoTest = settings.autoTestAfterUpdate,
            autoUpdate = settings.autoUpdateSubscriptions,
        )?.flag("runDue") ?: settings.autoUpdateSubscriptions
        if (!runDue) return@withLock 0
        val updated = repository.updateDueSubscriptions(settings.subscriptionUpdateIntervalHours)
        if (updated > 0 && startTest(repository, afterUpdateOf(settings))) {
            PingCoordinator.progress.first { it == null }
        }
        updated
    }

    fun startTest(repository: ConfigRepository, plan: AfterUpdate): Boolean {
        val profiles = repository.profiles.value
        val start = rustPlan(
            autoTest = plan.test,
            pingRunning = PingCoordinator.progress.value != null,
            profilesEmpty = profiles.isEmpty(),
        )?.flag("startTest")
            ?: (plan.test && PingCoordinator.progress.value == null && profiles.isNotEmpty())
        if (!start) return false
        PingCoordinator.start(
            profiles = profiles,
            useRealDelay = true,
            concurrency = plan.concurrency,
            delayUrl = plan.delayUrl,
            chainConfig = repository::chainProbeConfig,
            clearPings = { repository.clearPings(it, persist = false) },
            detectCountry = plan.detectCountry,
            onResult = { id, ms, cc -> repository.setPing(id, ms, cc, persist = false) },
            flush = { repository.flushProfiles() },
            onFinished = { afterTest(repository, plan.removeInvalid, plan.sort) },
        )
        return true
    }

    fun afterTest(repository: ConfigRepository, removeInvalid: Boolean, sort: Boolean) {
        val reachable = repository.profiles.value.any { (it.lastPingMs ?: 0) > 0 }
        val rust = rustPlan(
            autoTest = false,
            autoRemoveInvalid = removeInvalid,
            anyReachable = reachable,
            autoSort = sort,
        )
        if (rust?.flag("removeInvalid") ?: (removeInvalid && reachable)) {
            repository.removeInvalid()
        }
        if (rust?.flag("sort") ?: sort) repository.sortByTestResults()
    }
}
