package dev.cluvex.zedsecure.core

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.ZedSecureApp
import dev.cluvex.zedsecure.domain.config.Subscription
import dev.cluvex.zedsecure.domain.config.SubscriptionSchedule
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.platform.rustBrainCall
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

object SubscriptionUpdateScheduler {
    private const val JOB_ID = 0x5AB5
    private const val TAG = "SubUpdateScheduler"

    fun sync(context: Context, settings: AppSettings, subscriptions: List<Subscription>) {
        val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
        // Rust-first (3.4.55, op extra12b_subscription_auto_update):
        // presence bits and schedule numbers only; subscription
        // URLs/names/ids never cross. Null/malformed wire,
        // fallback_kotlin, or any field disagreeing with the
        // Kotlin schedule below falls back to that Kotlin body.
        // Kotlin still owns JobScheduler and every fetch.
        val pendingJob = scheduler.getPendingJob(JOB_ID)
        val kotlinPeriodHours = SubscriptionSchedule.periodHours(
            subscriptions, settings.subscriptionUpdateIntervalHours,
        )
        val kotlinPeriodMs = (kotlinPeriodHours * 900_000L)
            .coerceAtLeast(JobInfo.getMinPeriodMillis())
        val kotlinFlexMs = (kotlinPeriodMs / 4).coerceAtLeast(JobInfo.getMinFlexMillis())
        val enabledCount = subscriptions.count { it.enabled }
        val rust = rustBrainCall(
            "extra12b_subscription_auto_update",
            "autoUpdate=${if (settings.autoUpdateSubscriptions) 1 else 0}" +
                "\nglobalIntervalHours=${settings.subscriptionUpdateIntervalHours}" +
                "\nnowMs=${System.currentTimeMillis()}" +
                "\nminPeriodMs=${JobInfo.getMinPeriodMillis()}" +
                "\nminFlexMs=${JobInfo.getMinFlexMillis()}" +
                "\npendingIntervalMs=${pendingJob?.intervalMillis ?: -1}" +
                "\n---\n" + subscriptions.joinToString("\n") { sub ->
                    "${if (sub.enabled) 1 else 0}|${if (sub.url.isNotBlank()) 1 else 0}|" +
                        "${if (sub.isGeph) 1 else 0}|${sub.lastUpdated}|" +
                        "${sub.updateIntervalHours?.toString().orEmpty()}"
                },
        )?.let { out ->
            val f = mutableMapOf<String, String>()
            for (line in out.split('\n')) {
                val i = line.indexOf('=')
                if (i <= 0 || f.put(line.substring(0, i), line.substring(i + 1)) != null) {
                    return@let null
                }
            }
            val expectedSchedule = when {
                !settings.autoUpdateSubscriptions || enabledCount == 0 -> "cancel"
                pendingJob != null && pendingJob.intervalMillis == kotlinPeriodMs -> "keep"
                else -> "schedule_persisted"
            }
            val dueCount = f["dueCount"]?.toIntOrNull()
            if (f["decision"] != "ok" || f["fallback_kotlin"] == "1" ||
                f["schedule"] != expectedSchedule ||
                f["periodHours"]?.toIntOrNull() != kotlinPeriodHours ||
                f["periodMs"]?.toLongOrNull() != kotlinPeriodMs ||
                f["flexMs"]?.toLongOrNull() != kotlinFlexMs ||
                f["enabledCount"]?.toIntOrNull() != enabledCount ||
                f["corrupt"] != "0" || dueCount == null || dueCount !in 0..enabledCount ||
                f["fetch"] != if (settings.autoUpdateSubscriptions && dueCount > 0) "1" else "0"
            ) {
                null
            } else {
                f
            }
        }
        if (rust != null) {
            when (rust.getValue("schedule")) {
                "cancel" -> if (pendingJob != null) scheduler.cancel(JOB_ID)
                "keep" -> Unit
                else -> {
                    val job = JobInfo.Builder(
                        JOB_ID, ComponentName(context, SubscriptionUpdateJobService::class.java),
                    )
                        .setPersisted(true)
                        .setPeriodic(
                            rust.getValue("periodMs").toLong(),
                            rust.getValue("flexMs").toLong(),
                        )
                        .build()
                    val result = runCatching { scheduler.schedule(job) }
                        .getOrDefault(JobScheduler.RESULT_FAILURE)
                    if (result != JobScheduler.RESULT_SUCCESS) {
                        Log.w(TAG, "could not schedule the subscription update job")
                    }
                }
            }
            return
        }
        if (!settings.autoUpdateSubscriptions || subscriptions.none { it.enabled }) {
            if (scheduler.getPendingJob(JOB_ID) != null) scheduler.cancel(JOB_ID)
            return
        }
        val periodMs = (SubscriptionSchedule.periodHours(subscriptions, settings.subscriptionUpdateIntervalHours) * 900_000L)
            .coerceAtLeast(JobInfo.getMinPeriodMillis())

        val pending = scheduler.getPendingJob(JOB_ID)
        if (pending != null && pending.intervalMillis == periodMs) return
        val job = JobInfo.Builder(JOB_ID, ComponentName(context, SubscriptionUpdateJobService::class.java))
            .setPersisted(true)
            .setPeriodic(periodMs, (periodMs / 4).coerceAtLeast(JobInfo.getMinFlexMillis()))
            .build()
        val result = runCatching { scheduler.schedule(job) }.getOrDefault(JobScheduler.RESULT_FAILURE)
        if (result != JobScheduler.RESULT_SUCCESS) Log.w(TAG, "could not schedule the subscription update job")
    }
}

class SubscriptionUpdateJobService : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var running: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        val container = (application as ZedSecureApp).container
        val settings = container.settingsRepository.settings.value
        if (!settings.autoUpdateSubscriptions) return false
        running = scope.launch {
            val refreshed = runCatching {
                dev.cluvex.zedsecure.data.config.SubscriptionAutoUpdate.runDue(container.configRepository, settings)
            }.getOrDefault(0)
            if (refreshed > 0) Log.i(TAG, "auto-updated $refreshed subscription(s)")

            jobFinished(params, false)
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        running?.cancel()
        return true
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private companion object {
        const val TAG = "SubUpdateJob"
    }
}
