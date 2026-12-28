package dev.cluvex.zedsecure.domain.power

object PowerPolicy {
    data class Cadence(

        val tickMs: Long,

        val notifySeconds: Int,

        val autoPollSeconds: Int,
    )

    fun cadence(screenOn: Boolean): Cadence = if (screenOn) {
        // Notification + widget refresh every 2s instead of 1s: the
        // in-app metrics still tick each second, but rebuilding and
        // posting a notification twice as often bought nothing.
        Cadence(tickMs = 1_000L, notifySeconds = 2, autoPollSeconds = 3)
    } else {
        Cadence(tickMs = 10_000L, notifySeconds = 30, autoPollSeconds = 45)
    }
}
