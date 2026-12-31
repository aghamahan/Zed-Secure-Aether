package dev.cluvex.zedsecure.domain.power

import dev.cluvex.zedsecure.platform.rustBrainCall

object PowerPolicy {
    data class Cadence(

        val tickMs: Long,

        val notifySeconds: Int,

        val autoPollSeconds: Int,
    )

    // 3.4.60: cadence is a pure function of screenOn (two values);
    // the stats loop asked every tick and crossed JNI + parsed a map
    // each time. Resolve once per state, same Rust-first result.
    private var cadenceScreenOn: Cadence? = null
    private var cadenceScreenOff: Cadence? = null

    fun cadence(screenOn: Boolean): Cadence {
        (if (screenOn) cadenceScreenOn else cadenceScreenOff)?.let { return it }
        val resolved = cadenceUncached(screenOn)
        if (screenOn) cadenceScreenOn = resolved else cadenceScreenOff = resolved
        return resolved
    }

    private fun cadenceUncached(screenOn: Boolean): Cadence {
        // Rust-first (3.4.54, op x20_wakelock_process): cadence fields
        // only; hold/process/throttle stay unapplied here. Null or
        // malformed wire falls back to the Kotlin cadence below.
        rustBrainCall(
            "x20_wakelock_process",
            "connected=0\nscreen_on=${if (screenOn) 1 else 0}\ncharging=0\nbattery_pct=-1\nthermal=none",
        )?.let { out ->
            val map = out.lineSequence().mapNotNull { line ->
                val i = line.indexOf('=')
                if (i <= 0) null else line.substring(0, i) to line.substring(i + 1)
            }.toMap()
            val tick = map["tick_ms"]?.toLongOrNull()
            val notify = map["notify_s"]?.toIntOrNull()
            val poll = map["auto_poll_s"]?.toIntOrNull()
            if (tick != null && notify != null && poll != null &&
                ((screenOn && tick == 1_000L && notify == 2 && poll == 3) ||
                    (!screenOn && tick == 10_000L && notify == 30 && poll == 45))
            ) {
                // 3.4.60 heat: notification + widget rebuild every 4s
                // instead of 2s while connected (in-app metrics still
                // tick each second). Rust cadence otherwise unchanged.
                return Cadence(
                    tickMs = tick,
                    notifySeconds = if (screenOn) 4 else notify,
                    // 3.4.61: AutoSelect core probe runs every 30s;
                    // polling its JSON status every 3s bought nothing.
                    autoPollSeconds = if (screenOn) 10 else poll,
                )
            }
        }
        return cadenceFallback(screenOn)
    }

    private fun cadenceFallback(screenOn: Boolean): Cadence = if (screenOn) {
        // Notification + widget refresh every 4s: the in-app metrics
        // still tick each second, but rebuilding and posting a
        // notification more often bought nothing and warmed the phone.
        Cadence(tickMs = 1_000L, notifySeconds = 4, autoPollSeconds = 10)
    } else {
        Cadence(tickMs = 10_000L, notifySeconds = 30, autoPollSeconds = 45)
    }
}
