package org.approute.android

import java.util.concurrent.CancellationException

/** Runs on the VPN worker. Only a confirmed dead session should stop the service. */
internal class TrafficPolling {
    data class Result<T>(
        val inactive: Boolean,
        val traffic: T?,
        val delayMs: Long,
        val warning: Exception? = null
    )

    private var failures = 0

    fun <T : Any> poll(
        visible: Boolean,
        awake: Boolean,
        active: () -> Boolean,
        sample: () -> T
    ): Result<T> {
        val interval = when {
            !awake -> 30_000L
            !visible -> 5_000L
            else -> 1_000L
        }
        return try {
            if (!active()) return Result(true, null, interval)
            // Keep the lightweight health and time-zone check while asleep.
            if (!awake) return Result(false, null, interval)
            val traffic = sample()
            failures = 0
            Result(false, traffic, interval)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // Keep the last good notification. Bound both retries and logs.
            failures = (failures + 1).coerceAtMost(6)
            val retry = (1_000L shl failures).coerceAtMost(30_000L)
            Result(false, null, maxOf(interval, retry), if (failures == 1) e else null)
        }
    }
}
