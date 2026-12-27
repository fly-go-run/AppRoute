package org.approute.android

import java.math.BigDecimal
import java.math.RoundingMode

/** "424 MB", "1.35 GB": the same text as the Mac and the iPhone for the same count (ByteCountFormatter, `.file`): whole
 *  kilobytes, one decimal for megabytes, two above, no trailing zeros.
 *  base: 1000, or 1024 for a subscription sold in those units ([quotaBase]). */
internal fun bytes(count: Long, base: Int = 1000): String {
    val units = listOf("B", "KB", "MB", "GB", "TB")
    var n = BigDecimal(maxOf(0L, count))
    var u = 0
    fun rounded() = n.setScale(maxOf(0, u - 1).coerceAtMost(2), RoundingMode.HALF_EVEN)
    while (rounded() >= BigDecimal(base) && u < units.lastIndex) { n = n.divide(BigDecimal(base)); u++ }
    val value = rounded().let { if (it.signum() == 0) "0" else it.stripTrailingZeros().toPlainString() }
    return "$value\u00A0${units[u]}"
}

/** Under 1 KB/s whole kilobytes, "0 KB/s", as on the Mac and the iPhone. */
internal fun rate(count: Long): String = (if (count < 1000) "${if (count >= 500) 1 else 0}\u00A0KB" else bytes(count)) + "/s"

/** Providers count a "200 GB" plan in 1000s or in 1024s: a whole number of the latter is one of those. */
internal fun quotaBase(total: Long): Int = if (total % (1L shl 30) == 0L) 1024 else 1000
