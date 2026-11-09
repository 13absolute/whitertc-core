package com.whitertc.core.time

import kotlin.time.TimeSource
import platform.posix.usleep

private val timeSourceOrigin = TimeSource.Monotonic.markNow()

actual fun monotonicNanos(): Long = timeSourceOrigin.elapsedNow().inWholeNanoseconds

actual fun parkNanos(nanos: Long) {
    if (nanos > 0L) {
        val usec = (nanos / 1000L).coerceAtLeast(1L)
        usleep(usec.toUInt())
    }
}
