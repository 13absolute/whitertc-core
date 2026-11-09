package com.whitertc.core.time

/**
 * Returns current monotonic timestamp in nanoseconds for high-precision network measurement.
 */
expect fun monotonicNanos(): Long

/**
 * High-precision sub-millisecond nanosecond pause for token-bucket pacing.
 */
expect fun parkNanos(nanos: Long)
