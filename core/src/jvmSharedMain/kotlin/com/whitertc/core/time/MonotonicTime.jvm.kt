package com.whitertc.core.time

import java.util.concurrent.locks.LockSupport

actual fun monotonicNanos(): Long = System.nanoTime()

actual fun parkNanos(nanos: Long) {
    if (nanos > 0L) {
        LockSupport.parkNanos(nanos)
    }
}
