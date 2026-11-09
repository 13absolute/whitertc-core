package com.whitertc.core.transport

import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import platform.posix.poll
import platform.posix.pollfd

@OptIn(ExperimentalForeignApi::class)
internal actual fun posixPoll(fds: CPointer<pollfd>, count: Int, timeoutMs: Int): Int {
    return poll(fds, count.toULong(), timeoutMs)
}
