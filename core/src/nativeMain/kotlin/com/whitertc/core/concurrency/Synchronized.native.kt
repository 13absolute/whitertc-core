package com.whitertc.core.concurrency

import kotlinx.cinterop.Arena
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.alloc
import kotlinx.cinterop.ptr
import platform.posix.PTHREAD_MUTEX_RECURSIVE
import platform.posix.pthread_mutex_init
import platform.posix.pthread_mutex_lock
import platform.posix.pthread_mutex_t
import platform.posix.pthread_mutex_unlock
import platform.posix.pthread_mutexattr_destroy
import platform.posix.pthread_mutexattr_init
import platform.posix.pthread_mutexattr_settype
import platform.posix.pthread_mutexattr_t
import kotlin.experimental.ExperimentalNativeApi
import kotlin.native.identityHashCode

@OptIn(ExperimentalForeignApi::class, ExperimentalNativeApi::class)
@PublishedApi
internal object NativeStripedLock {
    private const val STRIPE_COUNT = 64
    private const val MASK = STRIPE_COUNT - 1
    private val arena = Arena()
    private val mutexes = Array(STRIPE_COUNT) {
        val mutex = arena.alloc<pthread_mutex_t>()
        val attr = arena.alloc<pthread_mutexattr_t>()
        pthread_mutexattr_init(attr.ptr)
        val recursiveType = when (val flag: Any = PTHREAD_MUTEX_RECURSIVE) {
            is UInt -> flag.toInt()
            is Number -> flag.toInt()
            else -> 1
        }
        pthread_mutexattr_settype(attr.ptr, recursiveType)
        pthread_mutex_init(mutex.ptr, attr.ptr)
        pthread_mutexattr_destroy(attr.ptr)
        mutex
    }

    @PublishedApi
    internal fun lockFor(lock: Any): pthread_mutex_t {
        val idx = (lock.identityHashCode() and 0x7FFFFFFF) and MASK
        return mutexes[idx]
    }
}

@OptIn(ExperimentalForeignApi::class)
@Suppress("NOTHING_TO_INLINE")
actual inline fun <R> synchronized(lock: Any, block: () -> R): R {
    val m = NativeStripedLock.lockFor(lock)
    pthread_mutex_lock(m.ptr)
    try {
        return block()
    } finally {
        pthread_mutex_unlock(m.ptr)
    }
}
