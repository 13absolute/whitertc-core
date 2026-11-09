package com.whitertc.core.reliability

import com.whitertc.core.concurrency.synchronized

/**
 * Thread-safe state holder for KMP state machine transitions.
 */
class AtomicState<T>(initial: T) {
    private val lock = Any()
    private var value: T = initial

    fun get(): T = synchronized(lock) { value }

    fun set(v: T) {
        synchronized(lock) { value = v }
    }

    fun compareAndSet(expected: T, update: T): Boolean = synchronized(lock) {
        if (value == expected) {
            value = update
            true
        } else {
            false
        }
    }
}
