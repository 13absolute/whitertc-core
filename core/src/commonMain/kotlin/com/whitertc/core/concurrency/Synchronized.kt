package com.whitertc.core.concurrency

/**
 * Cross-platform re-entrant synchronization primitive for Pure Kotlin Multiplatform.
 */
expect inline fun <R> synchronized(lock: Any, block: () -> R): R
