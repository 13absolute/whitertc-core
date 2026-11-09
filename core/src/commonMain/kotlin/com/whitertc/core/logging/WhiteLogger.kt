package com.whitertc.core.logging

import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

enum class LogLevel {
    VERBOSE,
    DEBUG,
    INFO,
    WARN,
    ERROR
}

fun interface LogSink {
    fun log(level: LogLevel, tag: String, message: String, throwable: Throwable?)
}

class ConsoleLogSink(private val minLevel: LogLevel = LogLevel.DEBUG) : LogSink {
    override fun log(level: LogLevel, tag: String, message: String, throwable: Throwable?) {
        if (level.ordinal < minLevel.ordinal) return
        val prefix = when (level) {
            LogLevel.VERBOSE -> "[V]"
            LogLevel.DEBUG -> "[D]"
            LogLevel.INFO -> "[I]"
            LogLevel.WARN -> "[W]"
            LogLevel.ERROR -> "[E]"
        }
        val line = "$prefix [$tag] $message"
        if (level >= LogLevel.WARN && throwable != null) {
            println(line)
            println(throwable.stackTraceToString())
        } else {
            println(line)
        }
    }
}

/**
 * High-performance, zero-overhead multiplatform logger for WhiteRTC.
 * In release mode with [isDebugEnabled] = false, all verbose and debug calls return immediately
 * without performing string formatting or allocations.
 */
@OptIn(ExperimentalAtomicApi::class)
object WhiteLogger {

    private val _isDebugEnabled = AtomicBoolean(false)
    private val _sinks = AtomicReference<List<LogSink>>(emptyList())

    var isDebugEnabled: Boolean
        get() = _isDebugEnabled.load()
        set(value) = _isDebugEnabled.store(value)

    fun addSink(sink: LogSink) {
        while (true) {
            val current = _sinks.load()
            if (current.contains(sink)) return
            val updated = current + sink
            if (_sinks.compareAndSet(current, updated)) return
        }
    }

    fun removeSink(sink: LogSink) {
        while (true) {
            val current = _sinks.load()
            if (!current.contains(sink)) return
            val updated = current - sink
            if (_sinks.compareAndSet(current, updated)) return
        }
    }

    fun clearSinks() {
        _sinks.store(emptyList())
    }

    @PublishedApi
    internal fun shouldLog(level: LogLevel): Boolean {
        val sinks = _sinks.load()
        if (sinks.isEmpty()) return false
        if (level == LogLevel.DEBUG || level == LogLevel.VERBOSE) {
            return _isDebugEnabled.load()
        }
        return true
    }

    fun log(level: LogLevel, tag: String, message: String, throwable: Throwable? = null) {
        val sinks = _sinks.load()
        if (sinks.isEmpty()) return
        if ((level == LogLevel.DEBUG || level == LogLevel.VERBOSE) && !_isDebugEnabled.load()) return

        for (i in sinks.indices) {
            try {
                sinks[i].log(level, tag, message, throwable)
            } catch (_: Throwable) {
                // Sinks must never crash the calling thread
            }
        }
    }

    inline fun v(tag: String, crossinline msg: () -> String) {
        if (shouldLog(LogLevel.VERBOSE)) {
            log(LogLevel.VERBOSE, tag, msg())
        }
    }

    fun v(tag: String, msg: String) {
        if (shouldLog(LogLevel.VERBOSE)) {
            log(LogLevel.VERBOSE, tag, msg)
        }
    }

    inline fun d(tag: String, crossinline msg: () -> String) {
        if (shouldLog(LogLevel.DEBUG)) {
            log(LogLevel.DEBUG, tag, msg())
        }
    }

    fun d(tag: String, msg: String) {
        if (shouldLog(LogLevel.DEBUG)) {
            log(LogLevel.DEBUG, tag, msg)
        }
    }

    inline fun i(tag: String, crossinline msg: () -> String) {
        if (shouldLog(LogLevel.INFO)) {
            log(LogLevel.INFO, tag, msg())
        }
    }

    fun i(tag: String, msg: String) {
        if (shouldLog(LogLevel.INFO)) {
            log(LogLevel.INFO, tag, msg)
        }
    }

    inline fun w(tag: String, tr: Throwable? = null, crossinline msg: () -> String) {
        if (shouldLog(LogLevel.WARN)) {
            log(LogLevel.WARN, tag, msg(), tr)
        }
    }

    fun w(tag: String, msg: String, tr: Throwable? = null) {
        if (shouldLog(LogLevel.WARN)) {
            log(LogLevel.WARN, tag, msg, tr)
        }
    }

    inline fun e(tag: String, tr: Throwable? = null, crossinline msg: () -> String) {
        if (shouldLog(LogLevel.ERROR)) {
            log(LogLevel.ERROR, tag, msg(), tr)
        }
    }

    fun e(tag: String, msg: String, tr: Throwable? = null) {
        if (shouldLog(LogLevel.ERROR)) {
            log(LogLevel.ERROR, tag, msg, tr)
        }
    }
}
