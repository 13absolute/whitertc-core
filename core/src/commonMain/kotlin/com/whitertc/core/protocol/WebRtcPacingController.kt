package com.whitertc.core.protocol

import kotlin.math.max
import kotlin.math.min
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.time.monotonicNanos

/**
 * Chromium 5ms Leaky-Bucket Bursty Pacer.
 * Calibrated against Google libwebrtc [modules/pacing/pacing_controller.cc].
 *
 * Implements:
 * 1. 5ms send burst interval (send_burst_interval_ = TimeDelta::Millis(5)).
 * 2. Leaky-bucket debt accounting (media_debt_).
 * 3. Upper bound on single burst size (kMaxBurstSize = 63,000 bytes) to prevent socket buffer drops.
 * 4. Maximum debt ceiling (kMaxDebtInTime = 500ms) to prevent infinite pacer stalls under queue buildup.
 * 5. Deterministic calculation of next send delay to generate realistic WebRTC micro-burst packet trains.
 */
class WebRtcPacingController(
    pacingRateBps: Long = DEFAULT_PACING_RATE_BPS,
    val sendBurstIntervalMs: Long = DEFAULT_BURST_INTERVAL_MS,
    val maxBurstSizeBytes: Long = MAX_BURST_SIZE_BYTES,
    val maxDebtTimeMs: Long = MAX_DEBT_TIME_MS
) {
    companion object {
        const val DEFAULT_BURST_INTERVAL_MS = 5L
        const val DEFAULT_BURST_INTERVAL_NS = 5_000_000L
        const val MAX_BURST_SIZE_BYTES = 63_000L // matches PacingController::kMaxBurstSize (63 KB)
        const val MAX_DEBT_TIME_MS = 500L // matches PacingController::kMaxDebtInTime (500 ms)
        const val DEFAULT_PACING_RATE_BPS = 25_000_000L // 25 Mbps
    }

    val sendBurstIntervalNs: Long = if (sendBurstIntervalMs == DEFAULT_BURST_INTERVAL_MS) {
        DEFAULT_BURST_INTERVAL_NS
    } else {
        sendBurstIntervalMs * 1_000_000L
    }

    private val lock = Any()

    var pacingRateBps: Long = pacingRateBps
        private set

    var mediaDebtBytes: Double = 0.0
        private set

    var lastProcessTimeNs: Long = 0L
        private set

    var lastSendTimeNs: Long = 0L
        private set

    fun setPacingRateBps(rateBps: Long): Unit = synchronized(lock) {
        pacingRateBps = rateBps.coerceAtLeast(100_000L)
    }

    /**
     * Drains accumulated media debt based on elapsed time [elapsedNs] at current pacing rate.
     */
    fun updateBudgetWithElapsedTime(elapsedNs: Long): Unit = synchronized(lock) {
        if (elapsedNs <= 0L) return
        val pacingRateBytesPerSec = pacingRateBps / 8.0
        val drainedBytes = (elapsedNs.toDouble() / 1_000_000_000.0) * pacingRateBytesPerSec
        mediaDebtBytes = max(0.0, mediaDebtBytes - drainedBytes)
    }

    /**
     * Records a sent packet of [packetSizeBytes], updating the leaky-bucket media debt
     * and clamping it to [maxDebtTimeMs] (kMaxDebtInTime).
     */
    fun onPacketSent(packetSizeBytes: Int, nowNs: Long = monotonicNanos()): Unit = synchronized(lock) {
        if (lastProcessTimeNs > 0L && nowNs > lastProcessTimeNs) {
            val elapsed = nowNs - lastProcessTimeNs
            updateBudgetWithElapsedTime(elapsed)
        }
        lastProcessTimeNs = nowNs
        lastSendTimeNs = nowNs

        val pacingRateBytesPerSec = pacingRateBps / 8.0
        val maxDebtBytes = (maxDebtTimeMs.toDouble() / 1000.0) * pacingRateBytesPerSec

        mediaDebtBytes = min(maxDebtBytes, mediaDebtBytes + packetSizeBytes)
    }

    /**
     * Determines whether the next packet of [packetSizeBytes] can be sent immediately as part
     * of the current 5ms burst allowance, or calculates the required inter-burst drain delay in nanoseconds.
     * Matches [PacingController::NextSendTime()].
     */
    fun getNextSendDelayNs(packetSizeBytes: Int, nowNs: Long = monotonicNanos()): Long = synchronized(lock) {
        if (lastProcessTimeNs > 0L && nowNs > lastProcessTimeNs) {
            val elapsed = nowNs - lastProcessTimeNs
            val pacingRateBytesPerSec = pacingRateBps / 8.0
            val drainedBytes = (elapsed.toDouble() / 1_000_000_000.0) * pacingRateBytesPerSec
            mediaDebtBytes = max(0.0, mediaDebtBytes - drainedBytes)
            lastProcessTimeNs = nowNs
        } else if (lastProcessTimeNs == 0L) {
            lastProcessTimeNs = nowNs
        }

        val pacingRateBytesPerSec = pacingRateBps / 8.0

        // Drain time required to clear current debt
        val drainTimeNs = ((mediaDebtBytes / pacingRateBytesPerSec) * 1_000_000_000.0).toLong()

        // Upper limit burst allowance to kMaxBurstSize / rate (matches pacing_controller.cc)
        val maxBurstNs = ((maxBurstSizeBytes.toDouble() / pacingRateBytesPerSec) * 1_000_000_000.0).toLong()
        val effectiveBurstIntervalNs = min(sendBurstIntervalNs, maxBurstNs)

        return if (drainTimeNs < effectiveBurstIntervalNs) {
            0L // Within 5ms burst allowance: send immediately
        } else {
            drainTimeNs // Burst budget exhausted: wait for debt to drain
        }
    }

    fun reset(): Unit = synchronized(lock) {
        mediaDebtBytes = 0.0
        lastProcessTimeNs = 0L
        lastSendTimeNs = 0L
    }
}
