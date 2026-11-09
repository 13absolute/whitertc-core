package com.whitertc.core.reliability

import kotlin.time.Clock

/**
 * Real-time packet loss monitor with Exponential Moving Average (EMA)
 * and hysteresis switching for TAROT adaptive FEC controller.
 * Pure Kotlin Multiplatform implementation.
 */
class TarotLossMonitor(
    private val evaluationIntervalMs: Long = 500L,
    private val emaAlpha: Double = 0.3,
    private val deescalationGracePeriods: Int = 2
) {
    private var lastEvalTimeMs: Long = nowEpochMs()
    private var minSeqInInterval: Long = Long.MAX_VALUE
    private var maxSeqInInterval: Long = Long.MIN_VALUE
    private var receivedCountInInterval: Long = 0L

    var smoothedLossRatio: Double = 0.0
        private set

    var currentMode: TarotFecMode = TarotFecMode.DISABLED
        private set

    private var lowLossConsecutiveCount: Int = 0
    var totalPacketsReceived: Long = 0L
        private set
    var totalPacketsRecovered: Long = 0L
        private set

    companion object {
        fun nowEpochMs(): Long = Clock.System.now().toEpochMilliseconds()
    }

    /**
     * Records arrival of a packet with sequence number [seq].
     * Returns true if an evaluation window completed and the mode was updated.
     */
    fun onPacketReceived(seq: Long, nowMs: Long = nowEpochMs()): Boolean {
        totalPacketsReceived++
        receivedCountInInterval++

        if (seq < minSeqInInterval) minSeqInInterval = seq
        if (seq > maxSeqInInterval) maxSeqInInterval = seq

        val elapsed = nowMs - lastEvalTimeMs
        if (elapsed >= evaluationIntervalMs) {
            return evaluateWindow(nowMs)
        }
        return false
    }

    /**
     * Records a packet recovered via FEC XOR decoding.
     */
    fun recordPacketRecovered() {
        totalPacketsRecovered++
    }

    /**
     * Resets loss monitor statistics upon session resynchronization.
     */
    fun reset(nowMs: Long = nowEpochMs()) {
        lastEvalTimeMs = nowMs
        minSeqInInterval = Long.MAX_VALUE
        maxSeqInInterval = Long.MIN_VALUE
        receivedCountInInterval = 0L
        smoothedLossRatio = 0.0
        currentMode = TarotFecMode.DISABLED
        lowLossConsecutiveCount = 0
    }

    /**
     * Forces evaluation with a specific measured raw loss ratio (useful for tests or RTCP feedback).
     */
    fun injectLossMeasurement(rawLoss: Double, nowMs: Long = nowEpochMs()): Boolean {
        updateSmoothedLoss(rawLoss.coerceIn(0.0, 1.0))
        lastEvalTimeMs = nowMs
        return updateMode()
    }

    private fun evaluateWindow(nowMs: Long): Boolean {
        val expected = if (maxSeqInInterval >= minSeqInInterval) {
            (maxSeqInInterval - minSeqInInterval + 1L)
        } else {
            0L
        }

        val rawLoss = if (expected > receivedCountInInterval && expected > 0) {
            (expected - receivedCountInInterval).toDouble() / expected.toDouble()
        } else {
            0.0
        }

        updateSmoothedLoss(rawLoss)

        // Reset interval metrics
        lastEvalTimeMs = nowMs
        minSeqInInterval = Long.MAX_VALUE
        maxSeqInInterval = Long.MIN_VALUE
        receivedCountInInterval = 0L

        return updateMode()
    }

    private fun updateSmoothedLoss(rawLoss: Double) {
        smoothedLossRatio = if (smoothedLossRatio == 0.0 && totalPacketsReceived <= 100) {
            rawLoss
        } else {
            emaAlpha * rawLoss + (1.0 - emaAlpha) * smoothedLossRatio
        }
    }

    private fun updateMode(): Boolean {
        val targetMode = TarotFecMode.selectForLoss(smoothedLossRatio)
        val oldMode = currentMode

        if (targetMode.ordinal > currentMode.ordinal) {
            // Fast escalate on loss spikes to prevent TCP RTO
            currentMode = targetMode
            lowLossConsecutiveCount = 0
            return currentMode != oldMode
        } else if (targetMode.ordinal < currentMode.ordinal) {
            // Slow de-escalate with hysteresis
            lowLossConsecutiveCount++
            if (lowLossConsecutiveCount >= deescalationGracePeriods) {
                currentMode = targetMode
                lowLossConsecutiveCount = 0
                return currentMode != oldMode
            }
        } else {
            lowLossConsecutiveCount = 0
        }

        return false
    }
}
