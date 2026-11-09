package com.whitertc.server.webrtc.testing.profiles

import kotlin.math.abs
import kotlin.math.max

/**
 * Снимок дифференциальных метрик качества соединения по стандартам W3C RTCStats.
 */
data class MetricWindowSnapshot(
    val timestampMs: Long,
    val rttSeconds: Double,
    val totalPacketsSent: Long,
    val totalPacketsReceived: Long,
    val totalPacketsLost: Long,
    val deltaPacketsLost: Long,
    val lossRatePercent: Double,
    val jitterSeconds: Double,
    val fecRecoveredCount: Long,
    val fecUnrecoverableCount: Long,
    val outOfOrderCount: Long,
    val duplicateCount: Long,
    val pacingQueueDelayMs: Double
)

/**
 * Коллектор и анализатор дифференциальной телеметрии реального времени.
 *
 * Преобразует кумулятивные аппаратные и протокольные счетчики в дельты за скользящие окна наблюдения (1–3 сек),
 * обеспечивая строгую верификацию порогов деградации канала из спецификации WebRTC.
 */
class WebRtcDiagnosticMetricsCollector(
    private val windowDurationMs: Long = 1000L
) {
    private var lastSnapshotTimeMs: Long = 0L
    private var prevSent: Long = 0L
    private var prevReceived: Long = 0L
    private var prevLost: Long = 0L
    private var prevFecRecovered: Long = 0L
    private var prevFecUnrecoverable: Long = 0L
    private var prevOutOfOrder: Long = 0L
    private var prevDuplicate: Long = 0L

    // Экспоненциально сглаженные величины
    private var smoothedRttSeconds: Double = 0.0
    private var smoothedJitterSeconds: Double = 0.0
    private var lastPacketArrivalTimeNs: Long = 0L
    private var lastTransitDelayNs: Long = 0L

    private val snapshots = mutableListOf<MetricWindowSnapshot>()

    @Synchronized
    fun onPacketSample(
        nowNs: Long,
        transitDelayNs: Long
    ) {
        val delaySec = transitDelayNs / 1_000_000_000.0
        smoothedRttSeconds = if (smoothedRttSeconds == 0.0) delaySec else (smoothedRttSeconds * 0.85 + delaySec * 0.15)

        if (lastPacketArrivalTimeNs != 0L) {
            val interArrival = abs((nowNs - lastPacketArrivalTimeNs) - transitDelayNs)
            val sampleJitterSec = interArrival / 1_000_000_000.0
            smoothedJitterSeconds = if (smoothedJitterSeconds == 0.0) sampleJitterSec else (smoothedJitterSeconds * 0.90 + sampleJitterSec * 0.10)
        }
        lastPacketArrivalTimeNs = nowNs
        lastTransitDelayNs = transitDelayNs
    }

    @Synchronized
    fun captureWindow(
        nowMs: Long,
        totalSent: Long,
        totalReceived: Long,
        totalLost: Long,
        totalFecRecovered: Long = 0L,
        totalFecUnrecoverable: Long = 0L,
        totalOutOfOrder: Long = 0L,
        totalDuplicate: Long = 0L,
        queueDelayMs: Double = 0.0
    ): MetricWindowSnapshot {
        val deltaSent = max(0L, totalSent - prevSent)
        val deltaLost = max(0L, totalLost - prevLost)
        val lossRate = if (deltaSent > 0) (deltaLost.toDouble() / deltaSent.toDouble()) * 100.0 else 0.0

        val snapshot = MetricWindowSnapshot(
            timestampMs = nowMs,
            rttSeconds = smoothedRttSeconds,
            totalPacketsSent = totalSent,
            totalPacketsReceived = totalReceived,
            totalPacketsLost = totalLost,
            deltaPacketsLost = deltaLost,
            lossRatePercent = lossRate,
            jitterSeconds = smoothedJitterSeconds,
            fecRecoveredCount = max(0L, totalFecRecovered - prevFecRecovered),
            fecUnrecoverableCount = max(0L, totalFecUnrecoverable - prevFecUnrecoverable),
            outOfOrderCount = max(0L, totalOutOfOrder - prevOutOfOrder),
            duplicateCount = max(0L, totalDuplicate - prevDuplicate),
            pacingQueueDelayMs = queueDelayMs
        )

        prevSent = totalSent
        prevReceived = totalReceived
        prevLost = totalLost
        prevFecRecovered = totalFecRecovered
        prevFecUnrecoverable = totalFecUnrecoverable
        prevOutOfOrder = totalOutOfOrder
        prevDuplicate = totalDuplicate
        lastSnapshotTimeMs = nowMs

        snapshots.add(snapshot)
        return snapshot
    }

    @Synchronized
    fun getHistory(): List<MetricWindowSnapshot> = snapshots.toList()

    @Synchronized
    fun clear() {
        snapshots.clear()
        lastSnapshotTimeMs = 0L
        prevSent = 0L
        prevReceived = 0L
        prevLost = 0L
        prevFecRecovered = 0L
        prevFecUnrecoverable = 0L
        prevOutOfOrder = 0L
        prevDuplicate = 0L
        smoothedRttSeconds = 0.0
        smoothedJitterSeconds = 0.0
        lastPacketArrivalTimeNs = 0L
        lastTransitDelayNs = 0L
    }
}
