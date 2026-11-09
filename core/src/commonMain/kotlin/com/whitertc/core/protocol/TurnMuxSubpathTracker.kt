package com.whitertc.core.protocol

import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.math.max
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.time.monotonicNanos

/**
 * Tracks receiver-side subpath metrics (One-Way Delay, packet counts, and monotonic sequence gaps)
 * across parallel TURN allocations to generate periodic closed-loop telemetry feedback.
 * Pure Kotlin Multiplatform implementation.
 */
@OptIn(ExperimentalAtomicApi::class)
class TurnMuxSubpathTracker(
    private val maxPaths: Int = 64
) {
    private class PathStats(val pathId: Int) {
        var expectedNextSeq: Long = 0L
        var lastOwdUs: Long = 0L
        var lastSeenNs: Long = 0L
        var windowStartNs: Long = 0L
        var windowTotalPkts: Int = 0
        var windowLostPkts: Int = 0
        var windowDeliveredBytes: Long = 0L

        var diagTotalPkts: Int = 0
        var diagLostPkts: Int = 0
        var diagOwdUsMax: Long = 0L
        var diagOwdUsSum: Long = 0L
        var totalCumulativeLostPkts: Int = 0
    }

    private val lock = Any()
    private val stats = Array(maxPaths) { PathStats(it) }
    private val lastFeedbackSentNs = AtomicLong(monotonicNanos())
    private val activeThresholdNsDiag = 15_000_000_000L // 15 seconds

    /**
     * Ingests a received packet header and byte length to update subpath metrics.
     */
    fun onPacketReceived(
        pathId: Int,
        pathSeqNum: Long,
        timestamp100us: Short,
        bytes: Int,
        nowNs: Long = monotonicNanos()
    ) {
        if (pathId !in 0 until maxPaths) return

        val recvTs = TurnMuxFrame.nowTimestamp100us(nowNs)
        val sampleOwdUs = TurnMuxFrame.timestampDiffUs(timestamp100us, recvTs).toLong()

        synchronized(lock) {
            val p = stats[pathId]
            p.lastSeenNs = nowNs
            p.lastOwdUs = sampleOwdUs
            p.windowTotalPkts++
            p.windowDeliveredBytes += bytes
            p.diagTotalPkts++
            p.diagOwdUsSum += sampleOwdUs
            if (sampleOwdUs > p.diagOwdUsMax) p.diagOwdUsMax = sampleOwdUs

            if (p.windowStartNs == 0L) {
                p.windowStartNs = nowNs
            }

            if (p.expectedNextSeq == 0L) {
                p.expectedNextSeq = pathSeqNum + 1L
            } else if (pathSeqNum == p.expectedNextSeq) {
                p.expectedNextSeq++
            } else if (pathSeqNum > p.expectedNextSeq) {
                val lost = (pathSeqNum - p.expectedNextSeq).toInt()
                p.windowLostPkts += lost
                p.diagLostPkts += lost
                p.totalCumulativeLostPkts += lost
                p.expectedNextSeq = pathSeqNum + 1L
            } else {
                p.windowLostPkts = max(0, p.windowLostPkts - 1)
                p.totalCumulativeLostPkts = max(0, p.totalCumulativeLostPkts - 1)
            }
        }
    }

    /**
     * Returns total cumulative lost packets for the specified path index.
     */
    fun getLostPackets(pathId: Int): Int {
        if (pathId !in 0 until maxPaths) return 0
        return synchronized(lock) { stats[pathId].totalCumulativeLostPkts }
    }

    /**
     * Checks if it is time to generate a feedback frame.
     */
    fun isFeedbackDue(intervalNs: Long = 30_000_000L, nowNs: Long = monotonicNanos()): Boolean {
        return nowNs - lastFeedbackSentNs.load() >= intervalNs
    }

    /**
     * Generates a snapshot of telemetry reports for all active subpaths and resets window accumulators.
     */
    fun generateFeedbackReports(nowNs: Long = monotonicNanos()): List<PathTelemetryReport> {
        lastFeedbackSentNs.store(nowNs)
        val reports = mutableListOf<PathTelemetryReport>()
        val activeThresholdNs = 15_000_000_000L // 15 seconds

        synchronized(lock) {
            for (p in stats) {
                if (p.lastSeenNs == 0L || (nowNs - p.lastSeenNs) > activeThresholdNs) continue

                val elapsedSec = max(1_000_000L, nowNs - p.windowStartNs) / 1_000_000_000.0
                val deliveredBps = p.windowDeliveredBytes / elapsedSec

                reports.add(
                    PathTelemetryReport(
                        pathId = p.pathId,
                        sampleOwdUs = p.lastOwdUs,
                        deliveredBps = deliveredBps,
                        lostPkts = p.windowLostPkts,
                        totalPkts = p.windowTotalPkts
                    )
                )

                p.windowStartNs = nowNs
                p.windowTotalPkts = 0
                p.windowLostPkts = 0
                p.windowDeliveredBytes = 0L
            }
        }

        return reports
    }

    /**
     * Non-destructive diagnostic snapshot: one compact fragment per active path with
     * pkts/lost/avg-owd/max-owd accumulated since the previous snapshot, then resets
     * the diag accumulators. TELEM_FEEDBACK windows are untouched.
     */
    fun snapshotDiag(nowNs: Long = monotonicNanos()): String {
        val sb = StringBuilder(256)
        synchronized(lock) {
            for (p in stats) {
                if (p.lastSeenNs == 0L || (nowNs - p.lastSeenNs) > activeThresholdNsDiag) continue
                val total = p.diagTotalPkts
                if (total > 0) {
                    val avgOwdUs = p.diagOwdUsSum / total
                    sb.append("|p").append(p.pathId)
                        .append(':').append(p.diagLostPkts).append('/').append(total)
                        .append(" owd=").append(avgOwdUs / 1000).append('/')
                        .append(p.diagOwdUsMax / 1000).append("ms")
                }
                p.diagTotalPkts = 0
                p.diagLostPkts = 0
                p.diagOwdUsMax = 0L
                p.diagOwdUsSum = 0L
            }
        }
        return if (sb.isEmpty()) "|no-active-paths" else sb.toString()
    }

    /**
     * Resets tracking state for all channels.
     */
    fun reset() {
        synchronized(lock) {
            for (p in stats) {
                p.expectedNextSeq = 0L
                p.lastOwdUs = 0L
                p.lastSeenNs = 0L
                p.windowStartNs = 0L
                p.windowTotalPkts = 0
                p.windowLostPkts = 0
                p.windowDeliveredBytes = 0L
                p.diagTotalPkts = 0
                p.diagLostPkts = 0
                p.diagOwdUsMax = 0L
                p.diagOwdUsSum = 0L
                p.totalCumulativeLostPkts = 0
            }
        }
    }
}
