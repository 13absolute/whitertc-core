package com.whitertc.core.reliability

import kotlin.concurrent.Volatile
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlin.math.round
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.logging.WhiteLogger
import com.whitertc.core.protocol.MediaTrackProfile
import com.whitertc.core.protocol.MimicCodecMode
import com.whitertc.core.protocol.NetworkFlowHash
import com.whitertc.core.protocol.WebRtcPacingController
import com.whitertc.core.time.monotonicNanos
import com.whitertc.core.time.parkNanos

/**
 * Expected Arrival Time (EAT) Multipath Scheduler with Adaptive Policer Pacing.
 *
 * Implements the core scheduling, telemetry feedback loop, and flowcut/flowburst logic
 * specified in ARCHITECTURE_TURN_MUX.md for aggregating rate-limited WebRTC TURN channels.
 * Pure Kotlin Multiplatform implementation operating on [BufferView].
 */
class TurnMuxEatScheduler(
    initialChannelCount: Int = 9
) {
    companion object {
        const val DEFAULT_POLICER_RATE_BPS = 247_000.0 // 247 KB/s (1.976 Mbps peak per TURN channel)
        const val MIN_POLICER_RATE_BPS = 200_000.0 // 200 KB/s floor (14.4 Mbps aggregate floor across 9 channels)
        const val MAX_POLICER_BURST_BYTES = 10_500.0 // 10.5 KB hardware policer bucket capacity
        const val DIRECT_POLICER_RATE_BPS = 31_250_000.0 // 250.0 Mbps peak per direct subflow (2 Gbps aggregate on 8 channels)
        const val MIN_DIRECT_RATE_BPS = 250_000.0 // 2.0 Mbps floor per direct subflow
        const val MIN_DIRECT_AGGREGATE_RATE_BPS = 1_500_000.0 // 12.0 Mbps aggregate floor so jitter cannot strangle link to 4 Mbps
        const val DIRECT_AGGREGATE_PROBE_STEP_BPS = 375_000.0 // +3.0 Mbps additive probe per 100ms clean interval
        const val DIRECT_BURST_BYTES = 32_768.0 // 32 KB max single UDP burst to prevent ISP/Wi-Fi queue overflows
        const val DIRECT_QUEUE_DELAY_THRESH_US = 60_000L // 60 ms standing-queue threshold above Wi-Fi/LTE jitter
        const val DIRECT_LOSS_BACKOFF = 0.88
        const val DIRECT_QUEUE_BACKOFF = 0.94
        const val DIRECT_PATH_SWITCH_OWD_DELTA_US = 80_000.0 // 80 ms OWD skew triggers migration to healthier port
        const val DIRECT_PATH_SWITCH_LOSS_EWMA = 0.10 // 10% sustained EWMA loss triggers flow migration off degraded port
        const val DEFAULT_SAFETY_GAMMA = 0.90
        const val SAFETY_GAMMA_FLOOR = 0.80
        const val SAFETY_GAMMA_CEILING = 0.92
        const val SAFETY_GAMMA_STEP_UP = 0.005
        const val POLICER_LOSS_BACKOFF = 0.90
        const val QUEUE_DELAY_THRESH_US = 10_000L // 10 ms radio deadband threshold to filter out LTE HARQ jitter
        const val TURN_WIRE_OVERHEAD = 84 // 4B ChannelData + 31B VP8 SRTP + 12B Noise + 12B TurnMux + 16B Poly1305 + 9B margin = 84B
        const val FLOWLET_BURST_BYTES = 8_960 // 8.96 KB (8 packets x 1120B) flowlet quantum matching 84.2% CBS capacity
        const val DIRECT_FLOWLET_BURST_BYTES = 32_768 // 32 KB flowlet quantum (~29 packets of 1120B) for multipath striping in Direct WebRTC
        const val FLOWLET_IDLE_GAP_NS = 10_000_000L // 10 ms inter-packet gap defines a new flowlet burst boundary
        const val TOKEN_CUSHION_BYTES = 350.0 // flowlet stays pinned only while tokens cover pktLen + cushion
        const val FLOW_TABLE_MAX = 1024
        const val FLOW_IDLE_TTL_NS = 30_000_000_000L // 30 seconds
        const val SMALL_UDP_MAX_LEN = 800 // Covers game tick-packets (CS2, Unreal Engine, Unity, VoIP, DNS)
        const val SMALL_UDP_STICKY_NS = 1_000_000_000L // 1 second
        const val MIN_OWD_WINDOW_NS = 10_000_000_000L // 10 seconds to reset baseline min OWD

        const val RADIO_WARMUP_FLOOR_BPS = 500_000.0 // 4.0 Mbps initial cellular grant floor (Bytes/s)
        const val RADIO_WARMUP_DURATION_NS = 25_000_000L // 25 ms LTE/5G BSR->DCI grant acquisition ramp
        const val RADIO_IDLE_RESET_NS = 50_000_000L // 50 ms idle resets radio grant warmup state
        const val AUDIO_CADENCE_MIN_NS = 18_000_000L // 18 ms minimum spacing (50 fps target with jitter tolerance)
        const val BULK_FLOW_THRESHOLD_BYTES = 131_072L // 128 KB
        const val CLUSTER_A_INDEX = 0
        const val CLUSTER_B_INDEX = 1
        const val CLUSTER_DIVERGENCE_THRESHOLD_US = 20_000.0 // 20 ms OWD divergence threshold for dynamic clustering
        const val CLUSTER_REBALANCE_INTERVAL_NS = 1_000_000_000L // 1.0 second rebalance period
        const val INTRA_CLUSTER_JITTER_NS = 3_000_000L // 3 ms max jitter within cluster
    }

    class RelayPathState(
        val pathId: Int,
        var active: Boolean = true,
        var clusterId: Int = CLUSTER_A_INDEX,
        var policerRateBps: Double = DEFAULT_POLICER_RATE_BPS,
        var safetyGamma: Double = DEFAULT_SAFETY_GAMMA,
        var tokensBytes: Double = MAX_POLICER_BURST_BYTES, // Initial burst capacity (10.5 KB as in CSQTT)
        var lastTokenUpdateNs: Long = 0L,
        var lastAudioDispatchNs: Long = 0L,
        var minOwdUs: Long = 50_000L,
        var minOwdWindowStartNs: Long = 0L,
        var smoothedOwdUs: Double = 50_000.0,
        var owdVarUs: Double = 1_000.0,
        var localPacingQueueBytes: Int = 0,
        var nextPathSeq: Long = 1L,
        var lossRateEwma: Double = 0.0,
        var nextEdtNs: Long = 0L,
        var lastDeliveredBps: Double = 0.0,
        var lastFeedbackNs: Long = 0L,
        // DIAG accumulators (Phase 0). Written under pathLock, read via snapshotDiag().
        var caseAEvents: Int = 0,   // policer tail-drop backoff events
        var caseBEvents: Int = 0,   // standing-queue (bufferbloat) events
        var caseCEvents: Int = 0,   // clean-delivery recover events
        var deficitFloorHits: Int = 0, // emissions that clamped tokens at -4500
        var diagSends: Int = 0
    )

    data class FlowEntry(
        val flowHash: Int,
        var assignedPathId: Int,
        var lastPktTimeNs: Long,
        var windowStartNs: Long,
        var windowBytes: Long,
        var isSprayedBurst: Boolean = false,
        var burstLeft: Int = FLOWLET_BURST_BYTES,
        var stickyUntilNs: Long = 0L,
        var nextFlowSeq: Long = 1L,
        var assignedCluster: Int = -1,
        var totalFlowBytes: Long = 0L,
        var isBulkFlow: Boolean = false,
        var lastClusterBSendNs: Long = 0L
    )

    data class ScheduleDecision(
        val pathId: Int,
        val pathSeq: Long,
        val tseq: Long,
        val isSprayed: Boolean,
        val flowHash: Int = 0,
        val scheduledEdtNs: Long = 0L
    )

    private val pathLock = Any()
    private val flowLock = Any()
    private var paths: Array<RelayPathState> = Array(initialChannelCount.coerceIn(1, 32)) { id ->
        val half = initialChannelCount / 2
        val initialCluster = if (id < half) CLUSTER_A_INDEX else CLUSTER_B_INDEX
        RelayPathState(pathId = id, clusterId = initialCluster)
    }

    // DIAG counters (Phase 0). Written under pathLock.
    private var flowletPinnedSends = 0   // packet stayed on the assigned flowlet channel
    private var flowletReswitchSends = 0 // packet re-routed (burst boundary / token spill / idle gap)

    // Tier-2 Cellular Radio Grant Warmup state
    private var lastRadioTxNs: Long = 0L
    private var burstStartNs: Long = 0L

    private val flowTable = HashMap<Int, FlowEntry>()
    private var evictCounter = 0
    private var eatCursor = 0
    private val clusterCursors = IntArray(2)
    private var lastClusterRebalanceNs: Long = 0L

    @Volatile
    var currentProfile: TransportProfileConfig = TransportProfileResolver.ConstrainedRelayProfile
        private set

    @Volatile
    var mimicCodecMode: MimicCodecMode = MimicCodecMode.MIXED

    private var directAggregateRateBps: Double = DIRECT_POLICER_RATE_BPS * initialChannelCount.coerceIn(1, 32)
    private var lastDirectCongestionAdjustNs: Long = 0L
    private var lastDirectProbeUpNs: Long = 0L

    val isDirectWebRtc: Boolean
        get() = currentProfile.tier == TransportTier.TIER_DIRECT

    private fun isAudioPath(pathId: Int): Boolean =
        !mimicCodecMode.resolveForPort(pathId).isVideoVp8

    private fun isAudioCadenceLimited(path: RelayPathState, nowNs: Long): Boolean =
        isDirectWebRtc &&
            mimicCodecMode == MimicCodecMode.MIXED &&
            isAudioPath(path.pathId) &&
            (nowNs - path.lastAudioDispatchNs) < AUDIO_CADENCE_MIN_NS

    val directPacer = WebRtcPacingController(
        pacingRateBps = (DIRECT_POLICER_RATE_BPS * 8.0 * initialChannelCount.coerceIn(1, 32)).toLong(),
        sendBurstIntervalMs = WebRtcPacingController.DEFAULT_BURST_INTERVAL_MS,
        maxBurstSizeBytes = DIRECT_BURST_BYTES.toLong()
    )

    val channelCount: Int
        get() = synchronized(pathLock) { paths.size }

    /**
     * Applies a declarative [TransportProfileConfig] to all multiplexed relay paths.
     */
    fun applyProfile(profile: TransportProfileConfig) {
        synchronized(pathLock) {
            currentProfile = profile
            directPacer.reset()
            for (p in paths) {
                p.policerRateBps = profile.channelRateBps
                p.tokensBytes = max(p.tokensBytes, profile.bucketCapacityBytes)
                p.safetyGamma = profile.safetyGamma
            }
            rebalanceClustersLocked(monotonicNanos())
            lastDirectCongestionAdjustNs = 0L
            lastDirectProbeUpNs = 0L
            if (isDirectWebRtc) {
                directAggregateRateBps = paths.filter { it.active }.sumOf { it.policerRateBps }.coerceAtLeast(MIN_DIRECT_AGGREGATE_RATE_BPS)
                directPacer.setPacingRateBps((directAggregateRateBps * 8.0).toLong())
            }
        }
    }

    /**
     * Dynamically partitions active relay channels into latency clusters based on live OWD telemetry.
     * When profile disables clusters or latency divergence < 20ms, maintains a unified cluster.
     */
    fun rebalanceClusters(nowNs: Long = monotonicNanos()) {
        synchronized(pathLock) {
            rebalanceClustersLocked(nowNs)
        }
    }

    private fun rebalanceClustersLocked(nowNs: Long) {
        val count = paths.size
        if (!currentProfile.useClusters || count < 16) {
            for (p in paths) {
                p.clusterId = CLUSTER_A_INDEX
            }
            lastClusterRebalanceNs = nowNs
            return
        }

        val activePaths = paths.filter { it.active }
        if (activePaths.size < 4) {
            for (p in paths) {
                p.clusterId = CLUSTER_A_INDEX
            }
            lastClusterRebalanceNs = nowNs
            return
        }

        var minOwd = Double.POSITIVE_INFINITY
        var maxOwd = Double.NEGATIVE_INFINITY
        for (p in activePaths) {
            val owd = p.smoothedOwdUs
            if (owd < minOwd) minOwd = owd
            if (owd > maxOwd) maxOwd = owd
        }

        val divergenceUs = maxOwd - minOwd
        val half = count / 2
        if (divergenceUs >= CLUSTER_DIVERGENCE_THRESHOLD_US) {
            // Latency divergence >= 20ms (e.g. VK SPb vs Moscow or dual-WAN):
            // Split paths dynamically by median latency into Fast (Cluster A) and Slow (Cluster B)
            val splitOwd = (minOwd + maxOwd) / 2.0
            for (p in paths) {
                p.clusterId = if (p.smoothedOwdUs < splitOwd) CLUSTER_A_INDEX else CLUSTER_B_INDEX
            }
        } else {
            // When profile explicitly enables clustering for large topology (count >= 16)
            // and latencies are uniform/unmeasured, partition by symmetric halves
            for (p in paths) {
                p.clusterId = if (p.pathId < half) CLUSTER_A_INDEX else CLUSTER_B_INDEX
            }
        }
        lastClusterRebalanceNs = nowNs
    }

    /**
     * Toggles between rate-limited relay mode and Direct WebRTC mode (unthrottled / high-capacity).
     */
    fun setDirectWebRtcMode(enabled: Boolean) {
        val tier = if (enabled) TransportTier.TIER_DIRECT else TransportTier.TIER_CONSTRAINED
        applyProfile(TransportProfileResolver.resolve(tier))
    }

    /**
     * Resizes active channel allocations atomically.
     */
    fun updateChannelCount(newCount: Int) {
        val target = newCount.coerceIn(1, 64)
        var changed = false
        synchronized(pathLock) {
            if (paths.size != target) {
                val oldPaths = paths.associateBy { it.pathId }
                val sample = oldPaths.values.firstOrNull()
                val currentRate = sample?.policerRateBps ?: currentProfile.channelRateBps
                val currentBurst = sample?.let { min(it.tokensBytes, currentProfile.bucketCapacityBytes) } ?: currentProfile.bucketCapacityBytes
                val currentGamma = sample?.safetyGamma ?: currentProfile.safetyGamma
                paths = Array(target) { id ->
                    oldPaths[id] ?: RelayPathState(
                        pathId = id,
                        policerRateBps = currentRate,
                        tokensBytes = currentBurst,
                        safetyGamma = currentGamma
                    )
                }
                eatCursor = 0
                clusterCursors[0] = 0
                clusterCursors[1] = 0
                rebalanceClustersLocked(monotonicNanos())
                changed = true
                if (isDirectWebRtc) {
                    val activeCount = paths.count { it.active }.coerceAtLeast(1)
                    val maxAggregate = currentProfile.rateCeilingBps * activeCount
                    directAggregateRateBps = if (lastDirectCongestionAdjustNs == 0L) {
                        maxAggregate
                    } else {
                        directAggregateRateBps.coerceIn(MIN_DIRECT_AGGREGATE_RATE_BPS, maxAggregate)
                    }
                    directPacer.setPacingRateBps((directAggregateRateBps * 8.0).toLong())
                }
            }
        }
        if (changed) {
            synchronized(flowLock) {
                flowTable.clear()
            }
        }
    }

    /**
     * Sets the operational status of a specific channel.
     */
    fun setPathActive(pathId: Int, active: Boolean) {
        synchronized(pathLock) {
            if (pathId in paths.indices) {
                paths[pathId].active = active
                if (isDirectWebRtc) {
                    val activeCount = paths.count { it.active }.coerceAtLeast(1)
                    val maxAggregate = currentProfile.rateCeilingBps * activeCount
                    directAggregateRateBps = directAggregateRateBps.coerceIn(MIN_DIRECT_AGGREGATE_RATE_BPS, maxAggregate)
                    directPacer.setPacingRateBps((directAggregateRateBps * 8.0).toLong())
                }
            }
        }
    }

    /**
     * Refills token budget for [path] based on elapsed wall time and effective rate.
     */
    private fun refillTokens(path: RelayPathState, nowNs: Long) {
        if (path.lastTokenUpdateNs == 0L) {
            path.lastTokenUpdateNs = nowNs
            return
        }
        val elapsedSec = max(0L, nowNs - path.lastTokenUpdateNs) / 1_000_000_000.0
        if (elapsedSec > 0.0) {
            path.lastTokenUpdateNs = nowNs
            val effectiveRateBps = path.safetyGamma * path.policerRateBps
            val burstCap = currentProfile.bucketCapacityBytes
            path.tokensBytes = min(burstCap, path.tokensBytes + elapsedSec * effectiveRateBps)
        }
    }

    /**
     * Ingests sub-path telemetry feedback to dynamically tune policer rate and detect tail-drops.
     */
    fun onTelemetryFeedback(
        pathId: Int,
        sampleOwdUs: Long,
        deliveredBps: Double,
        lostPkts: Int,
        totalPkts: Int,
        nowNs: Long = monotonicNanos()
    ) {
        if (totalPkts <= 0 && !isDirectWebRtc) {
            // Relay tests may pass 0-packet synthetic samples; handled below
        } else if (totalPkts <= 0 && isDirectWebRtc) {
            // Ignore empty/stale windows where no new packets arrived (prevents frozen lastOwdUs false backoffs)
            return
        }
        synchronized(pathLock) {
            if (pathId !in paths.indices) return
            val path = paths[pathId]
            refillTokens(path, nowNs)

            // Reset 10-second min OWD window to accommodate crystal oscillator drift
            if (path.minOwdWindowStartNs == 0L || nowNs - path.minOwdWindowStartNs > MIN_OWD_WINDOW_NS) {
                path.minOwdWindowStartNs = nowNs
                path.minOwdUs = sampleOwdUs
            } else if (sampleOwdUs < path.minOwdUs) {
                path.minOwdUs = sampleOwdUs
            }

            val owdGradientUs = sampleOwdUs - path.minOwdUs
            path.owdVarUs = 0.875 * path.owdVarUs + 0.125 * abs(sampleOwdUs - path.smoothedOwdUs)
            path.smoothedOwdUs = 0.875 * path.smoothedOwdUs + 0.125 * sampleOwdUs.toDouble()

            if (!isDirectWebRtc || totalPkts >= 8) {
                val sampleLossRate = lostPkts.toDouble() / max(1, totalPkts)
                path.lossRateEwma = 0.75 * path.lossRateEwma + 0.25 * sampleLossRate
            }
            path.lastDeliveredBps = deliveredBps
            path.lastFeedbackNs = nowNs

            val rateFloor = currentProfile.rateFloorBps
            val rateCeiling = currentProfile.rateCeilingBps

            if (isDirectWebRtc) {
                updateDirectFeedbackLocked(path, sampleOwdUs, owdGradientUs, deliveredBps, lostPkts, totalPkts, rateFloor, rateCeiling, nowNs)
            } else {
                // CASE A: Unqueued Packet Loss -> Policer Tail-Drop Detected (TURN policer only)!
                if (sampleOwdUs > 0L && lostPkts > 0 && owdGradientUs < 3000L) {
                    path.caseAEvents++
                    path.tokensBytes = min(path.tokensBytes, 0.0) // Clamp to deficit, do not purge negative pacing
                    if (deliveredBps > 50_000.0) {
                        val backedOffRate = min(path.policerRateBps, deliveredBps) * POLICER_LOSS_BACKOFF
                        path.policerRateBps = max(rateFloor, backedOffRate)
                    } else {
                        path.policerRateBps = max(rateFloor, path.policerRateBps * POLICER_LOSS_BACKOFF)
                    }
                    path.safetyGamma = max(SAFETY_GAMMA_FLOOR, path.safetyGamma - 0.01)
                }
                // CASE B: Standing Queue Delay Detected (Carrier / Shaper Bufferbloat)
                else if (owdGradientUs > QUEUE_DELAY_THRESH_US) {
                    path.caseBEvents++
                    path.safetyGamma = max(SAFETY_GAMMA_FLOOR, 0.85)
                }
                // CASE C: Clean Delivery -> Probe toward ceiling and recover policerRateBps additively
                else {
                    path.caseCEvents++
                    val rateStep = currentProfile.rateStepBps
                    if (deliveredBps > path.policerRateBps) {
                        path.policerRateBps = min(rateCeiling, 0.5 * path.policerRateBps + 0.5 * deliveredBps)
                    } else if (path.policerRateBps < rateCeiling) {
                        path.policerRateBps = min(rateCeiling, path.policerRateBps + rateStep)
                    }
                    path.safetyGamma = min(SAFETY_GAMMA_CEILING, path.safetyGamma + SAFETY_GAMMA_STEP_UP)
                }
            }
        }
    }

    /**
     * Congestion and bufferbloat feedback loop for Direct WebRTC (`TIER_DIRECT`).
     * Prevents 2 Gbps burst overshoot from overflowing ISP/Wi-Fi buffers and crashing TCP cwnd.
     */
    private fun updateDirectFeedbackLocked(
        path: RelayPathState,
        sampleOwdUs: Long,
        owdGradientUs: Long,
        deliveredBps: Double,
        lostPkts: Int,
        totalPkts: Int,
        rateFloor: Double,
        rateCeiling: Double,
        nowNs: Long
    ) {
        val activeCount = paths.count { it.active }.coerceAtLeast(1)
        val aggregateFloor = max(rateFloor, MIN_DIRECT_AGGREGATE_RATE_BPS)
        val aggregateCeiling = rateCeiling * activeCount

        var totalDelivered = 0.0
        for (p in paths) {
            if (p.active && p.lastFeedbackNs > 0L && (nowNs - p.lastFeedbackNs) <= 500_000_000L) {
                totalDelivered += p.lastDeliveredBps
            }
        }

        if (lostPkts > 0 && totalPkts >= 8) {
            path.caseAEvents++
            path.tokensBytes = min(path.tokensBytes, currentProfile.bucketCapacityBytes * 0.25)
            path.policerRateBps = if (deliveredBps > 50_000.0) {
                max(rateFloor, min(path.policerRateBps * DIRECT_LOSS_BACKOFF, deliveredBps * 0.95))
            } else {
                max(rateFloor, path.policerRateBps * DIRECT_LOSS_BACKOFF)
            }
            path.safetyGamma = max(SAFETY_GAMMA_FLOOR, path.safetyGamma - 0.02)

            if (nowNs - lastDirectCongestionAdjustNs >= 40_000_000L) {
                lastDirectCongestionAdjustNs = nowNs
                lastDirectProbeUpNs = nowNs
                val targetRate = if (totalDelivered > 100_000.0) {
                    min(directAggregateRateBps * DIRECT_LOSS_BACKOFF, totalDelivered * 0.90)
                } else {
                    directAggregateRateBps * DIRECT_LOSS_BACKOFF
                }
                directAggregateRateBps = max(aggregateFloor, targetRate)
            }
        } else if (sampleOwdUs > 0L && totalPkts >= 4 && owdGradientUs > DIRECT_QUEUE_DELAY_THRESH_US) {
            path.caseBEvents++
            path.policerRateBps = if (deliveredBps > 50_000.0) {
                max(rateFloor, min(path.policerRateBps * DIRECT_QUEUE_BACKOFF, deliveredBps * 1.02))
            } else {
                max(rateFloor, path.policerRateBps * DIRECT_QUEUE_BACKOFF)
            }
            path.safetyGamma = max(SAFETY_GAMMA_FLOOR, path.safetyGamma - 0.01)

            if (nowNs - lastDirectCongestionAdjustNs >= 40_000_000L) {
                lastDirectCongestionAdjustNs = nowNs
                lastDirectProbeUpNs = nowNs
                val targetRate = if (totalDelivered > 100_000.0) {
                    min(directAggregateRateBps * DIRECT_QUEUE_BACKOFF, totalDelivered * 1.02)
                } else {
                    directAggregateRateBps * DIRECT_QUEUE_BACKOFF
                }
                directAggregateRateBps = max(aggregateFloor, targetRate)
            }
        } else {
            path.caseCEvents++
            val rateStep = currentProfile.rateStepBps
            if (deliveredBps > path.policerRateBps) {
                path.policerRateBps = min(rateCeiling, 0.5 * path.policerRateBps + 0.5 * deliveredBps * 1.10)
            } else if (path.policerRateBps < rateCeiling) {
                path.policerRateBps = min(rateCeiling, path.policerRateBps + max(rateStep, path.policerRateBps * 0.04))
            }
            path.safetyGamma = min(SAFETY_GAMMA_CEILING, path.safetyGamma + SAFETY_GAMMA_STEP_UP)

            if (nowNs - lastDirectProbeUpNs >= 100_000_000L && nowNs - lastDirectCongestionAdjustNs >= 100_000_000L) {
                lastDirectProbeUpNs = nowNs
                val probed = max(
                    directAggregateRateBps + DIRECT_AGGREGATE_PROBE_STEP_BPS,
                    directAggregateRateBps * 1.08
                )
                directAggregateRateBps = min(aggregateCeiling, probed)
            }
        }
        directPacer.setPacingRateBps((directAggregateRateBps * 8.0).toLong())
    }

    /**
     * Tier-2 Cellular Radio Grant Warmup (Section 3.4 / Multipath TURN VPN Overlay Architecture):
     * Models cellular radio BSR -> DCI grant ramp-up on uplink. When transmitting after an idle
     * gap (> 50ms), throughput ramps linearly from 4 Mbps (RADIO_WARMUP_FLOOR_BPS) to aggregateRateBps
     * over 25ms (RADIO_WARMUP_DURATION_NS), preventing bufferbloat during initial eNodeB grant acquisition.
     */
    fun currentRadioLimitBps(nowNs: Long, aggregateRateBps: Double): Double {
        synchronized(pathLock) {
            if (nowNs - lastRadioTxNs > RADIO_IDLE_RESET_NS) {
                burstStartNs = nowNs
            }
            lastRadioTxNs = nowNs
            val elapsed = max(0L, nowNs - burstStartNs)
            val rampFrac = min(1.0, elapsed.toDouble() / RADIO_WARMUP_DURATION_NS.toDouble())
            val warmupRate = RADIO_WARMUP_FLOOR_BPS + (aggregateRateBps - RADIO_WARMUP_FLOOR_BPS) * rampFrac
            return min(aggregateRateBps, warmupRate)
        }
    }

    /**
     * Calculates the Expected Arrival Time (EAT) in microseconds for [path].
     */
    fun estimateArrivalTimeUs(path: RelayPathState, pktLenBytes: Int, nowNs: Long): Double {
        if (!path.active) return Double.POSITIVE_INFINITY
        refillTokens(path, nowNs)

        val effectiveRateBps = max(1.0, path.safetyGamma * path.policerRateBps)
        val totalBytesNeeded = path.localPacingQueueBytes + pktLenBytes - path.tokensBytes
        val tokenWaitUs = if (totalBytesNeeded > 0) {
            (totalBytesNeeded / effectiveRateBps) * 1_000_000.0
        } else {
            0.0
        }

        val nowUs = (nowNs / 1000L).toDouble()
        return nowUs + tokenWaitUs + path.smoothedOwdUs
    }

    private var pacingSleepNanosTotal: Long = 0L
    private var pacingWaitEvents: Long = 0L

    fun recordPacingSleep(nanos: Long) {
        if (nanos > 0L) {
            synchronized(pathLock) {
                pacingSleepNanosTotal += nanos
                pacingWaitEvents++
            }
        }
    }

    /**
     * Computes required pacing wait in nanoseconds to prevent bursting beyond
     * the VK TURN policer burst capacity (10.5 KB ~ 42 ms limit).
     *
     * Ensures that packets are never blasted into token deficit:
     * If all active channels lack sufficient tokens for [pktLenBytes], returns the exact
     * nanoseconds to pause until the channel with the deepest token balance refills to [pktLenBytes].
     * Also bounds aggregate EDT serialization lead within [maxAllowedLeadNs].
     */
    fun getPacingWaitNanos(nowNs: Long = monotonicNanos(), pktLenBytes: Int = 1360): Long {
        if (isDirectWebRtc) {
            val delayNs = directPacer.getNextSendDelayNs(pktLenBytes, nowNs)
            if (delayNs > 3_000_000L && WhiteLogger.isDebugEnabled) {
                WhiteLogger.d("PACER") { "Direct pacer throttle: ${delayNs / 1_000_000L}ms for pktLen=$pktLenBytes" }
            }
            return delayNs
        }
        synchronized(pathLock) {
            var minRefillWaitNs = Long.MAX_VALUE
            var anyCanSend = false
            var minEdtNs = Long.MAX_VALUE
            var activeCount = 0
            val wirePktBytes = if (isDirectWebRtc) pktLenBytes else pktLenBytes + TURN_WIRE_OVERHEAD

            for (p in paths) {
                if (!p.active) continue
                activeCount++
                refillTokens(p, nowNs)

                if (p.tokensBytes >= wirePktBytes.toDouble()) {
                    anyCanSend = true
                } else {
                    val neededBytes = wirePktBytes.toDouble() - p.tokensBytes
                    val effRate = max(50_000.0, p.safetyGamma * p.policerRateBps)
                    val waitNs = ((neededBytes / effRate) * 1_000_000_000.0).toLong()
                    if (waitNs < minRefillWaitNs) {
                        minRefillWaitNs = waitNs
                    }
                }

                val effEdt = max(nowNs, p.nextEdtNs)
                if (effEdt < minEdtNs) {
                    minEdtNs = effEdt
                }
            }

            if (activeCount == 0) return 0L

            // 1. If all channels are out of tokens, we MUST wait for the earliest refill to avoid policer drop
            if (!anyCanSend && minRefillWaitNs < Long.MAX_VALUE) {
                return minRefillWaitNs.coerceAtLeast(0L)
            }

            // 2. Bound EDT serialization lead to prevent burst queues from building up ahead of time
            val maxAllowedLeadNs = 15_000_000L // 15 ms safe burst horizon
            val leadNs = minEdtNs - nowNs
            return if (leadNs > maxAllowedLeadNs) leadNs - maxAllowedLeadNs else 0L
        }
    }

    fun getClusterForPath(pathId: Int): Int {
        synchronized(pathLock) {
            return paths.getOrNull(pathId)?.clusterId ?: CLUSTER_A_INDEX
        }
    }

    /**
     * Selects the path with token budget prioritization matching CSQTT and WebRTC Track-Awareness.
     * When [preferAudio] is true, prioritizes active audio paths (ports where !isVideoVp8, e.g. 0 and 1).
     * When [preferAudio] is false, prioritizes active video simulcast paths (ports where isVideoVp8, e.g. 2..7).
     * Tier 1: Round-robin across preferred pool channels with positive token budget covering packet (>= pktLenBytes).
     * Tier 2: If preferred pool is saturated or has no active channels, round-robin across fallback pool channels covering packet.
     * Tier 3: All active channels are below pktLenBytes — pick channel with highest token balance (least deficit).
     */
    fun selectEatPath(
        pktLenBytes: Int,
        nowNs: Long,
        preferAudio: Boolean = false,
        targetCluster: Int? = null
    ): RelayPathState {
        synchronized(pathLock) {
            val count = paths.size
            if (count == 0) return RelayPathState(0)
            if (count == 1) return paths[0]

            val start = eatCursor.coerceIn(0, count - 1)

            val applyTrackSteering = isDirectWebRtc || (currentProfile.applyTrackSteering && count >= 4)
            if (applyTrackSteering) {
                // Tier 1: Round-robin across preferred pool channels with positive token budget covering packet
                for (offset in 0 until count) {
                    val idx = (start + offset) % count
                    val p = paths[idx]
                    if (!p.active) continue
                    val isAudio = isAudioPath(p.pathId)
                    if (preferAudio != isAudio) continue
                    if (isAudioCadenceLimited(p, nowNs)) {
                        continue
                    }
                    refillTokens(p, nowNs)
                    if (p.tokensBytes >= pktLenBytes.toDouble()) {
                        eatCursor = (idx + 1) % count
                        return p
                    }
                }

                // Tier 2: If preferred pool is saturated or has no active channels, check fallback pool
                for (offset in 0 until count) {
                    val idx = (start + offset) % count
                    val p = paths[idx]
                    if (!p.active) continue
                    val isAudio = isAudioPath(p.pathId)
                    if (preferAudio == isAudio) continue
                    if (isAudioCadenceLimited(p, nowNs)) {
                        continue
                    }
                    refillTokens(p, nowNs)
                    if (p.tokensBytes >= pktLenBytes.toDouble()) {
                        eatCursor = (idx + 1) % count
                        return p
                    }
                }
            } else if (targetCluster != null && count >= 2) {
                // Dynamic Cluster-Aware Selection for TURN Aggregation
                val clusterCursor = clusterCursors.getOrElse(targetCluster) { 0 }
                val requiredTokens = (pktLenBytes + TURN_WIRE_OVERHEAD).toDouble()

                // Pass 1: find channel in targetCluster covering requiredTokens via balanced round-robin cycling
                for (offset in 0 until count) {
                    val idx = (clusterCursor + offset) % count
                    val p = paths[idx]
                    if (!p.active || p.clusterId != targetCluster) continue
                    refillTokens(p, nowNs)
                    if (p.tokensBytes >= requiredTokens) {
                        if (targetCluster in clusterCursors.indices) {
                            clusterCursors[targetCluster] = (idx + 1) % count
                        }
                        return p
                    }
                }

                // Pass 2: if all channels in targetCluster are temporarily below requiredTokens,
                // pick channel with highest token balance (least deficit) without blocking other clusters
                var bestCandidate: RelayPathState? = null
                var maxTokens = Double.NEGATIVE_INFINITY
                for (offset in 0 until count) {
                    val idx = (clusterCursor + offset) % count
                    val p = paths[idx]
                    if (!p.active || p.clusterId != targetCluster) continue
                    refillTokens(p, nowNs)
                    if (p.tokensBytes > maxTokens) {
                        maxTokens = p.tokensBytes
                        bestCandidate = p
                    }
                }
                if (bestCandidate != null) {
                    if (targetCluster in clusterCursors.indices) {
                        clusterCursors[targetCluster] = (bestCandidate.pathId + 1) % count
                    }
                    return bestCandidate
                }
                return paths[start]
            } else {
                // Standard multipath mode (TURN aggregation): pick path with earliest arrival time (EAT)
                val requiredTokens = (pktLenBytes + TURN_WIRE_OVERHEAD).toDouble()
                var bestEatPath: RelayPathState? = null
                var minEatUs = Double.POSITIVE_INFINITY

                for (offset in 0 until count) {
                    val idx = (start + offset) % count
                    val p = paths[idx]
                    if (!p.active) continue
                    refillTokens(p, nowNs)
                    if (p.tokensBytes >= requiredTokens) {
                        val eatUs = estimateArrivalTimeUs(p, pktLenBytes, nowNs)
                        // Channels within 1.5ms delta are treated as equivalent (jitter tie-breaking via round-robin cursor)
                        if (eatUs + 1500.0 < minEatUs) {
                            minEatUs = eatUs
                            bestEatPath = p
                        }
                    }
                }
                if (bestEatPath != null) {
                    eatCursor = (bestEatPath.pathId + 1) % count
                    return bestEatPath
                }

                // If in TURN mode and no channel has required tokens yet (e.g. sub-microsecond timer skew after pacing wait),
                // wait for the channel with the earliest token refill instead of sending on an underfunded channel and dropping!
                var minRefillWaitNs = Long.MAX_VALUE
                var bestCandidateIdx = -1
                for (offset in 0 until count) {
                    val idx = (start + offset) % count
                    val p = paths[idx]
                    if (!p.active) continue
                    val neededBytes = requiredTokens - p.tokensBytes
                    val effRate = max(50_000.0, p.safetyGamma * p.policerRateBps)
                    val waitNs = ((neededBytes / effRate) * 1_000_000_000.0).toLong()
                    if (waitNs < minRefillWaitNs) {
                        minRefillWaitNs = waitNs
                        bestCandidateIdx = idx
                    }
                }
                if (bestCandidateIdx >= 0) {
                    val waitNs = if (minRefillWaitNs in 1L..20_000_000L) minRefillWaitNs else 1_000_000L
                    parkNanos(waitNs)
                    val p = paths[bestCandidateIdx]
                    refillTokens(p, monotonicNanos())
                    while (p.tokensBytes < requiredTokens) {
                        val needed = requiredTokens - p.tokensBytes
                        val effRate = max(50_000.0, p.safetyGamma * p.policerRateBps)
                        val extraWaitNs = (((needed / effRate) * 1_000_000_000.0).toLong()).coerceIn(100_000L, 5_000_000L)
                        parkNanos(extraWaitNs)
                        refillTokens(p, monotonicNanos())
                    }
                    eatCursor = (bestCandidateIdx + 1) % count
                    return p
                }
            }

            // Tier 3: All channels below pktLenBytes — pick channel with highest token balance (least deficit)
            var bestPath: RelayPathState? = null
            var bestTokens = Double.NEGATIVE_INFINITY
            var bestIdx = start

            // First pass: try to stay on preferred track (video for bulk, audio for interactive)
            for (offset in 0 until count) {
                val idx = (start + offset) % count
                val p = paths[idx]
                if (!p.active) continue
                if (applyTrackSteering && !preferAudio && isAudioPath(p.pathId)) continue
                if (p.tokensBytes > bestTokens) {
                    bestTokens = p.tokensBytes
                    bestPath = p
                    bestIdx = idx
                }
            }

            if (bestPath != null) {
                eatCursor = (bestIdx + 1) % count
                return bestPath
            }

            // Fallback pass: any active channel if preferred pool is completely exhausted
            for (offset in 0 until count) {
                val idx = (start + offset) % count
                val p = paths[idx]
                if (!p.active) continue
                if (p.tokensBytes > bestTokens) {
                    bestTokens = p.tokensBytes
                    bestPath = p
                    bestIdx = idx
                }
            }

            if (bestPath != null) {
                eatCursor = (bestIdx + 1) % count
                return bestPath
            }

            return paths.firstOrNull { it.active } ?: paths[0]
        }
    }

    /**
     * Schedules a packet or frame across parallel TURN paths.
     *
     * @param buf Packet buffer containing IP header or payload.
     * @param offset Start offset of IP packet in [buf].
     * @param pktLenBytes Length of packet in bytes.
     * @param nowNs Current monotonic timestamp.
     */
    fun schedulePacket(
        buf: BufferView,
        offset: Int,
        pktLenBytes: Int,
        nowNs: Long = monotonicNanos()
    ): ScheduleDecision {
        evictStaleFlows(nowNs)
        // L3 Datagrams (UDP / ICMP / raw TCP)
        val flowHash = computeFlowHash(buf, offset, pktLenBytes)
        val isUdp = isUdpPacket(buf, offset, pktLenBytes)
        val isTcp = isTcpPacket(buf, offset, pktLenBytes)
        val isAck = isTcp && isPureTcpAck(buf, offset, pktLenBytes)
        val isSmallUdp = isUdp && pktLenBytes <= SMALL_UDP_MAX_LEN
        val preferAudio = isSmallUdp || isAck || pktLenBytes <= 220

        val (flow, hasIdleGap) = synchronized(flowLock) {
            val existing = flowTable[flowHash]
            if (existing == null) {
                val isInteractiveUdp = isUdp
                val newFlow = FlowEntry(
                    flowHash = flowHash,
                    assignedPathId = -1,
                    lastPktTimeNs = nowNs,
                    windowStartNs = nowNs,
                    windowBytes = pktLenBytes.toLong(),
                    isSprayedBurst = false,
                    burstLeft = 0,
                    stickyUntilNs = if (isInteractiveUdp) nowNs + SMALL_UDP_STICKY_NS else 0L,
                    nextFlowSeq = 1L,
                    assignedCluster = -1,
                    totalFlowBytes = pktLenBytes.toLong(),
                    isBulkFlow = false
                )
                flowTable[flowHash] = newFlow
                newFlow to true
            } else {
                val idleGap = (nowNs - existing.lastPktTimeNs) > FLOWLET_IDLE_GAP_NS
                existing.lastPktTimeNs = nowNs
                existing.totalFlowBytes += pktLenBytes
                if (idleGap) {
                    existing.burstLeft = 0
                }

                // 50ms sliding window rate measurement for UDP & TCP
                val elapsedWinNs = nowNs - existing.windowStartNs
                if (elapsedWinNs > 50_000_000L) {
                    val rateBps = (existing.windowBytes * 8 * 1_000_000_000L) / max(1L, elapsedWinNs)
                    // High-rate UDP (> 1.6 Mbps, exceeding single TURN channel capacity) transitions to bulk
                    if (isUdp && rateBps > 1_600_000L) {
                        existing.isBulkFlow = true
                    }
                    existing.isSprayedBurst = false
                    existing.windowStartNs = nowNs
                    existing.windowBytes = pktLenBytes.toLong()
                } else {
                    existing.windowBytes += pktLenBytes
                }

                // Gaming & interactive UDP continuously refreshes sticky lease to guarantee zero reordering
                if (isUdp && !existing.isBulkFlow) {
                    existing.stickyUntilNs = nowNs + SMALL_UDP_STICKY_NS
                }

                existing to idleGap
            }
        }

        synchronized(pathLock) {
            // High-rate UDP flow (e.g. QUIC video stream > 1.8 Mbps) -> Spray via EAT across video paths
            if (flow.isSprayedBurst) {
                val selected = selectEatPath(pktLenBytes, nowNs, preferAudio = false)
                val (pathSeq, edtNs) = assignPathPacing(selected, pktLenBytes, nowNs)
                val seq = flow.nextFlowSeq++
                return ScheduleDecision(
                    pathId = selected.pathId,
                    pathSeq = pathSeq,
                    tseq = seq,
                    isSprayed = true,
                    flowHash = flowHash,
                    scheduledEdtNs = edtNs
                )
            }

            if ((nowNs - lastClusterRebalanceNs) > CLUSTER_REBALANCE_INTERVAL_NS) {
                rebalanceClusters(nowNs)
            }

            val useClusters = currentProfile.useClusters && paths.size >= 16
            val targetCluster = if (!useClusters) {
                null
            } else if (flow.assignedCluster != -1) {
                // Flow-level Cluster Affinity & Symmetric ACK Pinning:
                // An assigned flow (both forward data and reverse ACKs) strictly stays on its cluster!
                flow.assignedCluster
            } else if (isUdp && !flow.isBulkFlow) {
                // Low-latency interactive traffic (gaming UDP, VoIP, DNS) strictly routes to fast Cluster A
                CLUSTER_A_INDEX
            } else {
                // Count active flows across clusters to balance parallel streams 50/50
                var activeFlowsA = 0
                var activeFlowsB = 0
                val activeThreshold = nowNs - 2_000_000_000L
                for (f in flowTable.values) {
                    if (f.lastPktTimeNs >= activeThreshold) {
                        if (f.assignedCluster == CLUSTER_A_INDEX) activeFlowsA++
                        else if (f.assignedCluster == CLUSTER_B_INDEX) activeFlowsB++
                    }
                }
                if (activeFlowsA == 0 || activeFlowsB >= activeFlowsA) {
                    CLUSTER_A_INDEX
                } else {
                    CLUSTER_B_INDEX
                }
            }
            if (targetCluster != null) {
                flow.assignedCluster = targetCluster
            }

            // Low-rate interactive UDP flow (DNS/VoIP) or within flowlet burst:
            val currentAssignedPath = paths.getOrNull(flow.assignedPathId)
            if (currentAssignedPath != null) {
                refillTokens(currentAssignedPath, nowNs)
            }
            val isSticky = nowNs < flow.stickyUntilNs
            val hasBurstLeft = flow.burstLeft >= pktLenBytes
            val pathSendable = currentAssignedPath != null && currentAssignedPath.active
            val isSameCluster = targetCluster == null || (currentAssignedPath != null && getClusterForPath(currentAssignedPath.pathId) == targetCluster)

            // Flowlet Multipath Switching (CSQTT / Multipath WebRTC):
            // A flow sends up to effectiveBurstLimit (32 KB for Direct WebRTC, 16 KB for TURN)
            // on the current path while tokens remain above the deficit floor (-4500.0), then waterfalls to the next best path.
            // Keeping all packets within a flowlet on the same path eliminates packet reordering and TCP DupACKs.
            val flowletQuantum = currentProfile.flowletQuantumBytes
            val pinnedTokensCover = currentAssignedPath != null &&
                currentAssignedPath.tokensBytes >= pktLenBytes + TOKEN_CUSHION_BYTES
            val isPinnedAudioRateLimited = currentAssignedPath != null &&
                isAudioCadenceLimited(currentAssignedPath, nowNs)
            val currentIsAudio = currentAssignedPath != null && isAudioPath(currentAssignedPath.pathId)
            val isSuboptimalTrack = if (isDirectWebRtc && mimicCodecMode == MimicCodecMode.MIXED && currentAssignedPath != null) {
                if (preferAudio && !currentIsAudio) {
                    paths.any { p ->
                        p.active && isAudioPath(p.pathId) && !isAudioCadenceLimited(p, nowNs) && run {
                            refillTokens(p, nowNs)
                            p.tokensBytes >= pktLenBytes + TOKEN_CUSHION_BYTES
                        }
                    }
                } else {
                    !preferAudio && currentIsAudio && paths.any { it.active && !isAudioPath(it.pathId) }
                }
            } else {
                false
            }
            val directPathHealthy = if (isDirectWebRtc && currentAssignedPath != null) {
                // Only migrate a pinned Direct flow when the port actually drops packets (>10% EWMA loss);
                // idle sibling ports report stale lower OWD on a shared bottleneck, which otherwise causes #sw ping-pong.
                currentAssignedPath.lossRateEwma <= DIRECT_PATH_SWITCH_LOSS_EWMA
            } else {
                true
            }
            val canStayPinned = if (isDirectWebRtc) {
                pathSendable && isSameCluster && !isPinnedAudioRateLimited && !isSuboptimalTrack && directPathHealthy
            } else {
                pathSendable && isSameCluster && (isSticky || hasBurstLeft) && pinnedTokensCover && !isPinnedAudioRateLimited && !isSuboptimalTrack
            }

            val targetPath = if (canStayPinned && currentAssignedPath != null) {
                flow.burstLeft -= pktLenBytes
                flowletPinnedSends++
                currentAssignedPath
            } else {
                // Burst depleted, path offline, pinned path starving for tokens, cluster switched, or audio cadence rate-limited:
                // waterfall-spill to the path with the deepest token budget matching media & cluster preference.
                flowletReswitchSends++
                val nextBest = selectEatPath(pktLenBytes, nowNs, preferAudio = preferAudio, targetCluster = targetCluster)
                flow.assignedPathId = nextBest.pathId
                flow.burstLeft = (flowletQuantum - pktLenBytes).coerceAtLeast(0)
                nextBest
            }

            if (getClusterForPath(targetPath.pathId) == CLUSTER_B_INDEX) {
                flow.lastClusterBSendNs = nowNs
            }

            val (pathSeq, edtNs) = assignPathPacing(targetPath, pktLenBytes, nowNs)
            val seq = if (isTcp) flow.nextFlowSeq++ else 0L
            return ScheduleDecision(
                pathId = targetPath.pathId,
                pathSeq = pathSeq,
                tseq = seq,
                isSprayed = false,
                flowHash = flowHash,
                scheduledEdtNs = edtNs
            )
        }
    }

    /**
     * Records an incoming packet arrived on [channelIdx].
     * Updates flow table so that reverse traffic (such as TCP ACKs) can be pinned symmetrically
     * to the arrival cluster.
     */
    fun recordIncomingPacket(
        buf: BufferView,
        offset: Int,
        pktLenBytes: Int,
        channelIdx: Int,
        nowNs: Long = monotonicNanos()
    ) {
        if (pktLenBytes < 20 || offset < 0 || offset + 20 > buf.capacity()) return
        val flowHash = computeFlowHash(buf, offset, pktLenBytes)
        if (flowHash == 0) return
        val cluster = getClusterForPath(channelIdx)
        val isDataPacket = pktLenBytes > 220

        synchronized(flowLock) {
            val entry = flowTable[flowHash]
            if (entry != null) {
                entry.lastPktTimeNs = nowNs
                if (isDataPacket) {
                    entry.assignedCluster = cluster
                }
                entry.totalFlowBytes += pktLenBytes
                if (entry.totalFlowBytes >= BULK_FLOW_THRESHOLD_BYTES) {
                    entry.isBulkFlow = true
                }
            } else {
                flowTable[flowHash] = FlowEntry(
                    flowHash = flowHash,
                    assignedPathId = channelIdx,
                    lastPktTimeNs = nowNs,
                    windowStartNs = nowNs,
                    windowBytes = pktLenBytes.toLong(),
                    isSprayedBurst = false,
                    burstLeft = 0,
                    assignedCluster = if (isDataPacket) cluster else -1,
                    totalFlowBytes = pktLenBytes.toLong(),
                    isBulkFlow = pktLenBytes.toLong() >= BULK_FLOW_THRESHOLD_BYTES
                )
            }
        }
    }

    private fun assignPathPacing(
        path: RelayPathState,
        pktLenBytes: Int,
        nowNs: Long
    ): Pair<Long, Long> {
        refillTokens(path, nowNs)
        if (isDirectWebRtc && isAudioPath(path.pathId)) {
            path.lastAudioDispatchNs = nowNs
        }
        val minDeficit = currentProfile.deficitFloorBytes
        val deficitBefore = path.tokensBytes - pktLenBytes
        if (deficitBefore < minDeficit) {
            path.deficitFloorHits++
        }
        path.tokensBytes = max(minDeficit, path.tokensBytes - pktLenBytes)
        path.diagSends++
        if (isDirectWebRtc) {
            directPacer.onPacketSent(pktLenBytes, nowNs)
        }
        val seq = path.nextPathSeq
        path.nextPathSeq++

        val wireOverhead = currentProfile.wireOverheadBytes
        val wireLen = pktLenBytes + wireOverhead
        val effectiveChanRate = max(50_000.0, path.safetyGamma * path.policerRateBps)
        val chanSerializationNs = ((wireLen.toDouble() * 1_000_000_000.0) / effectiveChanRate).toLong()

        val candEdt = max(nowNs, path.nextEdtNs)
        path.nextEdtNs = candEdt + chanSerializationNs

        return Pair(seq, candEdt)
    }

    private fun evictStaleFlows(nowNs: Long) {
        synchronized(flowLock) {
            evictCounter = (evictCounter + 1) and 0x3FF
            if (evictCounter == 0 || flowTable.size >= FLOW_TABLE_MAX) {
                val it = flowTable.entries.iterator()
                while (it.hasNext()) {
                    val entry = it.next().value
                    if (nowNs - entry.lastPktTimeNs > FLOW_IDLE_TTL_NS) {
                        it.remove()
                    }
                }
                if (flowTable.size >= FLOW_TABLE_MAX) {
                    flowTable.clear()
                }
            }
        }
    }

    fun getPathState(pathId: Int): RelayPathState? {
        synchronized(pathLock) {
            return paths.getOrNull(pathId)
        }
    }

    /**
     * Phase 0 diagnostic snapshot: per-path gamma/rate/tokens/EDT-lead/sends/deficit/
     * case-events since the previous snapshot, and scheduler-level flowlet split.
     * Resets per-path send/deficit counters (case counters stay cumulative).
     */
    fun snapshotDiag(nowNs: Long = monotonicNanos()): String {
        val sb = StringBuilder(512)
        val (pinned, reswitch) = synchronized(pathLock) {
            val pPinned = flowletPinnedSends
            val pReswitch = flowletReswitchSends
            flowletPinnedSends = 0
            flowletReswitchSends = 0
            for (p in paths) {
                if (!p.active && p.diagSends == 0) continue
                val edtLeadMs = (p.nextEdtNs - nowNs) / 1_000_000.0
                sb.append("|p").append(p.pathId)
                    .append(" g=").append(format2Decimals(p.safetyGamma))
                    .append(" r=").append((p.policerRateBps / 1000).toInt()).append('k')
                    .append(" tok=").append(format1Decimal(p.tokensBytes / 1000.0)).append('k')
                    .append(" edt=").append(edtLeadMs.toLong()).append("ms")
                    .append(" s=").append(p.diagSends)
                    .append(" df=").append(p.deficitFloorHits)
                    .append(" cA=").append(p.caseAEvents)
                    .append(" cB=").append(p.caseBEvents)
                    .append(" cC=").append(p.caseCEvents)
                p.diagSends = 0
                p.deficitFloorHits = 0
            }
            val sleepMs = pacingSleepNanosTotal / 1_000_000L
            val waitEv = pacingWaitEvents
            pacingSleepNanosTotal = 0L
            pacingWaitEvents = 0L
            sb.append(" pace=").append(sleepMs).append("ms/").append(waitEv)
            pPinned to pReswitch
        }
        sb.append(" #pin=").append(pinned).append(" #sw=").append(reswitch)
        return sb.toString()
    }

    private fun format2Decimals(v: Double): String {
        val rounded = round(v * 100).toLong()
        val whole = rounded / 100
        val frac = abs(rounded % 100)
        return "$whole." + (if (frac < 10) "0$frac" else "$frac")
    }

    private fun format1Decimal(v: Double): String {
        val rounded = round(v * 10).toLong()
        val whole = rounded / 10
        val frac = abs(rounded % 10)
        return "$whole.$frac"
    }

    /**
     * Checks if at least one active TURN path has available tokens (tokensBytes >= 0).
     */
    fun hasAvailableTokens(nowNs: Long = monotonicNanos()): Boolean {
        synchronized(pathLock) {
            for (p in paths) {
                if (!p.active) continue
                refillTokens(p, nowNs)
                if (p.tokensBytes >= 0.0) {
                    return true
                }
            }
            return false
        }
    }

    private fun isSmallUdpPacket(buf: BufferView, offset: Int, pktLen: Int): Boolean {
        if (pktLen > SMALL_UDP_MAX_LEN || pktLen < 20 || offset < 0 || offset + 20 > buf.capacity()) return false
        val firstByte = buf.get(offset).toInt() and 0xFF
        val version = firstByte ushr 4
        return if (version == 4) {
            val ihl = (firstByte and 0x0F) * 4
            if (ihl < 20 || pktLen < ihl) false
            else (buf.get(offset + 9).toInt() and 0xFF) == 17
        } else if (version == 6 && pktLen >= 40 && offset + 40 <= buf.capacity()) {
            (buf.get(offset + 6).toInt() and 0xFF) == 17
        } else {
            false
        }
    }

    private fun isUdpPacket(buf: BufferView, offset: Int, pktLen: Int): Boolean {
        if (pktLen < 20 || offset < 0 || offset + 20 > buf.capacity()) return false
        val firstByte = buf.get(offset).toInt() and 0xFF
        val version = firstByte ushr 4
        return if (version == 4) {
            val ihl = (firstByte and 0x0F) * 4
            if (ihl < 20 || pktLen < ihl) false
            else (buf.get(offset + 9).toInt() and 0xFF) == 17
        } else if (version == 6 && pktLen >= 40 && offset + 40 <= buf.capacity()) {
            (buf.get(offset + 6).toInt() and 0xFF) == 17
        } else {
            false
        }
    }

    private fun isTcpPacket(buf: BufferView, offset: Int, pktLen: Int): Boolean {
        if (pktLen < 20 || offset < 0 || offset + 20 > buf.capacity()) return false
        val firstByte = buf.get(offset).toInt() and 0xFF
        val version = firstByte ushr 4
        return if (version == 4) {
            val ihl = (firstByte and 0x0F) * 4
            if (ihl < 20 || pktLen < ihl) false
            else (buf.get(offset + 9).toInt() and 0xFF) == 6
        } else if (version == 6 && pktLen >= 40 && offset + 40 <= buf.capacity()) {
            (buf.get(offset + 6).toInt() and 0xFF) == 6
        } else {
            false
        }
    }

    private fun isPureTcpAck(buf: BufferView, offset: Int, pktLen: Int): Boolean {
        if (pktLen > 220 || pktLen < 40 || offset < 0 || offset + 40 > buf.capacity()) return false
        val firstByte = buf.get(offset).toInt() and 0xFF
        val version = firstByte ushr 4
        return if (version == 4) {
            val ihl = (firstByte and 0x0F) * 4
            if (ihl < 20 || pktLen < ihl + 20 || offset + ihl + 20 > buf.capacity()) false
            else {
                val proto = buf.get(offset + 9).toInt() and 0xFF
                if (proto != 6) return false
                val totalLength = buf.getShort(offset + 2).toInt() and 0xFFFF
                val dataOffset = ((buf.get(offset + ihl + 12).toInt() and 0xFF) ushr 4) * 4
                val flags = buf.get(offset + ihl + 13).toInt() and 0xFF
                val isSyn = (flags and 0x02) != 0
                val isAck = (flags and 0x10) != 0
                !isSyn && isAck && totalLength > 0 && totalLength <= (ihl + dataOffset)
            }
        } else if (version == 6 && pktLen >= 60 && offset + 60 <= buf.capacity()) {
            val proto = buf.get(offset + 6).toInt() and 0xFF
            if (proto != 6) return false
            val payloadLen = buf.getShort(offset + 4).toInt() and 0xFFFF
            val dataOffset = ((buf.get(offset + 40 + 12).toInt() and 0xFF) ushr 4) * 4
            val flags = buf.get(offset + 40 + 13).toInt() and 0xFF
            val isSyn = (flags and 0x02) != 0
            val isAck = (flags and 0x10) != 0
            !isSyn && isAck && payloadLen <= dataOffset
        } else {
            false
        }
    }

    private fun computeFlowHash(buf: BufferView, offset: Int, pktLen: Int): Int {
        return PerFlowSequencer.computeFiveTupleHash(buf, offset, pktLen)
    }
}
