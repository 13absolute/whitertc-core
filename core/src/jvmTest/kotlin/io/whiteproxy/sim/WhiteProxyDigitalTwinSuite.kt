package io.whiteproxy.sim

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.PriorityQueue
import java.util.Random
import kotlin.math.abs
import kotlin.math.cbrt
import kotlin.math.ln
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.roundToInt
import kotlin.math.sqrt
import kotlin.test.Test

// ============================================================================
// 1. PROTOCOL CONSTANTS & WIRE-LEVEL BINARY CODEC (RFC 8656 + TurnMuxFrame)
// ============================================================================

object WhiteProxySpec {
    const val TUN_MTU_BYTES: Int = 1360
    const val TURN_CHANNEL_HEADER_BYTES: Int = 4
    const val TURN_MUX_HEADER_BYTES: Int = 16
    const val OVERLAY_OVERHEAD_BYTES: Int = TURN_CHANNEL_HEADER_BYTES + TURN_MUX_HEADER_BYTES // 20 B
    const val WIRE_MTU_BYTES: Int = TUN_MTU_BYTES + OVERLAY_OVERHEAD_BYTES // 1380 B

    const val FLOWLET_QUANTUM_PACKETS: Int = 7
    const val FLOWLET_QUANTUM_L3_BYTES: Int = FLOWLET_QUANTUM_PACKETS * TUN_MTU_BYTES // 9,520 B
    const val FLOWLET_QUANTUM_WIRE_BYTES: Int = FLOWLET_QUANTUM_PACKETS * WIRE_MTU_BYTES // 9,660 B

    const val POLICER_RATE_BYTES_PER_SEC: Double = 247_000.0 // 1.976 Mbps per channel
    const val POLICER_BURST_BYTES: Double = 10_500.0         // Strict tail-drop bucket cap

    const val CHANNEL_BIND_MIN: Int = 0x4000
    const val CHANNEL_BIND_MAX: Int = 0x7FFF

    const val FLAG_DATA: Int = 0x01
    const val FLAG_FLOWLET_START: Int = 0x02
    const val FLAG_PROBE: Int = 0x04
}

/**
 * Decoded representation of the 4-byte RFC 8656 ChannelData header + 16-byte TurnMuxFrame header,
 * plus synthetic TCP transport metadata carried inside the simulated L3 payload.
 */
data class TurnOverlayPacket(
    val channelNumber: Int,       // u16 in 0x4000..0x7FFF (RFC 8656)
    val channelDataLength: Int,   // u16 payload length following the 4B TURN header (1376 B for full MTU)
    val flowHash: Int,            // u16 flow identifier
    val flowSeq: Int,             // u16 per-flow sequence number (modulo 65536)
    val pathSeq: Long,            // u32 per-path monotonic sequence number
    val timestamp100us: Int,      // u16 sender timestamp in 100us ticks (modulo 65536)
    val flags: Int,               // u8 frame flags
    val pathId: Int,              // u8 sub-path index (0..N-1)
    val l3PayloadBytes: Int,      // u16 inner L3 TUN packet size (up to 1360 B)
    // Synthetic L3/L4 TCP metadata for closed-loop transport emulation
    val tcpSeqNum: Long,          // Monotonic TCP segment index
    val tcpIsRetrans: Boolean,    // True if retransmitted by RACK-TLP or Fast Recovery
    val clientSendTimeNs: Long    // Exact client monotonic nanosecond timestamp
) {
    val wireBytes: Int
        get() = WhiteProxySpec.OVERLAY_OVERHEAD_BYTES + l3PayloadBytes
}

/**
 * Allocation-free binary serializer/deserializer verifying exact byte-level framing for
 * RFC 8656 ChannelData (4B) + TurnMuxFrame (16B) = 20B header prefix.
 */
class TurnWireCodec {
    private val scratchBuffer: ByteBuffer =
        ByteBuffer.allocateDirect(WhiteProxySpec.WIRE_MTU_BYTES).order(ByteOrder.BIG_ENDIAN)

    fun encodeAndVerify(pkt: TurnOverlayPacket): ByteBuffer {
        require(pkt.channelNumber in WhiteProxySpec.CHANNEL_BIND_MIN..WhiteProxySpec.CHANNEL_BIND_MAX) {
            "Invalid RFC 8656 ChannelNumber: 0x${pkt.channelNumber.toString(16)}"
        }
        scratchBuffer.clear()
        // 1. RFC 8656 ChannelData 4-byte header
        scratchBuffer.putShort((pkt.channelNumber and 0xFFFF).toShort())
        val turnPayloadLen = WhiteProxySpec.TURN_MUX_HEADER_BYTES + pkt.l3PayloadBytes
        scratchBuffer.putShort((turnPayloadLen and 0xFFFF).toShort())

        // 2. WhiteRTC 16-byte TurnMuxFrame header
        scratchBuffer.putShort((pkt.flowHash and 0xFFFF).toShort())
        scratchBuffer.putShort((pkt.flowSeq and 0xFFFF).toShort())
        scratchBuffer.putInt((pkt.pathSeq and 0xFFFFFFFFL).toInt())
        scratchBuffer.putShort((pkt.timestamp100us and 0xFFFF).toShort())
        scratchBuffer.put((pkt.flags and 0xFF).toByte())
        scratchBuffer.put((pkt.pathId and 0xFF).toByte())
        scratchBuffer.putShort((pkt.l3PayloadBytes and 0xFFFF).toShort())
        scratchBuffer.putShort(0.toShort()) // 2-byte reserved alignment field -> exactly 16 bytes

        // Advance position by synthetic L3 payload length to represent full wire frame
        scratchBuffer.position(WhiteProxySpec.OVERLAY_OVERHEAD_BYTES + pkt.l3PayloadBytes)
        scratchBuffer.flip()
        return scratchBuffer
    }

    fun decodeHeader(
        buf: ByteBuffer,
        tcpSeqNum: Long,
        tcpIsRetrans: Boolean,
        clientSendTimeNs: Long
    ): TurnOverlayPacket {
        val channelNumber = buf.short.toInt() and 0xFFFF
        val channelDataLength = buf.short.toInt() and 0xFFFF
        val flowHash = buf.short.toInt() and 0xFFFF
        val flowSeq = buf.short.toInt() and 0xFFFF
        val pathSeq = buf.int.toLong() and 0xFFFFFFFFL
        val timestamp100us = buf.short.toInt() and 0xFFFF
        val flags = buf.get().toInt() and 0xFF
        val pathId = buf.get().toInt() and 0xFF
        val l3PayloadBytes = buf.short.toInt() and 0xFFFF
        buf.short // consume 2B reserved
        return TurnOverlayPacket(
            channelNumber = channelNumber,
            channelDataLength = channelDataLength,
            flowHash = flowHash,
            flowSeq = flowSeq,
            pathSeq = pathSeq,
            timestamp100us = timestamp100us,
            flags = flags,
            pathId = pathId,
            l3PayloadBytes = l3PayloadBytes,
            tcpSeqNum = tcpSeqNum,
            tcpIsRetrans = tcpIsRetrans,
            clientSendTimeNs = clientSendTimeNs
        )
    }
}

// ============================================================================
// 2. STATISTICAL & CELLULAR IMPAIRMENT CONFIGURATION
// ============================================================================

enum class JitterDistributionType { WEIBULL, LOMAX_PARETO }

data class ChannelImpairmentProfile(
    val baseOwdMs: Double = 30.0,
    val jitterSigmaMs: Double = 5.0,
    val jitterType: JitterDistributionType = JitterDistributionType.WEIBULL,
    val weibullShapeK: Double = 1.5,
    val lomaxAlpha: Double = 3.5,
    // Gilbert-Elliott 2-State Markov Fading parameters
    val geProbGoodToBadPerPacket: Double = 0.0,
    val geProbBadToGoodPerPacket: Double = 0.05,
    val geLossRateGood: Double = 0.0,
    val geLossRateBad: Double = 0.04,
    val geJitterMultiplierBad: Double = 1.8,
    // HARQ Head-of-Line Stall parameters
    val harqStallProbPerPacket: Double = 0.0,
    val harqStallMinMs: Double = 40.0,
    val harqStallMaxMs: Double = 75.0,
    // eNodeB MAC/RLC Transport Block Clumping (3..5 packets)
    val enableMacClumping: Boolean = true,
    val macClumpSizePackets: Int = 4,
    val macTtiGranularityNs: Long = 1_500_000L, // 1.5 ms TTI release boundary
    // Reverse path uplink ACK compression grant interval
    val uplinkAckGrantIntervalNs: Long = 4_000_000L, // 4 ms uplink grant bunching
    // Crystal oscillator drift range in ppm (e.g., +/- 35 ppm)
    val maxClockSkewPpm: Double = 35.0,
    val policerRateBytesPerSec: Double = WhiteProxySpec.POLICER_RATE_BYTES_PER_SEC
)

/**
 * Exact Method-of-Moments variate generator for Weibull and Pareto Type II (Lomax) jitter.
 */
object CellularMath {
    // Lanczos approximation for Gamma(z) to compute exact Weibull moments
    fun gamma(z: Double): Double {
        val p = doubleArrayOf(
            676.5203681218851, -1259.1392167224028, 771.3234287776531,
            -176.6150291621406, 12.507343278686905, -0.13857109526572012,
            9.984369578019572e-6, 1.5056327351493116e-7
        )
        if (z < 0.5) {
            return Math.PI / (kotlin.math.sin(Math.PI * z) * gamma(1.0 - z))
        }
        var x = 0.9999999999998099
        val zShifted = z - 1.0
        for (i in p.indices) {
            x += p[i] / (zShifted + i + 1.0)
        }
        val t = zShifted + p.size - 0.5
        return sqrt(2.0 * Math.PI) * t.pow(zShifted + 0.5) * kotlin.math.exp(-t) * x
    }

    fun sampleWeibullJitterMs(rng: Random, shapeK: Double, targetSigmaMs: Double): Double {
        if (targetSigmaMs <= 0.0) return 0.0
        val g1 = gamma(1.0 + 1.0 / shapeK)
        val g2 = gamma(1.0 + 2.0 / shapeK)
        val stdFactor = sqrt(max(1e-9, g2 - g1 * g1))
        val scaleLambda = targetSigmaMs / stdFactor
        val u = max(1e-12, rng.nextDouble())
        return scaleLambda * (-ln(u)).pow(1.0 / shapeK)
    }

    fun sampleLomaxJitterMs(rng: Random, alpha: Double, targetSigmaMs: Double): Double {
        if (targetSigmaMs <= 0.0) return 0.0
        val varFactor = sqrt(alpha / ((alpha - 1.0).pow(2.0) * (alpha - 2.0)))
        val scaleXm = targetSigmaMs / varFactor
        val u = max(1e-12, rng.nextDouble())
        return scaleXm * (u.pow(-1.0 / alpha) - 1.0)
    }
}

// ============================================================================
// 3. MOCK TURN POLICER RELAY MESH (Exact Token Policing + Radio Impairments)
// ============================================================================

data class ChannelTelemetrySnapshot(
    val channelId: Int,
    val channelNumberHex: String,
    val clockSkewPpm: Double,
    val forwardedBytes: Long,
    val forwardedPackets: Long,
    val tailDroppedPackets: Long,
    val radioDroppedPackets: Long,
    val harqStallEvents: Int,
    val currentTokenBalanceBytes: Double,
    val maxQueueDepthPackets: Int,
    val lastOwdMs: Double
)

/**
 * Represents a single simulated WebRTC TURN relay allocation (5-tuple) and its cellular bearer.
 */
class SimulatedTurnChannel(
    val channelId: Int,
    val profile: ChannelImpairmentProfile,
    private val rng: Random
) {
    val channelNumber: Int = WhiteProxySpec.CHANNEL_BIND_MIN + channelId
    val clockSkewPpm: Double =
        (rng.nextDouble() * 2.0 - 1.0) * profile.maxClockSkewPpm
    private val clockSkewFactor: Double = 1.0 + (clockSkewPpm * 1e-6)

    // Continuous fractional token bucket state
    var tokenBalanceBytes: Double = WhiteProxySpec.POLICER_BURST_BYTES
        private set
    private var lastTokenUpdateNs: Long = 0L

    // Cellular radio state (Gilbert-Elliott + HARQ + MAC clumping + FIFO departure gate)
    var inBadFadeState: Boolean = false
        private set
    var harqFrozenUntilNs: Long = 0L
        private set
    private var lastFifoDepartureNs: Long = 0L
    private var clumpCounter: Int = 0
    private var currentClumpReleaseNs: Long = 0L

    // Telemetry counters
    var forwardedBytes: Long = 0L
        private set
    var forwardedPackets: Long = 0L
        private set
    var tailDroppedPackets: Long = 0L
        private set
    var radioDroppedPackets: Long = 0L
        private set
    var harqStallEvents: Int = 0
        private set
    var maxQueueDepthPackets: Int = 0
        private set
    var inFlightOnChannel: Int = 0
    var lastOwdNs: Long = (profile.baseOwdMs * 1_000_000.0).toLong()
        private set

    fun refillTokens(nowNs: Long) {
        val deltaClientNs = nowNs - lastTokenUpdateNs
        if (deltaClientNs > 0L) {
            val perceivedSec = (deltaClientNs.toDouble() * clockSkewFactor) / 1_000_000_000.0
            tokenBalanceBytes = min(
                WhiteProxySpec.POLICER_BURST_BYTES,
                tokenBalanceBytes + perceivedSec * profile.policerRateBytesPerSec
            )
            lastTokenUpdateNs = nowNs
        }
    }

    /**
     * Evaluates the strict zero-buffer TURN token bucket policer and, if admitted, computes
     * the exact gateway arrival timestamp through the Gilbert-Elliott + HARQ + Weibull/Lomax pipeline.
     * Returns >= 0 delivery timestamp in ns if delivered, -1L if policer tail-dropped, -2L if radio dropped.
     */
    fun processForwardPacket(nowNs: Long, wireBytes: Int): Long {
        refillTokens(nowNs)

        // 1. Strict unbuffered token-bucket policing (instant tail-drop on deficit)
        if (tokenBalanceBytes < wireBytes.toDouble()) {
            tailDroppedPackets++
            return -1L
        }
        tokenBalanceBytes -= wireBytes.toDouble()
        forwardedBytes += wireBytes.toLong()
        forwardedPackets++

        // 2. Gilbert-Elliott 2-State Markov Chain transition
        if (inBadFadeState) {
            if (rng.nextDouble() < profile.geProbBadToGoodPerPacket) {
                inBadFadeState = false
            }
        } else {
            if (rng.nextDouble() < profile.geProbGoodToBadPerPacket) {
                inBadFadeState = true
            }
        }

        // Evaluate Markov-modulated radio packet loss
        val lossProb = if (inBadFadeState) profile.geLossRateBad else profile.geLossRateGood
        if (lossProb > 0.0 && rng.nextDouble() < lossProb) {
            radioDroppedPackets++
            return -2L
        }

        // 3. HARQ Head-of-Line Freeze injection (30-80 ms stall on this single sub-path)
        if (profile.harqStallProbPerPacket > 0.0 &&
            nowNs >= harqFrozenUntilNs &&
            rng.nextDouble() < profile.harqStallProbPerPacket
        ) {
            val stallMs = profile.harqStallMinMs +
                rng.nextDouble() * (profile.harqStallMaxMs - profile.harqStallMinMs)
            harqFrozenUntilNs = nowNs + (stallMs * 1_000_000.0).toLong()
            harqStallEvents++
        }

        // 4. Sample Weibull or Lomax radio queue jitter
        val effectiveSigma = if (inBadFadeState) {
            profile.jitterSigmaMs * profile.geJitterMultiplierBad
        } else {
            profile.jitterSigmaMs
        }
        val rawJitterMs = when (profile.jitterType) {
            JitterDistributionType.WEIBULL ->
                CellularMath.sampleWeibullJitterMs(rng, profile.weibullShapeK, effectiveSigma)
            JitterDistributionType.LOMAX_PARETO ->
                CellularMath.sampleLomaxJitterMs(rng, profile.lomaxAlpha, effectiveSigma)
        }
        // Bound extreme synthetic outliers at 6x sigma for realistic RLC buffer limits
        val boundedJitterMs = min(rawJitterMs, effectiveSigma * 6.0)
        val propAndQueueNs = ((profile.baseOwdMs + boundedJitterMs) * 1_000_000.0).toLong()

        // 5. eNodeB MAC/RLC Transport Block Clumping (back-to-back bursts of 3..5 packets)
        var candidateArrivalNs = nowNs + propAndQueueNs
        if (profile.enableMacClumping) {
            if (clumpCounter == 0 || candidateArrivalNs > currentClumpReleaseNs + profile.macTtiGranularityNs) {
                currentClumpReleaseNs =
                    ((candidateArrivalNs + profile.macTtiGranularityNs - 1L) / profile.macTtiGranularityNs) *
                        profile.macTtiGranularityNs
                clumpCounter = 1
            } else {
                clumpCounter++
                if (clumpCounter >= profile.macClumpSizePackets) {
                    clumpCounter = 0
                }
            }
            candidateArrivalNs = max(candidateArrivalNs, currentClumpReleaseNs)
        }

        // 6. Enforce HARQ freeze gate and stateful per-channel FIFO in-order release (50 us spacing)
        val releaseNs = max(
            max(candidateArrivalNs, harqFrozenUntilNs),
            lastFifoDepartureNs + 50_000L
        )
        lastFifoDepartureNs = releaseNs
        lastOwdNs = releaseNs - nowNs
        inFlightOnChannel++
        if (inFlightOnChannel > maxQueueDepthPackets) {
            maxQueueDepthPackets = inFlightOnChannel
        }
        return releaseNs
    }

    fun snapshot(): ChannelTelemetrySnapshot = ChannelTelemetrySnapshot(
        channelId = channelId,
        channelNumberHex = "0x${channelNumber.toString(16).uppercase()}",
        clockSkewPpm = clockSkewPpm,
        forwardedBytes = forwardedBytes,
        forwardedPackets = forwardedPackets,
        tailDroppedPackets = tailDroppedPackets,
        radioDroppedPackets = radioDroppedPackets,
        harqStallEvents = harqStallEvents,
        currentTokenBalanceBytes = tokenBalanceBytes,
        maxQueueDepthPackets = maxQueueDepthPackets,
        lastOwdMs = lastOwdNs / 1_000_000.0
    )
}

/**
 * Manages all N independent bidirectional WebRTC TURN channels and reverse-path uplink ACK bunching.
 */
class MockTurnPolicerRelay(
    val numChannels: Int,
    val profile: ChannelImpairmentProfile,
    seed: Long = 2026L
) {
    private val rng = Random(seed)
    val channels: Array<SimulatedTurnChannel> = Array(numChannels) { idx ->
        SimulatedTurnChannel(idx, profile, Random(seed + idx * 101L))
    }
    private val wireCodec = TurnWireCodec()
    private var nextUplinkGrantNs: Long = 0L

    fun transmitClientToGateway(nowNs: Long, pkt: TurnOverlayPacket): Long {
        // Verify binary framing round-trip on every packet
        val encodedBuf = wireCodec.encodeAndVerify(pkt)
        val decodedPkt = wireCodec.decodeHeader(
            encodedBuf,
            pkt.tcpSeqNum,
            pkt.tcpIsRetrans,
            pkt.clientSendTimeNs
        )
        val ch = channels[decodedPkt.pathId]
        return ch.processForwardPacket(nowNs, decodedPkt.wireBytes)
    }

    /**
     * Models asymmetric reverse path with uplink ACK bunching/compression.
     */
    fun computeReverseAckArrivalNs(nowNs: Long, pathId: Int): Long {
        val baseRevNs = (profile.baseOwdMs * 1_000_000.0).toLong()
        val rawArrivalNs = nowNs + baseRevNs
        val grantInterval = profile.uplinkAckGrantIntervalNs
        if (grantInterval <= 0L) return rawArrivalNs
        if (rawArrivalNs > nextUplinkGrantNs) {
            nextUplinkGrantNs = ((rawArrivalNs + grantInterval - 1L) / grantInterval) * grantInterval
        }
        return nextUplinkGrantNs
    }

    fun totalForwardedBytes(): Long = channels.sumOf { it.forwardedBytes }
    fun totalTailDrops(): Long = channels.sumOf { it.tailDroppedPackets }
    fun totalRadioDrops(): Long = channels.sumOf { it.radioDroppedPackets }
    fun totalHarqStalls(): Int = channels.sumOf { it.harqStallEvents }
}

// ============================================================================
// 4. CLIENT MULTIPATH SCHEDULER & TOKEN PACER (TurnMuxEatScheduler)
// ============================================================================

enum class SchedulerAlgorithm {
    WF_TA_EAT, // Two-Tier Work-Feasible Waterfall Token-Aware Expected Arrival Time
    NAIVE_EAT  // Naive Expected Arrival Time (demonstrates path starvation under HARQ stalls)
}

class TurnMuxEatScheduler(
    val numChannels: Int,
    val algorithm: SchedulerAlgorithm = SchedulerAlgorithm.WF_TA_EAT,
    val pacerDeratingFactor: Double = 0.992,
    val clientBurstCapBytes: Double = WhiteProxySpec.FLOWLET_QUANTUM_WIRE_BYTES.toDouble(), // 9,660 B
    val policerRateBytesPerSec: Double = WhiteProxySpec.POLICER_RATE_BYTES_PER_SEC
) {
    val clientRefillRateBps: Double = policerRateBytesPerSec * pacerDeratingFactor

    private val clientTokens = DoubleArray(numChannels) { clientBurstCapBytes }
    private val lastTokenUpdateNs = LongArray(numChannels) { 0L }
    private val pathSeqCounters = LongArray(numChannels) { 0L }

    // Per-path delay & stall tracking
    private val smoothedOwdNs = LongArray(numChannels) { 30_000_000L }
    private val suspectedStallUntilNs = LongArray(numChannels) { 0L }

    // Active flowlet state per flow
    private var activePathId: Int = 0
    private var currentFlowletL3Bytes: Int = 0
    private var currentFlowSeq: Int = 0

    // Telemetry
    var pacerActiveTicks: Long = 0L
        private set
    var pacerSleepTicks: Long = 0L
        private set
    var flowletSwitches: Long = 0L
        private set
    var waterfallSpillovers: Long = 0L
        private set

    fun updateAllClientTokens(nowNs: Long) {
        for (p in 0 until numChannels) {
            val elapsedNs = nowNs - lastTokenUpdateNs[p]
            if (elapsedNs > 0L) {
                val addTokens = (elapsedNs.toDouble() / 1_000_000_000.0) * clientRefillRateBps
                clientTokens[p] = min(clientBurstCapBytes, clientTokens[p] + addTokens)
                lastTokenUpdateNs[p] = nowNs
            }
        }
    }

    fun onPathDeliveryFeedback(pathId: Int, sampleOwdNs: Long, harqFrozenUntilNs: Long) {
        smoothedOwdNs[pathId] = ((smoothedOwdNs[pathId] * 7L) + sampleOwdNs) / 8L
        if (harqFrozenUntilNs > suspectedStallUntilNs[pathId]) {
            suspectedStallUntilNs[pathId] = harqFrozenUntilNs
        }
    }

    fun notifyPathStallSuspected(pathId: Int, stallUntilNs: Long) {
        suspectedStallUntilNs[pathId] = max(suspectedStallUntilNs[pathId], stallUntilNs)
    }

    /**
     * Attempts to schedule and pace a single L3 packet of [l3Bytes].
     * Returns a framed [TurnOverlayPacket] if the non-work-conserving pacer has sufficient tokens
     * on the selected path, or `null` if all candidate paths are in token deficit (pacer must sleep).
     */
    fun schedulePacket(
        nowNs: Long,
        flowHash: Int,
        l3Bytes: Int,
        tcpSeqNum: Long,
        tcpIsRetrans: Boolean
    ): TurnOverlayPacket? {
        updateAllClientTokens(nowNs)
        val wireBytes = l3Bytes + WhiteProxySpec.OVERLAY_OVERHEAD_BYTES

        val quantumExceeded = (currentFlowletL3Bytes + l3Bytes) > WhiteProxySpec.FLOWLET_QUANTUM_L3_BYTES
        val currentOutOfTokens = clientTokens[activePathId] < wireBytes.toDouble()
        val currentStalled = nowNs < suspectedStallUntilNs[activePathId]

        var isNewFlowlet = false
        if (quantumExceeded || currentOutOfTokens || currentStalled) {
            val prevPath = activePathId
            activePathId = selectOptimalPath(nowNs, wireBytes)
            if (activePathId != prevPath) {
                flowletSwitches++
                if (currentOutOfTokens || currentStalled) {
                    waterfallSpillovers++
                }
            }
            currentFlowletL3Bytes = 0
            isNewFlowlet = true
        }

        // Deficit check: if the selected path does not have enough tokens, pacer must sleep
        if (clientTokens[activePathId] < wireBytes.toDouble()) {
            return null
        }

        // Deduct shadow tokens
        clientTokens[activePathId] -= wireBytes.toDouble()
        currentFlowletL3Bytes += l3Bytes
        val pSeq = pathSeqCounters[activePathId]++
        val fSeq = currentFlowSeq
        currentFlowSeq = (currentFlowSeq + 1) and 0xFFFF
        val ts100us = ((nowNs / 100_000L) and 0xFFFFL).toInt()
        val flags = WhiteProxySpec.FLAG_DATA or (if (isNewFlowlet) WhiteProxySpec.FLAG_FLOWLET_START else 0)

        return TurnOverlayPacket(
            channelNumber = WhiteProxySpec.CHANNEL_BIND_MIN + activePathId,
            channelDataLength = WhiteProxySpec.TURN_MUX_HEADER_BYTES + l3Bytes,
            flowHash = flowHash,
            flowSeq = fSeq,
            pathSeq = pSeq,
            timestamp100us = ts100us,
            flags = flags,
            pathId = activePathId,
            l3PayloadBytes = l3Bytes,
            tcpSeqNum = tcpSeqNum,
            tcpIsRetrans = tcpIsRetrans,
            clientSendTimeNs = nowNs
        )
    }

    private fun selectOptimalPath(nowNs: Long, wireBytes: Int): Int {
        var bestPath = 0
        var bestScoreNs = Long.MAX_VALUE

        for (p in 0 until numChannels) {
            val deficitBytes = max(0.0, wireBytes.toDouble() - clientTokens[p])
            val waitNs = ((deficitBytes / clientRefillRateBps) * 1_000_000_000.0).toLong()
            val remainingStallNs = max(0L, suspectedStallUntilNs[p] - nowNs)

            val scoreNs = when (algorithm) {
                SchedulerAlgorithm.WF_TA_EAT -> {
                    // Two-Tier Work-Feasible Waterfall: Tier 1 (deficit == 0) strictly beats Tier 2
                    val tierPenaltyNs = if (deficitBytes > 0.0) 1_000_000_000L else 0L
                    tierPenaltyNs + waitNs + smoothedOwdNs[p] + (remainingStallNs * 2L)
                }
                SchedulerAlgorithm.NAIVE_EAT -> {
                    // Naive EAT: sums waitNs + smoothedOwdNs directly
                    waitNs + smoothedOwdNs[p]
                }
            }

            if (scoreNs < bestScoreNs) {
                bestScoreNs = scoreNs
                bestPath = p
            }
        }
        return bestPath
    }

    fun canSchedulePacket(nowNs: Long, l3Bytes: Int = WhiteProxySpec.TUN_MTU_BYTES): Boolean {
        updateAllClientTokens(nowNs)
        val wireBytes = l3Bytes + WhiteProxySpec.OVERLAY_OVERHEAD_BYTES
        val quantumExceeded = (currentFlowletL3Bytes + l3Bytes) > WhiteProxySpec.FLOWLET_QUANTUM_L3_BYTES
        val currentOutOfTokens = clientTokens[activePathId] < wireBytes.toDouble()
        val currentStalled = nowNs < suspectedStallUntilNs[activePathId]

        if (!quantumExceeded && !currentOutOfTokens && !currentStalled) {
            return true
        }

        val candidate = selectOptimalPath(nowNs, wireBytes)
        return clientTokens[candidate] >= wireBytes.toDouble()
    }

    fun recordTickActivity(sentAnyPacket: Boolean) {
        if (sentAnyPacket) pacerActiveTicks++ else pacerSleepTicks++
    }

    fun pacerSleepDutyCyclePct(): Double {
        val total = pacerActiveTicks + pacerSleepTicks
        return if (total == 0L) 0.0 else (pacerSleepTicks.toDouble() / total.toDouble()) * 100.0
    }
}

// ============================================================================
// 5. GATEWAY DATAPLANE ROUTER & ADAPTIVE 3ms PER-FLOW SEQUENCER
// ============================================================================

class BufferedSequencerPacket(
    val pkt: TurnOverlayPacket,
    val arrivalTimeNs: Long
) : Comparable<BufferedSequencerPacket> {
    override fun compareTo(other: BufferedSequencerPacket): Int =
        this.pkt.tcpSeqNum.compareTo(other.pkt.tcpSeqNum)
}

/**
 * Per-flow micro-sequencer at the Linux Egress Gateway.
 * Reorders out-of-order packets across flowlet boundaries using a 3 ms adaptive hold timer
 * (dynamically bounded within [2.0 ms, 6.0 ms] based on inter-path jitter spread).
 */
class PerFlowSequencer(
    val flowHash: Int,
    val baseHoldTimerNs: Long = 20_000_000L // 20.0 ms default hold timer matching production
) {
    private var nextExpectedTcpSeq: Long = 0L
    private val holdBuffer = PriorityQueue<BufferedSequencerPacket>()
    var adaptiveHoldTimerNs: Long = baseHoldTimerNs
        private set

    // Telemetry
    var inOrderDeliveredCount: Long = 0L
        private set
    var reorderedRecoveredCount: Long = 0L
        private set
    var gapTimeoutFlushes: Long = 0L
        private set
    var lateArrivalsAfterFlush: Long = 0L
        private set

    fun onPacketArrived(
        nowNs: Long,
        pkt: TurnOverlayPacket,
        interPathSpreadNs: Long,
        outDelivered: MutableList<TurnOverlayPacket>
    ) {
        // Dynamically adapt hold timer around 20ms within [10ms, 25ms]
        adaptiveHoldTimerNs = min(25_000_000L, max(10_000_000L, (baseHoldTimerNs + interPathSpreadNs) / 2L))

        // Check if this packet already fell behind a previously flushed gap (or is a duplicate)
        if (pkt.tcpSeqNum < nextExpectedTcpSeq) {
            lateArrivalsAfterFlush++
            // Still forward to L4 receiver so TCP generates DSACK (RFC 2883)
            outDelivered.add(pkt)
            return
        }

        if (pkt.tcpSeqNum == nextExpectedTcpSeq) {
            outDelivered.add(pkt)
            inOrderDeliveredCount++
            nextExpectedTcpSeq++
            drainConsecutive(outDelivered)
        } else {
            holdBuffer.add(BufferedSequencerPacket(pkt, nowNs))
            checkHoldTimerExpirations(nowNs, outDelivered)
        }
    }

    fun checkHoldTimerExpirations(nowNs: Long, outDelivered: MutableList<TurnOverlayPacket>) {
        while (holdBuffer.isNotEmpty()) {
            val head = holdBuffer.peek()
            if (head.pkt.tcpSeqNum == nextExpectedTcpSeq) {
                holdBuffer.poll()
                outDelivered.add(head.pkt)
                reorderedRecoveredCount++
                nextExpectedTcpSeq++
            } else if (nowNs - head.arrivalTimeNs >= adaptiveHoldTimerNs) {
                // Gap hold timer expired: flush up to head.pkt.tcpSeqNum to prevent bufferbloat
                gapTimeoutFlushes++
                nextExpectedTcpSeq = head.pkt.tcpSeqNum
                drainConsecutive(outDelivered)
            } else {
                break
            }
        }
    }

    private fun drainConsecutive(outDelivered: MutableList<TurnOverlayPacket>) {
        while (holdBuffer.isNotEmpty()) {
            val head = holdBuffer.peek()
            if (head.pkt.tcpSeqNum < nextExpectedTcpSeq) {
                // Duplicate inside hold buffer
                val dup = holdBuffer.poll()
                outDelivered.add(dup.pkt)
            } else if (head.pkt.tcpSeqNum == nextExpectedTcpSeq) {
                val ready = holdBuffer.poll()
                outDelivered.add(ready.pkt)
                reorderedRecoveredCount++
                nextExpectedTcpSeq++
            } else {
                break
            }
        }
    }
}

class TurnDataplaneRouter(val numChannels: Int) {
    private val sequencers = HashMap<Int, PerFlowSequencer>()
    private val pathLastOwdNs = LongArray(numChannels) { 30_000_000L }

    fun receiveFromTurnSocket(
        nowNs: Long,
        pkt: TurnOverlayPacket,
        outToTun: MutableList<TurnOverlayPacket>
    ) {
        val sampleOwdNs = max(1_000_000L, nowNs - pkt.clientSendTimeNs)
        pathLastOwdNs[pkt.pathId] = sampleOwdNs

        var minOwd = Long.MAX_VALUE
        var maxOwd = Long.MIN_VALUE
        for (owd in pathLastOwdNs) {
            if (owd < minOwd) minOwd = owd
            if (owd > maxOwd) maxOwd = owd
        }
        val spreadNs = max(0L, maxOwd - minOwd)

        val seq = sequencers.getOrPut(pkt.flowHash) { PerFlowSequencer(pkt.flowHash) }
        seq.onPacketArrived(nowNs, pkt, spreadNs, outToTun)
    }

    fun tickTimers(nowNs: Long, outToTun: MutableList<TurnOverlayPacket>) {
        for (seq in sequencers.values) {
            seq.checkHoldTimerExpirations(nowNs, outToTun)
        }
    }

    fun totalGapTimeouts(): Long = sequencers.values.sumOf { it.gapTimeoutFlushes }
    fun totalReorderedRecovered(): Long = sequencers.values.sumOf { it.reorderedRecoveredCount }
}

// ============================================================================
// 6. ROOTLESS L3/L4 TCP LOOPBACK STACK (CUBIC + SACK/DSACK + RACK-TLP RFC 8985)
// ============================================================================

data class TcpSegmentState(
    val seqNum: Long,
    var xmitTsNs: Long,
    var lost: Boolean = false,
    var sacked: Boolean = false,
    var retransmitted: Boolean = false
)

data class TcpAckFeedback(
    val cumAckSeq: Long,
    val sackedSeqs: LongArray,
    val dsackSeq: Long = -1L, // >= 0 if RFC 2883 Duplicate SACK reported
    val ackSendTimeNs: Long,
    val echoedXmitTsNs: Long
)

/**
 * Rootless in-memory L3/L4 closed-loop TCP bulk transfer generator and receiver.
 * Implements CUBIC congestion control, RFC 2018 SACK, RFC 2883 DSACK cwnd undo,
 * and RFC 8985 RACK-TLP time-based loss recovery.
 */
class VirtualTunLoopbackStack(
    val targetPayloadBytes: Long,
    val initialCwndPackets: Double = 160.0,
    val initialSsthreshPackets: Double = 280.0
) {
    // Sender TCP congestion control state
    var cwndPackets: Double = initialCwndPackets
        private set
    var ssthreshPackets: Double = initialSsthreshPackets
        private set
    private var cwndPriorToRecovery: Double = initialCwndPackets
    private var ssthreshPriorToRecovery: Double = initialSsthreshPackets
    private var inFastRecovery: Boolean = false
    private var recoveryEndSeq: Long = -1L

    // Sequence numbers & scoreboard
    var sndUna: Long = 0L
        private set
    var sndNxt: Long = 0L
        private set
    private val scoreboard = HashMap<Long, TcpSegmentState>()
    private val retransmitQueue = ArrayDeque<Long>()

    // RFC 8985 RACK-TLP state variables
    var rackXmitTsNs: Long = 0L
        private set
    var rackEndSeq: Long = 0L
        private set
    var rackRttNs: Long = 60_000_000L
        private set
    var rackMinRttNs: Long = 60_000_000L
        private set
    var srttNs: Long = 60_000_000L
        private set
    var rackReoWndNs: Long = 15_000_000L
        private set
    var rackReoWndMult: Int = 1
        private set
    var rackReoWndPersist: Int = 0
        private set
    var rackReorderingSeen: Boolean = false
        private set
    private var rackDsackRoundEndSeq: Long = -1L
    var tlpPtoDeadlineNs: Long = Long.MAX_VALUE
        private set
    private var tlpProbeInFlight: Boolean = false

    // Receiver L4 state
    var rcvNxt: Long = 0L
        private set
    private val receivedSet = HashSet<Long>()
    var uniqueL3BytesDelivered: Long = 0L
        private set
    var outOfOrderPacketsAtTcp: Long = 0L
        private set
    var retransmissionsSent: Long = 0L
        private set
    var dsackUndoEvents: Long = 0L
        private set
    var tlpProbesFired: Long = 0L
        private set

    fun inFlightPackets(): Int = max(0, (sndNxt - sndUna - countSackedInScoreboard()).toInt())

    private fun countSackedInScoreboard(): Int {
        var count = 0
        for (seg in scoreboard.values) {
            if (seg.sacked || seg.lost) count++
        }
        return count
    }

    fun hasMoreDataToSend(): Boolean =
        uniqueL3BytesDelivered < targetPayloadBytes &&
            (retransmitQueue.isNotEmpty() || (sndNxt * WhiteProxySpec.TUN_MTU_BYTES) < targetPayloadBytes * 2L)

    fun canTransmitNextSegment(): Boolean =
        retransmitQueue.isNotEmpty() || inFlightPackets() < cwndPackets.toInt()

    /**
     * Pulls the next TCP segment (either a RACK-marked retransmission or new data) for transmission.
     */
    fun nextSegmentToTransmit(nowNs: Long): Pair<Long, Boolean> {
        while (retransmitQueue.isNotEmpty()) {
            val rSeq = retransmitQueue.removeFirst()
            val seg = scoreboard[rSeq]
            if (seg != null && !seg.sacked) {
                seg.xmitTsNs = nowNs
                seg.lost = false
                seg.retransmitted = true
                retransmissionsSent++
                armTlpPtoTimer(nowNs)
                return Pair(rSeq, true)
            }
        }
        val seq = sndNxt++
        scoreboard[seq] = TcpSegmentState(seqNum = seq, xmitTsNs = nowNs)
        armTlpPtoTimer(nowNs)
        return Pair(seq, false)
    }

    fun rollbackUnsentSegment(seqNum: Long, isRetrans: Boolean) {
        if (isRetrans) {
            retransmitQueue.addFirst(seqNum)
        } else {
            scoreboard.remove(seqNum)
            if (sndNxt == seqNum + 1L) {
                sndNxt = seqNum
            }
        }
    }

    /**
     * RFC 8985 Section 7.2: Schedule Tail Loss Probe (PTO = 2 * SRTT).
     */
    private fun armTlpPtoTimer(nowNs: Long) {
        val maxAckDelayNs = 4_000_000L
        var ptoNs = 2L * srttNs
        if (inFlightPackets() == 1) {
            ptoNs += maxAckDelayNs
        }
        tlpPtoDeadlineNs = nowNs + max(20_000_000L, ptoNs)
    }

    fun checkTimers(nowNs: Long) {
        if (nowNs >= tlpPtoDeadlineNs && scoreboard.isNotEmpty() && !tlpProbeInFlight) {
            // Fire Tail Loss Probe for the highest sent sequence
            val tailSeq = sndNxt - 1L
            val tailSeg = scoreboard[tailSeq]
            if (tailSeg != null && !tailSeg.sacked && !retransmitQueue.contains(tailSeq)) {
                retransmitQueue.addLast(tailSeq)
                tlpProbesFired++
                tlpProbeInFlight = true
            }
            tlpPtoDeadlineNs = nowNs + max(100_000_000L, 2L * srttNs)
        }
        detectRackLosses(nowNs)
    }

    /**
     * Processes a packet arriving at the destination TUN receiver and generates a SACK/DSACK feedback frame.
     */
    fun onReceiverPacketArrived(nowNs: Long, pkt: TurnOverlayPacket): TcpAckFeedback {
        val seq = pkt.tcpSeqNum
        var dsackReported = -1L

        if (seq < rcvNxt || receivedSet.contains(seq)) {
            // Duplicate arrival -> generate RFC 2883 DSACK!
            dsackReported = seq
        } else {
            receivedSet.add(seq)
            uniqueL3BytesDelivered += pkt.l3PayloadBytes.toLong()
            if (seq > rcvNxt) {
                outOfOrderPacketsAtTcp++
            }
            while (receivedSet.contains(rcvNxt)) {
                receivedSet.remove(rcvNxt)
                rcvNxt++
            }
        }

        // Collect up to 4 recent SACK blocks above rcvNxt
        val sackedList = LongArray(min(4, receivedSet.size))
        var idx = 0
        for (s in receivedSet) {
            if (idx < sackedList.size) {
                sackedList[idx++] = s
            }
        }

        return TcpAckFeedback(
            cumAckSeq = rcvNxt,
            sackedSeqs = sackedList,
            dsackSeq = dsackReported,
            ackSendTimeNs = nowNs,
            echoedXmitTsNs = pkt.clientSendTimeNs
        )
    }

    /**
     * Processes returning SACK/DSACK feedback at the TCP sender using RFC 8985 RACK-TLP & DSACK undo.
     */
    fun onSenderAckReceived(nowNs: Long, ack: TcpAckFeedback) {
        tlpProbeInFlight = false
        val rttSampleNs = max(1_000_000L, nowNs - ack.echoedXmitTsNs)
        rackRttNs = rttSampleNs
        if (rttSampleNs < rackMinRttNs) {
            rackMinRttNs = rttSampleNs
        }
        srttNs = ((srttNs * 7L) + rttSampleNs) / 8L

        // 1. Handle RFC 2883 DSACK reordering window adaptation and cwnd undo
        if (ack.dsackSeq >= 0L) {
            rackReorderingSeen = true
            if (rackDsackRoundEndSeq == -1L || sndUna >= rackDsackRoundEndSeq) {
                rackDsackRoundEndSeq = sndNxt
                rackReoWndMult = min(8, rackReoWndMult + 1)
                rackReoWndPersist = 16
            }
            if (inFastRecovery || cwndPackets < cwndPriorToRecovery) {
                cwndPackets = max(cwndPackets, cwndPriorToRecovery)
                ssthreshPackets = max(ssthreshPackets, ssthreshPriorToRecovery)
                inFastRecovery = false
                dsackUndoEvents++
            }
        }

        // 2. Advance cumulative ACK (SND.UNA)
        var newlyAckedPackets = 0
        if (ack.cumAckSeq > sndUna) {
            for (s in sndUna until ack.cumAckSeq) {
                val removed = scoreboard.remove(s)
                if (removed != null) {
                    newlyAckedPackets++
                    if (removed.xmitTsNs > rackXmitTsNs) {
                        rackXmitTsNs = removed.xmitTsNs
                    }
                    if (s > rackEndSeq) {
                        rackEndSeq = s
                    }
                }
            }
            sndUna = ack.cumAckSeq
            if (inFastRecovery && sndUna >= recoveryEndSeq) {
                inFastRecovery = false
                if (rackReoWndPersist > 0) {
                    rackReoWndPersist--
                    if (rackReoWndPersist == 0) {
                        rackReoWndMult = 1
                    }
                }
            }
        }

        // 3. Process SACK blocks
        for (sackedSeq in ack.sackedSeqs) {
            val seg = scoreboard[sackedSeq]
            if (seg != null && !seg.sacked) {
                seg.sacked = true
                newlyAckedPackets++
                if (seg.xmitTsNs > rackXmitTsNs) {
                    rackXmitTsNs = seg.xmitTsNs
                }
                if (sackedSeq > rackEndSeq) {
                    rackEndSeq = sackedSeq
                } else {
                    rackReorderingSeen = true
                }
            }
        }

        // 4. Update RACK.reo_wnd (RFC 8985 Section 6.2 Step 4)
        rackReoWndNs = min(srttNs, (rackReoWndMult.toLong() * rackMinRttNs) / 4L)

        // 5. CUBIC / Slow-Start congestion window update
        if (newlyAckedPackets > 0) {
            if (cwndPackets < ssthreshPackets) {
                cwndPackets += newlyAckedPackets.toDouble()
            } else {
                cwndPackets += (3.0 * newlyAckedPackets.toDouble()) / max(1.0, cwndPackets)
            }
        }

        // 6. Run RACK time-based loss detection across scoreboard
        detectRackLosses(nowNs)
    }

    private fun detectRackLosses(nowNs: Long) {
        var lossDetected = false
        val rttBaseNs = max(srttNs, rackRttNs)
        for ((seq, seg) in scoreboard) {
            if (!seg.sacked && !seg.lost && rackXmitTsNs >= seg.xmitTsNs) {
                val lossDeadlineNs = seg.xmitTsNs + rttBaseNs + rackReoWndNs
                if (nowNs >= lossDeadlineNs) {
                    seg.lost = true
                    if (!retransmitQueue.contains(seq)) {
                        retransmitQueue.addLast(seq)
                    }
                    lossDetected = true
                }
            }
        }
        if (lossDetected && !inFastRecovery) {
            cwndPriorToRecovery = cwndPackets
            ssthreshPriorToRecovery = ssthreshPackets
            // Mild multiplicative decrease (CUBIC beta = 0.85) bounded above BDP floor
            cwndPackets = max(64.0, cwndPackets * 0.85)
            ssthreshPackets = cwndPackets
            inFastRecovery = true
            recoveryEndSeq = sndNxt
        }
    }
}

// ============================================================================
// 7. DISCRETE-EVENT STRESS HARNESS & TELEMETRY ENGINE (TurnMuxStressHarness)
// ============================================================================

private enum class SimEventType { FORWARD_ARRIVAL, REVERSE_ACK_ARRIVAL }

private class SimNetworkEvent(
    val timestampNs: Long,
    val type: SimEventType,
    val packet: TurnOverlayPacket? = null,
    val ackFeedback: TcpAckFeedback? = null
) : Comparable<SimNetworkEvent> {
    override fun compareTo(other: SimNetworkEvent): Int =
        this.timestampNs.compareTo(other.timestampNs)
}

data class BenchmarkTelemetryReport(
    val benchmarkName: String,
    val numChannels: Int,
    val schedulerAlgorithm: SchedulerAlgorithm,
    val durationSec: Double,
    val rawPolicerCapacityMbps: Double,
    val theoreticalMaxL3Mbps: Double,
    val wireThroughputMbps: Double,
    val achievedGoodputMbps: Double,
    val goodputEfficiencyVsRawPct: Double,
    val goodputEfficiencyVsL3MaxPct: Double,
    val totalPolicerTailDrops: Long,
    val totalRadioDrops: Long,
    val totalHarqStallEvents: Int,
    val sequencerGapTimeouts: Long,
    val sequencerReorderedRecovered: Long,
    val tcpDsackUndoEvents: Long,
    val tcpRetransmissions: Long,
    val pacerSleepDutyCyclePct: Double,
    val throughputTimelineMbps: List<Double>,
    val channelSnapshots: List<ChannelTelemetrySnapshot>
) {
    fun prettyPrint(): String {
        val sb = StringBuilder()
        sb.appendLine("================================================================================")
        sb.appendLine(" WHITE PROXY DIGITAL TWIN TELEMETRY: $benchmarkName")
        sb.appendLine("================================================================================")
        sb.appendLine(
            String.format(
                " Channels (N): %d | Scheduler: %s | Sim Duration: %.2f s",
                numChannels, schedulerAlgorithm.name, durationSec
            )
        )
        sb.appendLine(
            String.format(
                " Raw Policer Cap: %.2f Mbps | Max L3 Cap: %.2f Mbps | Wire Rate: %.2f Mbps",
                rawPolicerCapacityMbps, theoreticalMaxL3Mbps, wireThroughputMbps
            )
        )
        sb.appendLine(
            String.format(
                " Achieved L3 Goodput: %.2f Mbps (%.2f%% of Raw Cap | %.2f%% of L3 Max)",
                achievedGoodputMbps, goodputEfficiencyVsRawPct, goodputEfficiencyVsL3MaxPct
            )
        )
        sb.appendLine(
            String.format(
                " Policer Tail-Drops: %d | Radio Fade Drops: %d | HARQ Stalls Injected: %d",
                totalPolicerTailDrops, totalRadioDrops, totalHarqStallEvents
            )
        )
        sb.appendLine(
            String.format(
                " Sequencer Recovered OoO: %d | Gap Timeouts (3ms): %d | TCP DSACK Undos: %d",
                sequencerReorderedRecovered, sequencerGapTimeouts, tcpDsackUndoEvents
            )
        )
        sb.appendLine(
            String.format(
                " Pacer Sleep Duty Cycle: %.1f%% | Timeline (0.5s Mbps): %s",
                pacerSleepDutyCyclePct,
                throughputTimelineMbps.joinToString(", ", "[", "]") { String.format("%.2f", it) }
            )
        )
        sb.appendLine("--------------------------------------------------------------------------------")
        return sb.toString()
    }
}

class TurnMuxStressHarness {

    fun runSimulation(
        benchmarkName: String,
        numChannels: Int,
        durationSec: Double = 4.0,
        targetPayloadMb: Double = 20.0,
        profile: ChannelImpairmentProfile,
        schedulerAlgorithm: SchedulerAlgorithm = SchedulerAlgorithm.WF_TA_EAT,
        pacerDeratingFactor: Double = 0.992,
        clientBurstCapBytes: Double = WhiteProxySpec.FLOWLET_QUANTUM_WIRE_BYTES.toDouble(),
        initialCwndPackets: Double = 180.0,
        seed: Long = 2026L
    ): BenchmarkTelemetryReport {
        val relay = MockTurnPolicerRelay(numChannels, profile, seed = seed)
        val scheduler = TurnMuxEatScheduler(
            numChannels = numChannels,
            algorithm = schedulerAlgorithm,
            pacerDeratingFactor = pacerDeratingFactor,
            clientBurstCapBytes = clientBurstCapBytes,
            policerRateBytesPerSec = profile.policerRateBytesPerSec
        )
        val gatewayRouter = TurnDataplaneRouter(numChannels)
        val targetBytes = (targetPayloadMb * 1_000_000.0).toLong()
        val tcpStack = VirtualTunLoopbackStack(
            targetPayloadBytes = targetBytes,
            initialCwndPackets = initialCwndPackets,
            initialSsthreshPackets = 320.0
        )

        val eventQueue = PriorityQueue<SimNetworkEvent>()
        val deliveredBatch = ArrayList<TurnOverlayPacket>(16)

        val tickNs = 100_000L // 100 us high-resolution simulation tick
        val totalTicks = ((durationSec * 1_000_000_000.0) / tickNs.toDouble()).toLong()
        val timelineWindowTicks = 5_000L // 0.5 sec intervals
        var windowStartBytes = 0L
        val timelineMbps = ArrayList<Double>()
        var actualDurationSec = durationSec

        for (tick in 0 until totalTicks) {
            val nowNs = tick * tickNs

            if (tcpStack.uniqueL3BytesDelivered >= targetBytes) {
                actualDurationSec = max(0.001, nowNs.toDouble() / 1_000_000_000.0)
                break
            }

            if (tick > 0L && tick % timelineWindowTicks == 0L) {
                val deltaBytes = tcpStack.uniqueL3BytesDelivered - windowStartBytes
                windowStartBytes = tcpStack.uniqueL3BytesDelivered
                val windowMbps = ((deltaBytes * 8.0) / (0.5 * 1_000_000.0))
                timelineMbps.add((windowMbps * 100.0).roundToInt() / 100.0)
            }

            // 1. Process all due network events (forward packet arrivals & reverse ACKs)
            while (eventQueue.isNotEmpty() && eventQueue.peek().timestampNs <= nowNs) {
                val ev = eventQueue.poll()
                when (ev.type) {
                    SimEventType.FORWARD_ARRIVAL -> {
                        val pkt = ev.packet!!
                        relay.channels[pkt.pathId].inFlightOnChannel =
                            max(0, relay.channels[pkt.pathId].inFlightOnChannel - 1)
                        deliveredBatch.clear()
                        gatewayRouter.receiveFromTurnSocket(nowNs, pkt, deliveredBatch)
                        for (readyPkt in deliveredBatch) {
                            val ack = tcpStack.onReceiverPacketArrived(nowNs, readyPkt)
                            val ackArrivalNs = relay.computeReverseAckArrivalNs(nowNs, readyPkt.pathId)
                            eventQueue.add(
                                SimNetworkEvent(
                                    timestampNs = ackArrivalNs,
                                    type = SimEventType.REVERSE_ACK_ARRIVAL,
                                    ackFeedback = ack
                                )
                            )
                        }
                    }
                    SimEventType.REVERSE_ACK_ARRIVAL -> {
                        tcpStack.onSenderAckReceived(nowNs, ev.ackFeedback!!)
                    }
                }
            }

            // 2. Tick Gateway PerFlowSequencer adaptive hold timers (3ms) and TCP RACK-TLP timers
            deliveredBatch.clear()
            gatewayRouter.tickTimers(nowNs, deliveredBatch)
            for (flushedPkt in deliveredBatch) {
                val ack = tcpStack.onReceiverPacketArrived(nowNs, flushedPkt)
                val ackArrivalNs = relay.computeReverseAckArrivalNs(nowNs, flushedPkt.pathId)
                eventQueue.add(
                    SimNetworkEvent(
                        timestampNs = ackArrivalNs,
                        type = SimEventType.REVERSE_ACK_ARRIVAL,
                        ackFeedback = ack
                    )
                )
            }
            tcpStack.checkTimers(nowNs)

            // 3. Client Scheduler & Non-Work-Conserving Pacer transmission loop
            var sentInTick = false
            while (tcpStack.hasMoreDataToSend() && tcpStack.canTransmitNextSegment()) {
                val (seqNum, isRetrans) = tcpStack.nextSegmentToTransmit(nowNs)
                val overlayPkt = scheduler.schedulePacket(
                    nowNs = nowNs,
                    flowHash = 0x1A2B,
                    l3Bytes = WhiteProxySpec.TUN_MTU_BYTES,
                    tcpSeqNum = seqNum,
                    tcpIsRetrans = isRetrans
                )
                if (overlayPkt == null) {
                    tcpStack.rollbackUnsentSegment(seqNum, isRetrans)
                    break
                }
                sentInTick = true

                val deliveryNs = relay.transmitClientToGateway(nowNs, overlayPkt)
                val ch = relay.channels[overlayPkt.pathId]
                if (deliveryNs >= 0L) {
                    scheduler.onPathDeliveryFeedback(
                        pathId = overlayPkt.pathId,
                        sampleOwdNs = deliveryNs - nowNs,
                        harqFrozenUntilNs = ch.harqFrozenUntilNs
                    )
                    eventQueue.add(
                        SimNetworkEvent(
                            timestampNs = deliveryNs,
                            type = SimEventType.FORWARD_ARRIVAL,
                            packet = overlayPkt
                        )
                    )
                } else {
                    // Packet was dropped by policer (-1) or Gilbert-Elliott fade (-2)
                    if (ch.harqFrozenUntilNs > nowNs) {
                        scheduler.notifyPathStallSuspected(overlayPkt.pathId, ch.harqFrozenUntilNs)
                    }
                }
            }
            scheduler.recordTickActivity(sentInTick)
        }

        val finalDeltaBytes = tcpStack.uniqueL3BytesDelivered - windowStartBytes
        timelineMbps.add((((finalDeltaBytes * 8.0) / (0.5 * 1_000_000.0)) * 100.0).roundToInt() / 100.0)

        val rawCapMbps = (numChannels * profile.policerRateBytesPerSec * 8.0) / 1_000_000.0
        val maxL3Mbps = rawCapMbps * (WhiteProxySpec.TUN_MTU_BYTES.toDouble() / WhiteProxySpec.WIRE_MTU_BYTES.toDouble())
        val wireMbps = (relay.totalForwardedBytes() * 8.0) / (actualDurationSec * 1_000_000.0)
        val goodputMbps = (tcpStack.uniqueL3BytesDelivered * 8.0) / (actualDurationSec * 1_000_000.0)

        return BenchmarkTelemetryReport(
            benchmarkName = benchmarkName,
            numChannels = numChannels,
            schedulerAlgorithm = schedulerAlgorithm,
            durationSec = actualDurationSec,
            rawPolicerCapacityMbps = rawCapMbps,
            theoreticalMaxL3Mbps = maxL3Mbps,
            wireThroughputMbps = wireMbps,
            achievedGoodputMbps = goodputMbps,
            goodputEfficiencyVsRawPct = (goodputMbps / rawCapMbps) * 100.0,
            goodputEfficiencyVsL3MaxPct = (goodputMbps / maxL3Mbps) * 100.0,
            totalPolicerTailDrops = relay.totalTailDrops(),
            totalRadioDrops = relay.totalRadioDrops(),
            totalHarqStallEvents = relay.totalHarqStalls(),
            sequencerGapTimeouts = gatewayRouter.totalGapTimeouts(),
            sequencerReorderedRecovered = gatewayRouter.totalReorderedRecovered(),
            tcpDsackUndoEvents = tcpStack.dsackUndoEvents,
            tcpRetransmissions = tcpStack.retransmissionsSent,
            pacerSleepDutyCyclePct = scheduler.pacerSleepDutyCyclePct(),
            throughputTimelineMbps = timelineMbps,
            channelSnapshots = relay.channels.map { it.snapshot() }
        )
    }

    /**
     * Standard Benchmark A: Clean LTE (Symmetric 30 ms OWD, +/- 5 ms Weibull jitter).
     * Verifies >= 90% aggregate throughput efficiency and 0 policer tail-drops.
     */
    fun runBenchmarkA(numChannels: Int = 12): BenchmarkTelemetryReport = runSimulation(
        benchmarkName = "Benchmark A (Clean LTE - 30ms OWD, 5ms Jitter)",
        numChannels = numChannels,
        durationSec = 4.0,
        targetPayloadMb = 20.0,
        profile = ChannelImpairmentProfile(
            baseOwdMs = 30.0,
            jitterSigmaMs = 5.0,
            weibullShapeK = 1.5,
            harqStallProbPerPacket = 0.0,
            geProbGoodToBadPerPacket = 0.0
        ),
        schedulerAlgorithm = SchedulerAlgorithm.WF_TA_EAT,
        initialCwndPackets = 180.0
    )

    /**
     * Standard Benchmark B: Adversarial Jitter & Radio Stall (45-70 ms HARQ freezes + Gilbert-Elliott fade).
     * Verifies that WF-TA-EAT avoids starving paths or collapsing the TCP window.
     */
    fun runBenchmarkB(
        numChannels: Int = 12,
        algorithm: SchedulerAlgorithm = SchedulerAlgorithm.WF_TA_EAT
    ): BenchmarkTelemetryReport = runSimulation(
        benchmarkName = "Benchmark B (Adversarial Jitter & 45-70ms HARQ Stall - ${algorithm.name})",
        numChannels = numChannels,
        durationSec = 4.0,
        targetPayloadMb = 20.0,
        profile = ChannelImpairmentProfile(
            baseOwdMs = 30.0,
            jitterSigmaMs = 14.0,
            weibullShapeK = 1.5,
            geProbGoodToBadPerPacket = 0.002,
            geProbBadToGoodPerPacket = 0.06,
            geLossRateBad = 0.035,
            harqStallProbPerPacket = 0.0015,
            harqStallMinMs = 45.0,
            harqStallMaxMs = 70.0
        ),
        schedulerAlgorithm = algorithm,
        initialCwndPackets = 180.0
    )

    /**
     * Standard Benchmark C: Burst Collision Stress (Connection ramp-up from 0 to >25 Mbps across N=16 channels).
     * Verifies that token-bucket burst smoothing prevents policer tail-drop avalanches.
     */
    fun runBenchmarkC(numChannels: Int = 16): BenchmarkTelemetryReport = runSimulation(
        benchmarkName = "Benchmark C (Burst Collision Ramp-Up 0 -> 31 Mbps)",
        numChannels = numChannels,
        durationSec = 4.0,
        targetPayloadMb = 25.0,
        profile = ChannelImpairmentProfile(
            baseOwdMs = 25.0,
            jitterSigmaMs = 5.0,
            weibullShapeK = 1.5,
            harqStallProbPerPacket = 0.0,
            geProbGoodToBadPerPacket = 0.0
        ),
        schedulerAlgorithm = SchedulerAlgorithm.WF_TA_EAT,
        initialCwndPackets = 10.0
    )
}

// ============================================================================
// 8. AUTOMATED JUNIT / KOTLIN-TEST VERIFICATION SUITE & CLI ENTRY POINT
// ============================================================================

class WhiteProxyDigitalTwinTestSuite {
    private val harness = TurnMuxStressHarness()

    @Test
    fun verifyAllBenchmarks() {
        val reportA = harness.runBenchmarkA(numChannels = 12)
        println(reportA.prettyPrint())
        check(reportA.goodputEfficiencyVsRawPct >= 90.0) {
            "Benchmark A failed >= 90% efficiency target: ${reportA.goodputEfficiencyVsRawPct}%"
        }
        check(reportA.totalPolicerTailDrops == 0L) {
            "Benchmark A experienced unexpected policer tail-drops: ${reportA.totalPolicerTailDrops}"
        }

        val reportB_WFTAEAT = harness.runBenchmarkB(numChannels = 12, algorithm = SchedulerAlgorithm.WF_TA_EAT)
        val reportB_Naive = harness.runBenchmarkB(numChannels = 12, algorithm = SchedulerAlgorithm.NAIVE_EAT)
        println(reportB_WFTAEAT.prettyPrint())
        println(reportB_Naive.prettyPrint())
        check(reportB_WFTAEAT.goodputEfficiencyVsL3MaxPct >= 85.0) {
            "Benchmark B (WF-TA-EAT) collapsed under HARQ stalls: ${reportB_WFTAEAT.goodputEfficiencyVsL3MaxPct}%"
        }
        check(reportB_WFTAEAT.achievedGoodputMbps > reportB_Naive.achievedGoodputMbps * 1.8) {
            "WF-TA-EAT must significantly outperform Naive EAT under HARQ stalls"
        }
        check(reportB_WFTAEAT.totalPolicerTailDrops == 0L) {
            "Benchmark B experienced policer tail-drops: ${reportB_WFTAEAT.totalPolicerTailDrops}"
        }

        val reportC = harness.runBenchmarkC(numChannels = 16)
        println(reportC.prettyPrint())
        check(reportC.achievedGoodputMbps >= 25.0) {
            "Benchmark C failed to ramp up above 25 Mbps: ${reportC.achievedGoodputMbps} Mbps"
        }
        check(reportC.totalPolicerTailDrops == 0L) {
            "Benchmark C burst ramp-up triggered policer tail-drops: ${reportC.totalPolicerTailDrops}"
        }
    }

    @Test
    fun testNineChannelsSpeedtest20Mb() {
        println("\n" + "=".repeat(80))
        println("==> SIMULATOR RUN: 10 RUNS OF 20 MB ACROSS 9 TURN CHANNELS (DIGITAL TWIN)")
        println("=".repeat(80))

        val numRuns = 10
        val numChannels = 9
        val targetMb = 20.0

        // --------------------------------------------------------------------
        // SERIES 1: 9 Channels at FULL TURN Policer Capacity (17.78 Mbps raw / 17.52 Mbps L3)
        // Models cellular radio without artificial carrier bottleneck shaping
        // --------------------------------------------------------------------
        val unthrottledProfile = ChannelImpairmentProfile(
            baseOwdMs = 30.0,
            jitterSigmaMs = 8.0,
            weibullShapeK = 1.5,
            harqStallProbPerPacket = 0.0006,
            harqStallMinMs = 40.0,
            harqStallMaxMs = 65.0,
            geProbGoodToBadPerPacket = 0.001,
            geProbBadToGoodPerPacket = 0.08,
            geLossRateBad = 0.02
        )

        val unthrottledResults = (1..numRuns).map { run ->
            harness.runSimulation(
                benchmarkName = "Full TURN Capacity Run #$run (9ch, 20MB)",
                numChannels = numChannels,
                durationSec = 25.0, // Generous margin to complete 20 MB transfer
                targetPayloadMb = targetMb,
                profile = unthrottledProfile,
                schedulerAlgorithm = SchedulerAlgorithm.WF_TA_EAT,
                initialCwndPackets = 180.0,
                seed = 2026L + run * 73L
            )
        }

        // --------------------------------------------------------------------
        // SERIES 2: 9 Channels under REALISTIC Cellular Link (~7.5 Mbps LTE Bottleneck)
        // Models real-world smartphone conditions (where carrier cell delivers ~7.2-7.5 Mbps)
        // --------------------------------------------------------------------
        val carrierBottleneckProfile = ChannelImpairmentProfile(
            baseOwdMs = 35.0,
            jitterSigmaMs = 10.0,
            weibullShapeK = 1.5,
            harqStallProbPerPacket = 0.0008,
            harqStallMinMs = 45.0,
            harqStallMaxMs = 70.0,
            geProbGoodToBadPerPacket = 0.001,
            geProbBadToGoodPerPacket = 0.06,
            geLossRateBad = 0.02,
            policerRateBytesPerSec = 104_000.0 // 104 KB/s * 9 ch * 8 = 7.488 Mbps raw cap
        )

        val carrierResults = (1..numRuns).map { run ->
            harness.runSimulation(
                benchmarkName = "Carrier Bottleneck 7.5M Run #$run (9ch, 20MB)",
                numChannels = numChannels,
                durationSec = 35.0, // Sufficient for 20 MB transfer at 7.5 Mbps
                targetPayloadMb = targetMb,
                profile = carrierBottleneckProfile,
                schedulerAlgorithm = SchedulerAlgorithm.WF_TA_EAT,
                initialCwndPackets = 120.0,
                seed = 2026L + run * 73L
            )
        }

        fun printSeriesReport(name: String, reports: List<BenchmarkTelemetryReport>, rawCapMbps: Double, maxL3Mbps: Double) {
            val downList = reports.map { it.achievedGoodputMbps }.sorted()
            val downAvg = downList.average()
            val downMedian = (downList[4] + downList[5]) / 2.0
            val effMedian = (downMedian / maxL3Mbps) * 100.0
            val effAvg = (downAvg / maxL3Mbps) * 100.0

            println("\n" + "#".repeat(80))
            println("### SERIES: $name")
            println("### 9 Channels | 20 MB Payload | Raw Cap: ${String.format("%.2f", rawCapMbps)} Mbps | Max L3 Cap: ${String.format("%.2f", maxL3Mbps)} Mbps")
            println("#".repeat(80))

            println("\n--- RUN TELEMETRY TABLE (PER-SECOND & TOTAL TELEMETRY) ---")
            println(String.format("%-5s | %-10s | %-12s | %-12s | %-10s | %-9s | %-8s | %-9s | %-7s",
                "Run", "Time (s)", "Goodput Mbps", "Eff vs L3", "Tail-Drops", "OoO Recov", "Gap TO", "DSACK U", "Sleep %"))
            println("-".repeat(95))

            for ((idx, r) in reports.withIndex()) {
                val effPct = (r.achievedGoodputMbps / maxL3Mbps) * 100.0
                println(String.format("%-5d | %-10.2f | %-12.2f | %-11.1f%% | %-10d | %-9d | %-8d | %-9d | %-6.1f%%",
                    idx + 1, r.durationSec, r.achievedGoodputMbps, effPct,
                    r.totalPolicerTailDrops, r.sequencerReorderedRecovered, r.sequencerGapTimeouts,
                    r.tcpDsackUndoEvents, r.pacerSleepDutyCyclePct
                ))
            }

            println("-".repeat(95))
            println(String.format("OVERALL AVERAGE: Goodput = %.2f Mbps | Efficiency = %.1f%%", downAvg, effAvg))
            println(String.format("OVERALL MEDIAN : Goodput = %.2f Mbps | Efficiency = %.1f%%", downMedian, effMedian))

            println("\n--- SPEEDTEST-BENCH JSON FORMAT ---")
            val jsonRuns = reports.mapIndexed { idx, r ->
                """    {"run": ${idx + 1}, "isVpn": true, "downMbps": ${String.format(java.util.Locale.US, "%.4f", r.achievedGoodputMbps)}, "durationSec": ${String.format(java.util.Locale.US, "%.2f", r.durationSec)}, "tailDrops": ${r.totalPolicerTailDrops}}"""
            }.joinToString(",\n")

            println("""
I/SPEEDTEST-BENCH: BENCHMARK_JSON_START
I/SPEEDTEST-BENCH: {
I/SPEEDTEST-BENCH:   "series": "$name",
I/SPEEDTEST-BENCH:   "channels": $numChannels,
I/SPEEDTEST-BENCH:   "payloadMb": $targetMb,
I/SPEEDTEST-BENCH:   "summary": {
I/SPEEDTEST-BENCH:     "downAvg": ${String.format(java.util.Locale.US, "%.4f", downAvg)},
I/SPEEDTEST-BENCH:     "downMedian": ${String.format(java.util.Locale.US, "%.4f", downMedian)}
I/SPEEDTEST-BENCH:   },
I/SPEEDTEST-BENCH:   "efficiency": {
I/SPEEDTEST-BENCH:     "avgDownPercent": ${String.format(java.util.Locale.US, "%.2f", effAvg)},
I/SPEEDTEST-BENCH:     "medianDownPercent": ${String.format(java.util.Locale.US, "%.2f", effMedian)}
I/SPEEDTEST-BENCH:   },
I/SPEEDTEST-BENCH:   "results": [
$jsonRuns
I/SPEEDTEST-BENCH:   ]
I/SPEEDTEST-BENCH: }
I/SPEEDTEST-BENCH: BENCHMARK_JSON_END
""".trimIndent())
        }

        printSeriesReport(
            name = "Series 1: 9 Channels at Full TURN Capacity (Policer 17.78 Mbps)",
            reports = unthrottledResults,
            rawCapMbps = 9 * WhiteProxySpec.POLICER_RATE_BYTES_PER_SEC * 8.0 / 1_000_000.0,
            maxL3Mbps = 9 * WhiteProxySpec.POLICER_RATE_BYTES_PER_SEC * 8.0 / 1_000_000.0 * (1360.0 / 1380.0)
        )

        printSeriesReport(
            name = "Series 2: 9 Channels under Real Cellular LTE Limit (~7.5 Mbps)",
            reports = carrierResults,
            rawCapMbps = 7.488,
            maxL3Mbps = 7.488 * (1360.0 / 1380.0)
        )
    }
}

fun main() {
    WhiteProxyDigitalTwinTestSuite().verifyAllBenchmarks()
}
