package com.whitertc.core.reliability

import com.whitertc.core.buffer.BufferView
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.logging.WhiteLogger
import com.whitertc.core.protocol.NetworkFlowHash
import com.whitertc.core.time.monotonicNanos

/**
 * Thread-safe counter for KMP diagnostic statistics without platform atomic dependencies.
 */
class AtomicCounter(initial: Long = 0L) {
    private val lock = Any()
    private var value: Long = initial

    fun get(): Long = synchronized(lock) { value }
    fun set(v: Long) { synchronized(lock) { value = v } }
    fun incrementAndGet(): Long = synchronized(lock) { ++value }
    fun getAndIncrement(): Long = synchronized(lock) { val v = value; value = v + 1; v }
    fun addAndGet(delta: Long): Long = synchronized(lock) { value += delta; value }
}

/**
 * Flow-based Sequencer that eliminates Packet Reordering for TCP connections
 * without causing Head-of-Line Blocking across independent network flows.
 * Pure Kotlin Multiplatform implementation operating on [BufferView].
 */
class PerFlowSequencer(
    private val holdTimeoutNanos: Long = 65_000_000L,
    private val windowSize: Int = 2048,
    private val passthrough: Boolean = true
) {
    val totalOutOfOrderBuffered = AtomicCounter(0L)
    val totalGapTimeoutsTriggered = AtomicCounter(0L)
    val totalForceFlushesTriggered = AtomicCounter(0L)
    val totalLateDuplicates = AtomicCounter(0L)

    companion object {
        const val IDLE_FLOW_TIMEOUT_NANOS = 30_000_000_000L // 30 seconds matching TurnMuxEatScheduler.FLOW_IDLE_TTL_NS

        /**
         * Extracts 5-tuple hash from IPv4 or IPv6 header in [buf] at [offset].
         * Delegated to pure KMP [NetworkFlowHash].
         */
        fun computeFiveTupleHash(buf: BufferView, offset: Int, pktLen: Int): Int =
            NetworkFlowHash.computeFiveTupleHash(buf, offset, pktLen)
    }

    private class FlowState(
        var flowId: Int,
        var nextExpectedSeq: Long,
        var lastActiveNanos: Long,
        capacity: Int
    ) {
        val slots = arrayOfNulls<BufferView>(capacity)
        val seqs = LongArray(capacity) { -1L }
        val arrivalNanos = LongArray(capacity)
        var bufferedCount = 0
    }

    private val flows = arrayOfNulls<FlowState>(1024)
    private val bucketLocks = Array(64) { Any() }

    /**
     * Ingests a received packet for [flowId] with sequence [flowSeq].
     * Invokes [deliverToTun] in strict order for ready packets.
     */
    fun onPacketReceived(
        flowId: Int,
        flowSeq: Long,
        packet: BufferView,
        nowNanos: Long = monotonicNanos(),
        deliverToTun: (BufferView) -> Unit
    ) {
        // Direct TUN pass-through: deliver immediately with 0 latency and 0 buffering
        if (passthrough || flowSeq == 0L) {
            deliverToTun(packet)
            return
        }

        val bucket = (flowId and 0x7FFFFFFF) % flows.size
        val lock = bucketLocks[bucket and 63]
        synchronized(lock) {
            var state = flows[bucket]
            if (state == null ||
                state.flowId != flowId ||
                (nowNanos - state.lastActiveNanos) > IDLE_FLOW_TIMEOUT_NANOS ||
                (state.nextExpectedSeq - flowSeq) > 1000L
            ) {
                val initialExpected = if (flowSeq in 1L..windowSize.toLong()) 1L else flowSeq
                state = FlowState(flowId = flowId, nextExpectedSeq = initialExpected, lastActiveNanos = nowNanos, capacity = windowSize)
                flows[bucket] = state
            }
            state.lastActiveNanos = nowNanos

            // 1. Packet arrived in order — immediate delivery with 0 latency and 0 copy
            if (flowSeq == state.nextExpectedSeq) {
                deliverToTun(packet)
                state.nextExpectedSeq++
                flushConsecutive(state, deliverToTun)
                return
            }

            // 2. Late/stale packet (typically the hole arriving after gap-expiry skip).
            //    Phase 1: deliver it anyway — the inner transport dedups duplicates
            //    (TCP via DSACK/dup-ACK, QUIC via packet numbers), so dropping here only
            //    turns a late delivery into a synthetic loss. Count it for diagnostics.
            if (flowSeq < state.nextExpectedSeq) {
                totalLateDuplicates.incrementAndGet()
                deliverToTun(packet)
                return
            }

            // 3. Out-of-order packet — buffer within this flow's window
            val distance = (flowSeq - state.nextExpectedSeq).toInt()
            if (distance >= windowSize) {
                // Gap too wide — force flush to prevent stalled flow
                totalForceFlushesTriggered.incrementAndGet()
                if (WhiteLogger.isDebugEnabled) {
                    WhiteLogger.d("SEQUENCER") { "Force flush flow 0x${state.flowId.toString(16)} up to targetSeq=$flowSeq" }
                }
                forceFlushUpTo(state, flowSeq, deliverToTun)
                deliverToTun(packet)
                state.nextExpectedSeq = flowSeq + 1
                return
            }

            val slotIdx = (flowSeq % windowSize).toInt()
            if (state.seqs[slotIdx] != flowSeq) {
                // Must copy out-of-order bytes because caller's network read buffer is ephemeral and will be reused
                val copy = BufferView.allocate(packet.capacity())
                for (i in 0 until packet.capacity()) {
                    copy.put(i, packet.get(i))
                }

                state.slots[slotIdx] = copy
                state.seqs[slotIdx] = flowSeq
                state.arrivalNanos[slotIdx] = nowNanos
                state.bufferedCount++
                totalOutOfOrderBuffered.incrementAndGet()
            }

            // Check if hold timeout expired for any missing packets
            evictExpiredGaps(state, nowNanos, deliverToTun)
        }
    }

    private fun flushConsecutive(state: FlowState, deliverToTun: (BufferView) -> Unit) {
        while (state.bufferedCount > 0) {
            val slotIdx = (state.nextExpectedSeq % windowSize).toInt()
            if (state.seqs[slotIdx] == state.nextExpectedSeq) {
                val pkt = state.slots[slotIdx]!!
                state.slots[slotIdx] = null
                state.seqs[slotIdx] = -1L
                state.bufferedCount--
                deliverToTun(pkt)
                state.nextExpectedSeq++
            } else {
                break
            }
        }
    }

    private fun evictExpiredGaps(state: FlowState, nowNanos: Long, deliverToTun: (BufferView) -> Unit) {
        if (state.bufferedCount == 0) return
        var minSeq = Long.MAX_VALUE
        var oldestArrival = Long.MAX_VALUE

        for (i in 0 until windowSize) {
            val s = state.seqs[i]
            if (s > state.nextExpectedSeq) {
                if (s < minSeq) {
                    minSeq = s
                }
                if (state.arrivalNanos[i] < oldestArrival) {
                    oldestArrival = state.arrivalNanos[i]
                }
            }
        }

        if (minSeq != Long.MAX_VALUE && (nowNanos - oldestArrival) >= holdTimeoutNanos) {
            // Gap hold timeout expired for missing packet(s) before minSeq — advance to minSeq and flush consecutive
            totalGapTimeoutsTriggered.incrementAndGet()
            if (WhiteLogger.isDebugEnabled) {
                WhiteLogger.d("SEQUENCER") { "Gap timeout expired for flow 0x${state.flowId.toString(16)}: skip to seq=$minSeq, held ${(nowNanos - oldestArrival) / 1_000_000L}ms" }
            }
            state.nextExpectedSeq = minSeq
            flushConsecutive(state, deliverToTun)
        }
    }

    private fun forceFlushUpTo(state: FlowState, targetSeq: Long, deliverToTun: (BufferView) -> Unit) {
        while (state.nextExpectedSeq < targetSeq && state.bufferedCount > 0) {
            val slotIdx = (state.nextExpectedSeq % windowSize).toInt()
            if (state.seqs[slotIdx] == state.nextExpectedSeq) {
                val pkt = state.slots[slotIdx]
                if (pkt != null) {
                    state.slots[slotIdx] = null
                    state.seqs[slotIdx] = -1L
                    state.bufferedCount--
                    deliverToTun(pkt)
                }
            }
            state.nextExpectedSeq++
        }
    }

    /**
     * Polls all active flows for hold timeout expirations.
     * Flushes any packets whose gap hold timeout has expired, preventing stalled flows when no new packets arrive.
     */
    fun pollExpiredTimeouts(
        nowNanos: Long = monotonicNanos(),
        deliverToTun: (BufferView) -> Unit
    ) {
        if (passthrough) return
        for (bucket in flows.indices) {
            val state = flows[bucket] ?: continue
            if (state.bufferedCount == 0) continue
            val lock = bucketLocks[bucket and 63]
            synchronized(lock) {
                if (state.bufferedCount > 0) {
                    evictExpiredGaps(state, nowNanos, deliverToTun)
                }
            }
        }
    }
}
