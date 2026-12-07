package com.whitertc.core.dns

import kotlin.math.abs
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.time.monotonicNanos

/**
 * Compact 15-byte transport framing header carried inside DNS QNAME (uplink) and TXT RDATA (downlink).
 */
data class DnsMuxHeader(
    val sessionIndex: Int,
    val flags: Int,
    val streamOffset: Int,
    val ackOffset: Int,
    val recvWindowBytes: Int
) {
    val hasData: Boolean get() = (flags and FLAG_DATA) != 0
    val hasMoreData: Boolean get() = (flags and FLAG_MORE_DATA) != 0
    val isPoll: Boolean get() = (flags and FLAG_POLL) != 0
    val hasSack: Boolean get() = (flags and FLAG_SACK) != 0
    val hasTxNonce: Boolean get() = (flags and FLAG_TX_NONCE) != 0
    val hasSlotTelem: Boolean get() = (flags and FLAG_SLOT_TELEM) != 0

    fun encodeInto(dst: ByteArray, offset: Int = 0) {
        writeInt(dst, offset, sessionIndex)
        dst[offset + 4] = (flags and 0xFF).toByte()
        writeInt(dst, offset + 5, streamOffset)
        writeInt(dst, offset + 9, ackOffset)
        val blocks = (recvWindowBytes ushr WINDOW_BLOCK_SHIFT).coerceIn(0, MAX_WINDOW_BLOCKS)
        dst[offset + 13] = ((blocks ushr 8) and 0xFF).toByte()
        dst[offset + 14] = (blocks and 0xFF).toByte()
    }

    companion object {
        const val HEADER_SIZE = 15
        const val FLAG_DATA = 0x01
        const val FLAG_MORE_DATA = 0x02
        const val FLAG_POLL = 0x04
        const val FLAG_SACK = 0x10
        const val FLAG_TX_NONCE = 0x20
        const val FLAG_SLOT_TELEM = 0x40

        private const val WINDOW_BLOCK_SHIFT = 6 // 64-byte blocks (up to ~4 MiB window)
        private const val MAX_WINDOW_BLOCKS = 0xFFFF

        fun computePayloadOffset(src: ByteArray, offset: Int = 0, length: Int = src.size - offset): Int? {
            val header = decode(src, offset, length) ?: return null
            var pos = offset + HEADER_SIZE
            var rem = length - HEADER_SIZE
            if (header.hasTxNonce) {
                if (rem < 2) return null
                pos += 2
                rem -= 2
            }
            if (header.hasSlotTelem) {
                if (rem < SlotTelemetry.WIRE_SIZE) return null
                pos += SlotTelemetry.WIRE_SIZE
                rem -= SlotTelemetry.WIRE_SIZE
            }
            if (header.hasSack) {
                if (rem < 1) return null
                val count = src[pos].toInt() and 0xFF
                val sackBytes = 1 + count * 6
                if (rem < sackBytes) return null
                pos += sackBytes
            }
            return pos
        }

        fun decode(src: ByteArray, offset: Int = 0, length: Int = src.size - offset): DnsMuxHeader? {
            if (length < HEADER_SIZE) return null
            val sessionIndex = readInt(src, offset)
            val flags = src[offset + 4].toInt() and 0xFF
            val streamOffset = readInt(src, offset + 5)
            val ackOffset = readInt(src, offset + 9)
            val blocks = ((src[offset + 13].toInt() and 0xFF) shl 8) or (src[offset + 14].toInt() and 0xFF)
            return DnsMuxHeader(
                sessionIndex = sessionIndex,
                flags = flags,
                streamOffset = streamOffset,
                ackOffset = ackOffset,
                recvWindowBytes = blocks shl WINDOW_BLOCK_SHIFT
            )
        }

        internal fun readInt(buf: ByteArray, offset: Int): Int {
            return ((buf[offset].toInt() and 0xFF) shl 24) or
                ((buf[offset + 1].toInt() and 0xFF) shl 16) or
                ((buf[offset + 2].toInt() and 0xFF) shl 8) or
                (buf[offset + 3].toInt() and 0xFF)
        }

        internal fun writeInt(buf: ByteArray, offset: Int, value: Int) {
            buf[offset] = ((value ushr 24) and 0xFF).toByte()
            buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
            buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
            buf[offset + 3] = (value and 0xFF).toByte()
        }
    }
}

data class SlotTelemetry(
    val slotId: Int,
    val tier: Int,
    val srttMs: Int,
    val fastAggQps: Int
) {
    fun encodeInto(dst: ByteArray, offset: Int) {
        dst[offset] = (slotId and 0xFF).toByte()
        dst[offset + 1] = (tier and 0xFF).toByte()
        dst[offset + 2] = ((srttMs ushr 8) and 0xFF).toByte()
        dst[offset + 3] = (srttMs and 0xFF).toByte()
        dst[offset + 4] = ((fastAggQps ushr 8) and 0xFF).toByte()
        dst[offset + 5] = (fastAggQps and 0xFF).toByte()
    }

    companion object {
        const val TIER_A = 0
        const val TIER_B = 1
        const val TIER_C = 2
        const val WIRE_SIZE = 6

        fun decode(src: ByteArray, offset: Int): SlotTelemetry {
            val slotId = src[offset].toInt() and 0xFF
            val tier = src[offset + 1].toInt() and 0xFF
            val srttMs = ((src[offset + 2].toInt() and 0xFF) shl 8) or (src[offset + 3].toInt() and 0xFF)
            val fastAggQps = ((src[offset + 4].toInt() and 0xFF) shl 8) or (src[offset + 5].toInt() and 0xFF)
            return SlotTelemetry(slotId, tier, srttMs, fastAggQps)
        }
    }
}

/**
 * Stream-packing byte-ring buffer + Selective-Repeat ARQ sender/receiver for asymmetric DNS payloads.
 * Frames are written with a 2-byte big-endian length prefix so arbitrary L3/Noise frames can span
 * across multiple 120B uplink QNAME queries or pack densely into 900-1100B downlink TXT responses.
 */
class DnsStreamSession(
    val sessionIndex: Int,
    sendCapacityBytes: Int = DEFAULT_STREAM_BUFFER_BYTES,
    recvWindowBytes: Int = DEFAULT_STREAM_BUFFER_BYTES,
    private val defaultRtoNanos: Long = DEFAULT_RTO_NANOS
) {
    companion object {
        const val DEFAULT_STREAM_BUFFER_BYTES = 1536 * 1024 // 1.5 MiB (~1500+ segments)
        const val DEFAULT_RTO_NANOS = 450_000_000L // 450 ms initial retransmit timeout
        const val MIN_RTO_NANOS = 400_000_000L // 400 ms adaptive floor for heterogeneous resolvers
        const val MAX_RTO_NANOS = 2_500_000_000L // 2.5 s cap
        const val MAX_FRAME_BYTES = 4096
        private const val FRAME_LEN_PREFIX_BYTES = 2
        private const val TX_NONCE_BYTES = 2
        private const val MAX_SACK_RANGES = 16
        private const val SACK_ENTRY_BYTES = 6 // 4B startOffset + 2B length
        private const val FAST_RETX_OOO_THRESHOLD = 4
        private const val MAX_INFLIGHT_SEGMENTS = 768
        private const val DAPS_MAX_RTT_MS = 350
        private const val MAX_RTT_SAMPLE_NANOS = 5_000_000_000L
        private const val MIN_RTT_SAMPLE_NANOS = 1_000_000L
    }

    data class OutboundSegment(
        val streamOffset: Int,
        val payload: ByteArray,
        val isRetransmit: Boolean,
        val moreDataPending: Boolean
    )

    data class OutboundMuxPacket(
        val header: DnsMuxHeader,
        val encodedPayload: ByteArray
    )

    private data class InFlightSegment(
        val streamOffset: Int,
        val length: Int,
        var sentAtNanos: Long,
        var retransmitCount: Int = 0,
        var sacked: Boolean = false,
        var oooAckCount: Int = 0,
        var slotId: Int = -1,
        var rackTriggered: Boolean = false,
        var hedged: Boolean = false
    )

    data class SackRange(
        val startOffset: Int,
        val length: Int
    )

    private class RingByteBuffer(val capacity: Int) {
        private val data = ByteArray(capacity)
        private var head = 0
        var size = 0
            private set

        val freeBytes: Int get() = capacity - size

        fun write(src: ByteArray, offset: Int, length: Int): Boolean {
            if (length > freeBytes) return false
            var srcPos = offset
            var remaining = length
            var tail = (head + size) % capacity
            while (remaining > 0) {
                val contiguous = remaining.coerceAtMost(capacity - tail)
                src.copyInto(data, tail, srcPos, srcPos + contiguous)
                tail = (tail + contiguous) % capacity
                srcPos += contiguous
                remaining -= contiguous
            }
            size += length
            return true
        }

        fun readRange(relativeOffset: Int, length: Int): ByteArray {
            require(relativeOffset >= 0 && relativeOffset + length <= size) {
                "Out of range: rel=$relativeOffset len=$length size=$size"
            }
            val out = ByteArray(length)
            var dstPos = 0
            var remaining = length
            var pos = (head + relativeOffset) % capacity
            while (remaining > 0) {
                val contiguous = remaining.coerceAtMost(capacity - pos)
                data.copyInto(out, dstPos, pos, pos + contiguous)
                pos = (pos + contiguous) % capacity
                dstPos += contiguous
                remaining -= contiguous
            }
            return out
        }

        fun consumePrefix(count: Int) {
            val drop = count.coerceIn(0, size)
            head = (head + drop) % capacity
            size -= drop
        }

        fun clear() {
            head = 0
            size = 0
        }
    }

    private val sendLock = Any()
    private val sendRing = RingByteBuffer(sendCapacityBytes)
    private var sendBaseOffset: Int = 0
    private var nextFreshOffset: Int = 0
    private val inFlight = ArrayList<InFlightSegment>(64)
    private var peerRecvWindowBytes: Int = recvWindowBytes
    private var currentRtoNanos: Long = defaultRtoNanos
    private var freshSegmentsSent: Long = 0L
    private var retransmitSegmentsSent: Long = 0L
    private var pollPacketsSent: Long = 0L
    private var retxNonceCounter: Int = 1

    data class DiagSnapshot(
        val freshSent: Long,
        val retxSent: Long,
        val pollsSent: Long,
        val inFlightSegments: Int,
        val sendBaseOffset: Int,
        val nextFreshOffset: Int,
        val expectedRecvOffset: Int,
        val pendingSendBytes: Int
    )

    private val recvLock = Any()
    private val recvCapacity = recvWindowBytes
    private var expectedRecvOffset: Int = 0
    private val oooSegments = HashMap<Int, ByteArray>()
    private var oooStoredBytes = 0
    private val assembledBytes = ArrayList<Byte>(4096)
    private var assembledReadPos = 0

    private var srttNanos: Long = 0L
    private var rttVarNanos: Long = 0L
    private val minAdaptiveRtoNanos: Long = minOf(MIN_RTO_NANOS, defaultRtoNanos)
    private val slotReoMult = DoubleArray(64) { 4.5 }
    private val slotCleanAcks = IntArray(64) { 0 }
    private var hedgeTokens: Double = 3.0
    private var lastHedgeRefillNanos: Long = 0L
    private var bestTierARttMs: Double = 140.0

    fun updateRtoFromRttMs(smoothedRttMs: Long) {
        if (smoothedRttMs <= 0L) return
        val computed = (smoothedRttMs * 3_000_000L).coerceIn(minAdaptiveRtoNanos, MAX_RTO_NANOS)
        synchronized(sendLock) {
            if (srttNanos == 0L) {
                currentRtoNanos = computed
            }
        }
    }

    /**
     * Enqueues a length-prefixed frame into the outbound byte stream.
     * Returns false if the send ring buffer is full (backpressure).
     */
    fun enqueueFrame(frame: ByteArray, offset: Int = 0, length: Int = frame.size - offset): Boolean {
        if (length <= 0 || length > MAX_FRAME_BYTES) return false
        val lenHeader = byteArrayOf(
            ((length ushr 8) and 0xFF).toByte(),
            (length and 0xFF).toByte()
        )
        synchronized(sendLock) {
            if (sendRing.freeBytes < FRAME_LEN_PREFIX_BYTES + length) {
                return false
            }
            sendRing.write(lenHeader, 0, FRAME_LEN_PREFIX_BYTES)
            sendRing.write(frame, offset, length)
            return true
        }
    }

    fun pendingSendBytes(): Int = synchronized(sendLock) {
        val totalWritten = sendRing.size
        val unsent = (sendBaseOffset + totalWritten) - nextFreshOffset
        unsent.coerceAtLeast(0)
    }

    fun hasPendingRetransmit(nowNanos: Long = monotonicNanos()): Boolean = synchronized(sendLock) {
        inFlight.any { isRetransmitDueLocked(it, nowNanos) }
    }

    fun availableRecvWindow(): Int = synchronized(recvLock) {
        val buffered = (assembledBytes.size - assembledReadPos) + oooStoredBytes
        (recvCapacity - buffered).coerceAtLeast(0)
    }

    fun currentAckOffset(): Int = synchronized(recvLock) { expectedRecvOffset }

    /**
     * Applies peer's cumulative ACK, optional SACK ranges, and window advertisement.
     */
    fun onPeerAck(
        ackOffset: Int,
        peerWindowBytes: Int,
        sackRanges: List<SackRange> = emptyList(),
        nowNanos: Long = monotonicNanos()
    ) {
        synchronized(sendLock) {
            peerRecvWindowBytes = peerWindowBytes.coerceAtLeast(0)
            var latestCleanSentAtNanos = 0L
            val newlyAckedForRack = ArrayList<InFlightSegment>(8)

            val delta = ackOffset - sendBaseOffset
            if (delta > 0 && delta <= sendRing.size) {
                sendRing.consumePrefix(delta)
                sendBaseOffset = ackOffset
                if ((nextFreshOffset - sendBaseOffset) < 0) {
                    nextFreshOffset = sendBaseOffset
                }
                val iter = inFlight.iterator()
                while (iter.hasNext()) {
                    val seg = iter.next()
                    val segEnd = seg.streamOffset + seg.length
                    if ((segEnd - sendBaseOffset) <= 0) {
                        if (!seg.sacked) {
                            newlyAckedForRack.add(seg)
                            if (seg.retransmitCount == 0 && seg.sentAtNanos > latestCleanSentAtNanos) {
                                latestCleanSentAtNanos = seg.sentAtNanos
                            }
                        }
                        iter.remove()
                    } else if ((seg.streamOffset - sendBaseOffset) < 0) {
                        val ackedPart = sendBaseOffset - seg.streamOffset
                        val remainingLen = seg.length - ackedPart
                        val idx = inFlight.indexOf(seg)
                        if (idx >= 0 && remainingLen > 0) {
                            inFlight[idx] = seg.copy(streamOffset = sendBaseOffset, length = remainingLen)
                        } else {
                            iter.remove()
                        }
                        continue
                    }
                }
            }

            if (sackRanges.isNotEmpty()) {
                var maxRelEnd = Int.MIN_VALUE
                for (sack in sackRanges) {
                    val relEnd = (sack.startOffset + sack.length) - sendBaseOffset
                    if (relEnd > maxRelEnd) {
                        maxRelEnd = relEnd
                    }
                }
                for (seg in inFlight) {
                    if (seg.sacked) continue
                    val segEnd = seg.streamOffset + seg.length
                    var covered = false
                    for (sack in sackRanges) {
                        val sackEnd = sack.startOffset + sack.length
                        if ((seg.streamOffset - sack.startOffset) >= 0 && (segEnd - sackEnd) <= 0) {
                            covered = true
                            break
                        }
                    }
                    if (covered) {
                        seg.sacked = true
                        newlyAckedForRack.add(seg)
                        if (seg.retransmitCount == 0 && seg.sentAtNanos > latestCleanSentAtNanos) {
                            latestCleanSentAtNanos = seg.sentAtNanos
                        }
                    } else if (maxRelEnd != Int.MIN_VALUE && ((segEnd - sendBaseOffset) < maxRelEnd)) {
                        seg.oooAckCount++
                    }
                }
            }

            if (latestCleanSentAtNanos > 0L) {
                recordRttSampleLocked(nowNanos - latestCleanSentAtNanos)
            }

            // Per-Slot RACK: if an ACK/SACK arrives for a later segment on slotId,
            // mark earlier un-SACKed segments on that same slotId beyond 4.5 * RTTVAR as lost.
            if (newlyAckedForRack.isNotEmpty() && inFlight.isNotEmpty()) {
                val baseVarNs = maxOf(rttVarNanos, 20_000_000L)
                for (acked in newlyAckedForRack) {
                    val sid = acked.slotId
                    if (sid !in slotReoMult.indices || acked.sentAtNanos <= 0L) continue
                    if (acked.retransmitCount == 0 && ++slotCleanAcks[sid] >= 100) {
                        slotReoMult[sid] = maxOf(4.5, slotReoMult[sid] - 0.05)
                        slotCleanAcks[sid] = 0
                    }
                    val reoWndNs = maxOf(100_000_000L, (slotReoMult[sid] * baseVarNs).toLong())
                    for (other in inFlight) {
                        if (!other.sacked && !other.rackTriggered && other.slotId == sid && other.sentAtNanos > 0L) {
                            if (other.sentAtNanos + reoWndNs < acked.sentAtNanos && (other.streamOffset - acked.streamOffset) < 0) {
                                other.rackTriggered = true
                            }
                        }
                    }
                }
            }
        }
    }

    private fun recordRttSampleLocked(sampleNanos: Long) {
        if (sampleNanos < MIN_RTT_SAMPLE_NANOS || sampleNanos > MAX_RTT_SAMPLE_NANOS) return
        if (srttNanos == 0L) {
            srttNanos = sampleNanos
            rttVarNanos = sampleNanos / 4L
        } else {
            val diff = abs(srttNanos - sampleNanos)
            rttVarNanos = (rttVarNanos * 3L + diff) / 4L
            srttNanos = (srttNanos * 7L + sampleNanos) / 8L
        }
        currentRtoNanos = (srttNanos + rttVarNanos * 4L).coerceIn(minAdaptiveRtoNanos, MAX_RTO_NANOS)
    }

    private fun isRetransmitDueLocked(seg: InFlightSegment, nowNanos: Long): Boolean {
        if (seg.sacked) return false
        val elapsed = nowNanos - seg.sentAtNanos
        if (elapsed >= currentRtoNanos) return true
        if (seg.oooAckCount >= FAST_RETX_OOO_THRESHOLD && srttNanos > 0L) {
            val fastFloor = (srttNanos * 3L / 2L).coerceIn(minAdaptiveRtoNanos, currentRtoNanos)
            return elapsed >= fastFloor
        }
        return false
    }

    /**
     * Pops up to [maxPayloadBytes] from the outbound stream (prioritizing timed-out retransmissions,
     * then fresh unsent stream bytes). Returns null if nothing needs to be sent or retransmitted.
     */
    fun pollNextOutboundSegment(
        maxPayloadBytes: Int,
        nowNanos: Long = monotonicNanos(),
        rxSlotTelem: SlotTelemetry? = null
    ): OutboundSegment? {
        if (maxPayloadBytes <= 0) return null
        synchronized(sendLock) {
            if (rxSlotTelem != null && rxSlotTelem.tier == SlotTelemetry.TIER_A) {
                bestTierARttMs = bestTierARttMs * 0.85 + rxSlotTelem.srttMs.coerceIn(10, 1000) * 0.15
            }

            if (lastHedgeRefillNanos == 0L) lastHedgeRefillNanos = nowNanos
            val hedgeDtSec = ((nowNanos - lastHedgeRefillNanos).coerceIn(0L, 1_000_000_000L)) / 1_000_000_000.0
            lastHedgeRefillNanos = nowNanos
            val tierAQpsEst = (rxSlotTelem?.fastAggQps ?: 300).coerceIn(40, 1200) * 0.4
            hedgeTokens = minOf(6.0, hedgeTokens + 0.04 * tierAQpsEst * hedgeDtSec)

            val tier = rxSlotTelem?.tier ?: SlotTelemetry.TIER_A
            val hedgeAgeNs = if (srttNanos > 0L) {
                maxOf(minAdaptiveRtoNanos, (srttNanos + (rttVarNanos * 5L) / 2L))
            } else {
                currentRtoNanos
            }

            // 1. Prioritize RACK / RTO / budgeted HoL Hedge retransmission
            var oldestRetx: InFlightSegment? = null
            var hedgeCandidate: InFlightSegment? = null
            var retxQueueCount = 0
            var unsackedRank = 0
            for (seg in inFlight) {
                if (seg.sacked) continue
                val dueRtoOrRack = seg.rackTriggered || isRetransmitDueLocked(seg, nowNanos)
                if (dueRtoOrRack) {
                    retxQueueCount++
                    if (oldestRetx == null || (seg.streamOffset - oldestRetx.streamOffset) < 0) {
                        oldestRetx = seg
                    }
                } else if (unsackedRank < 3 && !seg.hedged && hedgeTokens >= 1.0 && (nowNanos - seg.sentAtNanos) >= hedgeAgeNs) {
                    if (hedgeCandidate == null || (seg.streamOffset - hedgeCandidate.streamOffset) < 0) {
                        hedgeCandidate = seg
                    }
                }
                unsackedRank++
            }

            val allowRetx = when (tier) {
                SlotTelemetry.TIER_A -> true
                SlotTelemetry.TIER_B -> retxQueueCount > 4
                else -> false
            }
            val chosenRetx = if (allowRetx) oldestRetx ?: hedgeCandidate else null
            if (chosenRetx != null) {
                val relOffset = chosenRetx.streamOffset - sendBaseOffset
                if (relOffset >= 0 && relOffset < sendRing.size) {
                    val sendLen = chosenRetx.length
                        .coerceAtMost(maxPayloadBytes)
                        .coerceAtMost(sendRing.size - relOffset)
                    if (sendLen > 0) {
                        val wasHedge = !chosenRetx.rackTriggered && !isRetransmitDueLocked(chosenRetx, nowNanos)
                        if (wasHedge) {
                            hedgeTokens = maxOf(0.0, hedgeTokens - 1.0)
                            chosenRetx.hedged = true
                        }
                        val payload = sendRing.readRange(relOffset, sendLen)
                        chosenRetx.sentAtNanos = nowNanos
                        chosenRetx.oooAckCount = 0
                        chosenRetx.rackTriggered = false
                        chosenRetx.slotId = rxSlotTelem?.slotId ?: -1
                        chosenRetx.retransmitCount++
                        if (sendLen < chosenRetx.length) {
                            val tailOffset = chosenRetx.streamOffset + sendLen
                            val tailLen = chosenRetx.length - sendLen
                            val idx = inFlight.indexOf(chosenRetx)
                            if (idx >= 0) {
                                inFlight[idx] = chosenRetx.copy(streamOffset = chosenRetx.streamOffset, length = sendLen)
                                inFlight.add(
                                    idx + 1,
                                    InFlightSegment(
                                        streamOffset = tailOffset,
                                        length = tailLen,
                                        sentAtNanos = 0L,
                                        retransmitCount = chosenRetx.retransmitCount - 1,
                                        slotId = chosenRetx.slotId
                                    )
                                )
                            }
                        }
                        val totalWrittenEnd = sendBaseOffset + sendRing.size
                        val more = (totalWrittenEnd - nextFreshOffset) > 0 ||
                            inFlight.any { !it.sacked && (it.sentAtNanos == 0L || it.rackTriggered || isRetransmitDueLocked(it, nowNanos)) }
                        retransmitSegmentsSent++
                        return OutboundSegment(
                            streamOffset = chosenRetx.streamOffset,
                            payload = payload,
                            isRetransmit = true,
                            moreDataPending = more
                        )
                    }
                }
            }

            // 2. Skip any prefix of fresh stream already dispatched ahead via DAPS Lookahead
            if (inFlight.size >= MAX_INFLIGHT_SEGMENTS) return null
            skipLookaheadSentFreshLocked()
            val relFresh = nextFreshOffset - sendBaseOffset
            val availableFresh = (sendRing.size - relFresh).coerceAtLeast(0)
            if (availableFresh <= 0) return null

            // ECF gate on Tier-B for tiny interactive tails
            if (rxSlotTelem != null && tier == SlotTelemetry.TIER_B) {
                if (availableFresh <= maxPayloadBytes * 3 && rxSlotTelem.srttMs > bestTierARttMs + 35.0) {
                    return null
                }
            }

            // DAPS Lookahead + BLEST window safety gate on Tier-C
            if (rxSlotTelem != null && tier == SlotTelemetry.TIER_C) {
                if (rxSlotTelem.srttMs > DAPS_MAX_RTT_MS || availableFresh <= maxPayloadBytes * 8) return null
                val deltaSec = ((rxSlotTelem.srttMs - bestTierARttMs) / 1000.0).coerceAtLeast(0.0)
                val baseAhead = (rxSlotTelem.fastAggQps * deltaSec * maxPayloadBytes).toInt()
                    .coerceAtLeast(maxPayloadBytes * 4)
                var candidateOffset = nextFreshOffset + baseAhead
                var chosenRel = -1
                var chosenLen = 0
                for (attempt in 0 until 6) {
                    val relCandidate = candidateOffset - sendBaseOffset
                    val sendLen = (sendRing.size - relCandidate).coerceAtMost(maxPayloadBytes)
                    if (sendLen <= 0 || (relCandidate + sendLen) >= (sendRing.capacity * 3) / 4) break
                    if (!overlapsInFlightLocked(candidateOffset, sendLen)) {
                        chosenRel = relCandidate
                        chosenLen = sendLen
                        break
                    }
                    candidateOffset += maxPayloadBytes
                }
                if (chosenLen <= 0) return null

                val payload = sendRing.readRange(chosenRel, chosenLen)
                inFlight.add(
                    InFlightSegment(
                        streamOffset = candidateOffset,
                        length = chosenLen,
                        sentAtNanos = nowNanos,
                        slotId = rxSlotTelem.slotId
                    )
                )
                freshSegmentsSent++
                return OutboundSegment(
                    streamOffset = candidateOffset,
                    payload = payload,
                    isRetransmit = false,
                    moreDataPending = true
                )
            }

            // Standard Tier-A / Tier-B fresh send (stop before any DAPS lookahead segment)
            var sendLen = availableFresh.coerceAtMost(maxPayloadBytes)
            for (seg in inFlight) {
                val dist = seg.streamOffset - nextFreshOffset
                if (dist > 0 && dist < sendLen) {
                    sendLen = dist
                }
            }
            if (sendLen <= 0) return null

            val payload = sendRing.readRange(relFresh, sendLen)
            val segOffset = nextFreshOffset
            nextFreshOffset += sendLen
            inFlight.add(
                InFlightSegment(
                    streamOffset = segOffset,
                    length = sendLen,
                    sentAtNanos = nowNanos,
                    slotId = rxSlotTelem?.slotId ?: -1
                )
            )

            val more = (sendRing.size - (nextFreshOffset - sendBaseOffset)) > 0
            freshSegmentsSent++
            return OutboundSegment(
                streamOffset = segOffset,
                payload = payload,
                isRetransmit = false,
                moreDataPending = more
            )
        }
    }

    private fun skipLookaheadSentFreshLocked() {
        while (true) {
            var advanced = false
            for (seg in inFlight) {
                val end = seg.streamOffset + seg.length
                if ((nextFreshOffset - seg.streamOffset) >= 0 && (end - nextFreshOffset) > 0) {
                    nextFreshOffset = end
                    advanced = true
                    break
                }
            }
            if (!advanced) break
        }
    }

    private fun overlapsInFlightLocked(offset: Int, length: Int): Boolean {
        val end = offset + length
        for (seg in inFlight) {
            val segEnd = seg.streamOffset + seg.length
            if ((offset - segEnd) < 0 && (seg.streamOffset - end) < 0) {
                return true
            }
        }
        return false
    }

    /**
     * Builds a ready-to-encode DNS mux packet (15-byte [DnsMuxHeader] + optional SACK block + payload bytes).
     * When no data is available and [allowPoll] is true, builds a unique poll packet with [pollNonce].
     */
    data class InboundMuxResult(
        val header: DnsMuxHeader,
        val frames: List<ByteArray>,
        val slotTelemetry: SlotTelemetry?
    )

    fun buildOutboundPacket(
        maxTotalBytes: Int,
        allowPoll: Boolean,
        pollNonce: Int = 0,
        nowNanos: Long = monotonicNanos(),
        txSlotTelem: SlotTelemetry? = null,
        rxSlotTelem: SlotTelemetry? = null
    ): OutboundMuxPacket? {
        val available = (maxTotalBytes - DnsMuxHeader.HEADER_SIZE).coerceAtLeast(0)
        val telemBytes = if (txSlotTelem != null && available >= SlotTelemetry.WIRE_SIZE) SlotTelemetry.WIRE_SIZE else 0
        val afterTelem = (available - telemBytes).coerceAtLeast(0)

        val rawSackRanges = snapshotSackRanges(MAX_SACK_RANGES)
        val maxDataSackCount = if (maxTotalBytes >= 256) MAX_SACK_RANGES else 2
        val dataSackRanges = fitSackRangesForBudget(rawSackRanges, afterTelem - 48, maxDataSackCount)
        val dataPayloadBudget = (afterTelem - sackBlockByteSize(dataSackRanges)).coerceAtLeast(0)

        val seg = if (dataPayloadBudget > 0) {
            pollNextOutboundSegment(dataPayloadBudget, nowNanos, rxSlotTelem)
        } else {
            null
        }
        val ack = currentAckOffset()
        val window = availableRecvWindow()

        if (seg != null) {
            var flags = DnsMuxHeader.FLAG_DATA
            if (seg.moreDataPending) flags = flags or DnsMuxHeader.FLAG_MORE_DATA
            if (dataSackRanges.isNotEmpty()) flags = flags or DnsMuxHeader.FLAG_SACK
            if (telemBytes > 0) flags = flags or DnsMuxHeader.FLAG_SLOT_TELEM
            val includeNonce = seg.isRetransmit && seg.payload.size + TX_NONCE_BYTES <= dataPayloadBudget
            val txNonce = if (includeNonce) {
                flags = flags or DnsMuxHeader.FLAG_TX_NONCE
                synchronized(sendLock) { retxNonceCounter++ and 0xFFFF }
            } else {
                0
            }
            val header = DnsMuxHeader(
                sessionIndex = sessionIndex,
                flags = flags,
                streamOffset = seg.streamOffset,
                ackOffset = ack,
                recvWindowBytes = window
            )
            val nonceBytes = if (includeNonce) TX_NONCE_BYTES else 0
            val sackBytes = sackBlockByteSize(dataSackRanges)
            val out = ByteArray(DnsMuxHeader.HEADER_SIZE + nonceBytes + telemBytes + sackBytes + seg.payload.size)
            header.encodeInto(out, 0)
            var cursor = DnsMuxHeader.HEADER_SIZE
            if (includeNonce) {
                out[cursor++] = ((txNonce ushr 8) and 0xFF).toByte()
                out[cursor++] = (txNonce and 0xFF).toByte()
            }
            if (telemBytes > 0 && txSlotTelem != null) {
                txSlotTelem.encodeInto(out, cursor)
                cursor += telemBytes
            }
            encodeSackBlock(dataSackRanges, out, cursor)
            seg.payload.copyInto(out, cursor + sackBytes)
            return OutboundMuxPacket(header, out)
        }

        if (!allowPoll) return null

        val pollSackRanges = fitSackRangesForBudget(rawSackRanges, afterTelem, MAX_SACK_RANGES)
        val pollSackBytes = sackBlockByteSize(pollSackRanges)
        var flags = DnsMuxHeader.FLAG_POLL
        if (pollSackRanges.isNotEmpty()) flags = flags or DnsMuxHeader.FLAG_SACK
        if (telemBytes > 0) flags = flags or DnsMuxHeader.FLAG_SLOT_TELEM

        synchronized(sendLock) { pollPacketsSent++ }
        val header = DnsMuxHeader(
            sessionIndex = sessionIndex,
            flags = flags,
            streamOffset = pollNonce, // Prevents recursive resolvers from serving cached poll responses
            ackOffset = ack,
            recvWindowBytes = window
        )
        val out = ByteArray(DnsMuxHeader.HEADER_SIZE + telemBytes + pollSackBytes)
        header.encodeInto(out, 0)
        var cursor = DnsMuxHeader.HEADER_SIZE
        if (telemBytes > 0 && txSlotTelem != null) {
            txSlotTelem.encodeInto(out, cursor)
            cursor += telemBytes
        }
        encodeSackBlock(pollSackRanges, out, cursor)
        return OutboundMuxPacket(header, out)
    }

    /**
     * Ingests an inbound mux packet payload (starting with [DnsMuxHeader]), updates ACK/SACK/ARQ state,
     * reassembles out-of-order segments, and extracts all complete WhiteRTC frames.
     */
    fun ingestInboundPacket(
        packet: ByteArray,
        offset: Int = 0,
        length: Int = packet.size - offset,
        nowNanos: Long = monotonicNanos()
    ): Pair<DnsMuxHeader, List<ByteArray>>? {
        val res = ingestInboundPacketWithTelem(packet, offset, length, nowNanos) ?: return null
        return res.header to res.frames
    }

    fun ingestInboundPacketWithTelem(
        packet: ByteArray,
        offset: Int = 0,
        length: Int = packet.size - offset,
        nowNanos: Long = monotonicNanos()
    ): InboundMuxResult? {
        val header = DnsMuxHeader.decode(packet, offset, length) ?: return null
        var bodyOffset = offset + DnsMuxHeader.HEADER_SIZE
        var bodyRemaining = length - DnsMuxHeader.HEADER_SIZE

        if (header.hasTxNonce) {
            if (bodyRemaining < TX_NONCE_BYTES) return null
            bodyOffset += TX_NONCE_BYTES
            bodyRemaining -= TX_NONCE_BYTES
        }

        val slotTelem = if (header.hasSlotTelem) {
            if (bodyRemaining < SlotTelemetry.WIRE_SIZE) return null
            val decoded = SlotTelemetry.decode(packet, bodyOffset)
            bodyOffset += SlotTelemetry.WIRE_SIZE
            bodyRemaining -= SlotTelemetry.WIRE_SIZE
            decoded
        } else {
            null
        }

        val sackRanges = if (header.hasSack) {
            if (bodyRemaining < 1) return null
            val count = packet[bodyOffset].toInt() and 0xFF
            bodyOffset++
            bodyRemaining--
            if (count <= 0 || count > MAX_SACK_RANGES || bodyRemaining < count * SACK_ENTRY_BYTES) {
                return null
            }
            val parsed = ArrayList<SackRange>(count)
            repeat(count) {
                val startOff = DnsMuxHeader.readInt(packet, bodyOffset)
                val len = ((packet[bodyOffset + 4].toInt() and 0xFF) shl 8) or
                    (packet[bodyOffset + 5].toInt() and 0xFF)
                bodyOffset += SACK_ENTRY_BYTES
                bodyRemaining -= SACK_ENTRY_BYTES
                if (len > 0) {
                    parsed.add(SackRange(startOff, len))
                }
            }
            parsed
        } else {
            emptyList()
        }

        onPeerAck(header.ackOffset, header.recvWindowBytes, sackRanges, nowNanos)

        if (!header.hasData || bodyRemaining <= 0) {
            return InboundMuxResult(header, emptyList(), slotTelem)
        }

        val payload = packet.copyOfRange(bodyOffset, bodyOffset + bodyRemaining)
        val frames = ingestStreamChunk(header.streamOffset, payload)
        return InboundMuxResult(header, frames, slotTelem)
    }

    private fun snapshotSackRanges(maxRanges: Int): List<SackRange> = synchronized(recvLock) {
        if (oooSegments.isEmpty() || maxRanges <= 0) return@synchronized emptyList()
        val base = expectedRecvOffset
        val sorted = oooSegments.entries
            .map { (off, bytes) -> off to bytes.size }
            .sortedBy { it.first - base }
        val merged = ArrayList<SackRange>(maxRanges)
        var curStart = sorted[0].first
        var curLen = sorted[0].second
        for (i in 1 until sorted.size) {
            val (nextStart, nextLen) = sorted[i]
            val gap = nextStart - (curStart + curLen)
            if (gap <= 0) {
                val newEndRel = (nextStart - curStart) + nextLen
                if (newEndRel > curLen) {
                    curLen = newEndRel
                }
            } else {
                appendSplitSackRanges(merged, curStart, curLen, maxRanges)
                if (merged.size >= maxRanges) return@synchronized merged
                curStart = nextStart
                curLen = nextLen
            }
        }
        appendSplitSackRanges(merged, curStart, curLen, maxRanges)
        merged
    }

    private fun appendSplitSackRanges(
        dst: MutableList<SackRange>,
        startOffset: Int,
        totalLength: Int,
        maxRanges: Int
    ) {
        var pos = startOffset
        var remaining = totalLength
        while (remaining > 0 && dst.size < maxRanges) {
            val chunk = remaining.coerceAtMost(0xFFFF)
            dst.add(SackRange(pos, chunk))
            pos += chunk
            remaining -= chunk
        }
    }

    private fun fitSackRangesForBudget(
        ranges: List<SackRange>,
        budgetBytes: Int,
        maxCount: Int
    ): List<SackRange> {
        if (ranges.isEmpty() || maxCount <= 0 || budgetBytes < 1 + SACK_ENTRY_BYTES) {
            return emptyList()
        }
        val fitCount = ((budgetBytes - 1) / SACK_ENTRY_BYTES).coerceAtMost(maxCount).coerceAtMost(ranges.size)
        return if (fitCount <= 0) emptyList() else ranges.subList(0, fitCount)
    }

    private fun sackBlockByteSize(ranges: List<SackRange>): Int =
        if (ranges.isEmpty()) 0 else 1 + ranges.size * SACK_ENTRY_BYTES

    private fun encodeSackBlock(ranges: List<SackRange>, dst: ByteArray, offset: Int) {
        if (ranges.isEmpty()) return
        dst[offset] = ranges.size.toByte()
        var cursor = offset + 1
        for (range in ranges) {
            DnsMuxHeader.writeInt(dst, cursor, range.startOffset)
            dst[cursor + 4] = ((range.length ushr 8) and 0xFF).toByte()
            dst[cursor + 5] = (range.length and 0xFF).toByte()
            cursor += SACK_ENTRY_BYTES
        }
    }

    private fun ingestStreamChunk(chunkOffset: Int, data: ByteArray): List<ByteArray> {
        synchronized(recvLock) {
            val endOffset = chunkOffset + data.size
            val diffFromExpected = chunkOffset - expectedRecvOffset
            val endDiff = endOffset - expectedRecvOffset

            if (endDiff <= 0) {
                // Entire chunk already received
                return emptyList()
            }

            if (diffFromExpected <= 0) {
                // Overlaps or starts exactly at expectedRecvOffset
                val skip = -diffFromExpected
                appendToAssembled(data, skip, data.size - skip)
                expectedRecvOffset += (data.size - skip)
                drainContiguousOoo()
            } else {
                // Out-of-order future chunk within window
                if (diffFromExpected + data.size <= recvCapacity && oooStoredBytes + data.size <= recvCapacity) {
                    val existing = oooSegments[chunkOffset]
                    if (existing == null || existing.size < data.size) {
                        if (existing != null) oooStoredBytes -= existing.size
                        oooSegments[chunkOffset] = data
                        oooStoredBytes += data.size
                    }
                }
            }

            return extractCompleteFramesLocked()
        }
    }

    private fun drainContiguousOoo() {
        while (oooSegments.isNotEmpty()) {
            var bestKey: Int? = null
            for (key in oooSegments.keys) {
                if ((key - expectedRecvOffset) <= 0) {
                    bestKey = key
                    break
                }
            }
            if (bestKey == null) break
            val seg = oooSegments.remove(bestKey) ?: break
            oooStoredBytes -= seg.size
            val skip = expectedRecvOffset - bestKey
            if (skip < seg.size) {
                appendToAssembled(seg, skip, seg.size - skip)
                expectedRecvOffset += (seg.size - skip)
            }
        }
    }

    private fun appendToAssembled(src: ByteArray, offset: Int, length: Int) {
        if (length <= 0) return
        for (i in offset until offset + length) {
            assembledBytes.add(src[i])
        }
    }

    private fun extractCompleteFramesLocked(): List<ByteArray> {
        val frames = ArrayList<ByteArray>()
        while (assembledBytes.size - assembledReadPos >= FRAME_LEN_PREFIX_BYTES) {
            val hi = assembledBytes[assembledReadPos].toInt() and 0xFF
            val lo = assembledBytes[assembledReadPos + 1].toInt() and 0xFF
            val frameLen = (hi shl 8) or lo
            if (frameLen <= 0 || frameLen > MAX_FRAME_BYTES) {
                // Stream desync safety: reset assembled tail
                assembledBytes.clear()
                assembledReadPos = 0
                break
            }
            val totalNeeded = FRAME_LEN_PREFIX_BYTES + frameLen
            if (assembledBytes.size - assembledReadPos < totalNeeded) {
                break
            }
            val frame = ByteArray(frameLen)
            val start = assembledReadPos + FRAME_LEN_PREFIX_BYTES
            for (i in 0 until frameLen) {
                frame[i] = assembledBytes[start + i]
            }
            assembledReadPos += totalNeeded
            frames.add(frame)
        }
        // Compact consumed prefix periodically
        if (assembledReadPos > 0) {
            if (assembledReadPos >= assembledBytes.size) {
                assembledBytes.clear()
                assembledReadPos = 0
            } else if (assembledReadPos >= 8192) {
                val remaining = assembledBytes.size - assembledReadPos
                for (i in 0 until remaining) {
                    assembledBytes[i] = assembledBytes[assembledReadPos + i]
                }
                while (assembledBytes.size > remaining) {
                    assembledBytes.removeAt(assembledBytes.lastIndex)
                }
                assembledReadPos = 0
            }
        }
        return frames
    }

    fun diagSnapshot(): DiagSnapshot {
        val recvOff = synchronized(recvLock) { expectedRecvOffset }
        return synchronized(sendLock) {
            val totalWritten = sendRing.size
            val pending = ((sendBaseOffset + totalWritten) - nextFreshOffset).coerceAtLeast(0)
            DiagSnapshot(
                freshSent = freshSegmentsSent,
                retxSent = retransmitSegmentsSent,
                pollsSent = pollPacketsSent,
                inFlightSegments = inFlight.count { !it.sacked },
                sendBaseOffset = sendBaseOffset,
                nextFreshOffset = nextFreshOffset,
                expectedRecvOffset = recvOff,
                pendingSendBytes = pending
            )
        }
    }

    fun reset() {
        synchronized(sendLock) {
            sendRing.clear()
            sendBaseOffset = 0
            nextFreshOffset = 0
            inFlight.clear()
            srttNanos = 0L
            rttVarNanos = 0L
            currentRtoNanos = defaultRtoNanos
            freshSegmentsSent = 0L
            retransmitSegmentsSent = 0L
            pollPacketsSent = 0L
        }
        synchronized(recvLock) {
            expectedRecvOffset = 0
            oooSegments.clear()
            oooStoredBytes = 0
            assembledBytes.clear()
            assembledReadPos = 0
        }
    }
}
