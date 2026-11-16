package com.whitertc.core.protocol

import com.whitertc.core.buffer.BufferView
import com.whitertc.core.reliability.TransportTier
import com.whitertc.core.time.monotonicNanos

/**
 * Binary 16-byte header codec for TURN-Mux multipath L3 overlay frames.
 * Pure Kotlin Multiplatform implementation.
 *
 * Header Layout (16 Bytes):
 * 0..0:   frameType (8-bit)
 * 1..1:   pathId (8-bit)
 * 2..3:   senderTimestamp100us (16-bit wrapping timestamp at 100 µs resolution)
 * 4..7:   pathSeqNum (32-bit monotonic sequence number within this path)
 * 8..9:   streamOrFlowId (16-bit StreamID or 5-tuple flow hash)
 * 10..11: flagsOrReserved (16-bit):
 *         - Byte 10 (bits 8..11): TransportTier (0x00=Direct, 0x01=Constrained, 0x02=Balanced, 0x03=Performance)
 *         - Byte 10 (bits 12..15): Tier sub-flags
 *         - Byte 11 (bits 0..7): Control flags
 * 12..15: seqOrOffset (32-bit byte offset or global tunnel sequence TSeq)
 */
object TurnMuxFrame {
    const val HEADER_SIZE = 16

    // Frame Types
    const val TYPE_L3_DATAGRAM: Byte = 0x01
    const val TYPE_STREAM_DATA: Byte = 0x02
    const val TYPE_STREAM_CTRL: Byte = 0x03
    /** Reserved for inner L4-FEC repair. Note that TarotFecController operates at the raw outer ciphertext datagram layer (isParityPacket) to recover drops pre-decryption. */
    const val TYPE_FEC_REPAIR: Byte = 0x04
    const val TYPE_TELEM_FEEDBACK: Byte = 0x05
    /** Chaff / Comfort Noise frame emitted during idle intervals to maintain NAT state and RTP pacing. */
    const val TYPE_CHAFF_HEARTBEAT: Byte = 0x06

    // Wire Flags & Transport Tier In-Band Signaling (bytes 10..11)
    const val MASK_TIER = 0x0F
    const val SHIFT_TIER = 8

    fun encodeFlags(tier: TransportTier, flags: Int = 0): Int {
        val tierBits = (tier.wireId.toInt() and MASK_TIER) shl SHIFT_TIER
        return (tierBits or (flags and 0x00FF)) and 0xFFFF
    }

    fun extractTier(flagsOrReserved: Int): TransportTier? {
        val tierId = ((flagsOrReserved ushr SHIFT_TIER) and MASK_TIER).toByte()
        return TransportTier.fromWireId(tierId)
    }

    data class Header(
        val frameType: Byte,
        val pathId: Int,
        val timestamp100us: Int,
        val pathSeqNum: Long,
        val streamOrFlowId: Int,
        val flagsOrReserved: Int,
        val seqOrOffset: Long,
        val transportTier: TransportTier? = extractTier(flagsOrReserved)
    )

    /**
     * Converts a nanosecond monotonic timestamp into a wrapping 16-bit timestamp at 100 µs ticks.
     */
    fun nowTimestamp100us(nowNanos: Long = monotonicNanos()): Short {
        return ((nowNanos / 100_000L) and 0xFFFFL).toShort()
    }

    /**
     * Calculates the wrapping difference between two 100 µs timestamps in microseconds.
     */
    fun timestampDiffUs(sendTimestamp: Short, recvTimestamp: Short): Int {
        val send = sendTimestamp.toInt() and 0xFFFF
        val recv = recvTimestamp.toInt() and 0xFFFF
        val diffTicks = (recv - send) and 0xFFFF
        return diffTicks * 100
    }

    /**
     * Writes a 16-byte TURN-Mux header directly into [buffer] at [offset].
     */
    fun writeHeader(
        buffer: BufferView,
        offset: Int,
        frameType: Byte,
        pathId: Int,
        timestamp100us: Short,
        pathSeqNum: Long,
        streamOrFlowId: Int,
        flagsOrReserved: Int = 0,
        seqOrOffset: Long
    ) {
        require(buffer.capacity() >= offset + HEADER_SIZE) {
            "Buffer capacity too small for 16-byte TURN-Mux header: ${buffer.capacity()} < ${offset + HEADER_SIZE}"
        }
        buffer.put(offset, frameType)
        buffer.put(offset + 1, (pathId and 0xFF).toByte())
        buffer.putShort(offset + 2, timestamp100us)
        buffer.putInt(offset + 4, (pathSeqNum and 0xFFFFFFFFL).toInt())
        buffer.putShort(offset + 8, (streamOrFlowId and 0xFFFF).toShort())
        buffer.putShort(offset + 10, (flagsOrReserved and 0xFFFF).toShort())
        buffer.putInt(offset + 12, (seqOrOffset and 0xFFFFFFFFL).toInt())
    }

    /**
     * Decodes the 16-byte TURN-Mux header from [buffer] at [offset].
     */
    fun readHeader(buffer: BufferView, offset: Int): Header {
        require(buffer.capacity() >= offset + HEADER_SIZE) {
            "Buffer has insufficient bytes for TURN-Mux header"
        }
        val frameType = buffer.get(offset)
        val pathId = buffer.get(offset + 1).toInt() and 0xFF
        val timestamp = buffer.getShort(offset + 2).toInt() and 0xFFFF
        val pathSeq = buffer.getInt(offset + 4).toLong() and 0xFFFFFFFFL
        val streamOrFlowId = buffer.getShort(offset + 8).toInt() and 0xFFFF
        val reserved = buffer.getShort(offset + 10).toInt() and 0xFFFF
        val seqOrOffset = buffer.getInt(offset + 12).toLong() and 0xFFFFFFFFL

        return Header(
            frameType = frameType,
            pathId = pathId,
            timestamp100us = timestamp,
            pathSeqNum = pathSeq,
            streamOrFlowId = streamOrFlowId,
            flagsOrReserved = reserved,
            seqOrOffset = seqOrOffset,
            transportTier = extractTier(reserved)
        )
    }
}
