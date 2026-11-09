package com.whitertc.core.protocol

import com.whitertc.core.buffer.BufferView

/**
 * RFC 7983 First-Byte Demultiplexer Classification.
 * Routes incoming datagrams on the shared UDP 5-tuple without heap allocations.
 * Pure Kotlin Multiplatform implementation.
 */
enum class Rfc7983PacketType {
    STUN,       // 0x00 .. 0x03
    DTLS,       // 0x14 .. 0x19 (20..25)
    SRTP,       // 0x80 .. 0xBF where byte[1] & 0xFF is NOT in 192..223
    SRTCP,      // 0x80 .. 0xBF where byte[1] & 0xFF IS in 192..223 (e.g. 200=SR, 201=RR, 205=RTPFB)
    UNKNOWN
}

/**
 * Per-Port Socket Lifecycle State Machine.
 * Strictly forbids SRTP/SRTCP emission before DTLS Epoch 1 Finished completes.
 */
enum class PortHandshakeState {
    STUN_BINDING,
    DTLS_HANDSHAKING,
    SRTP_ACTIVE,
    FAILED
}

object Rfc7983Demux {
    fun classify(buf: ByteArray, offset: Int, length: Int): Rfc7983PacketType {
        if (length < 4 || offset < 0 || offset + 4 > buf.size) return Rfc7983PacketType.UNKNOWN
        val b0 = buf[offset].toInt() and 0xFF
        return when {
            b0 in 0..3 -> Rfc7983PacketType.STUN
            b0 in 20..25 -> Rfc7983PacketType.DTLS
            b0 in 128..191 -> {
                val ptOrRtcpType = buf[offset + 1].toInt() and 0xFF
                if (ptOrRtcpType in 192..223) Rfc7983PacketType.SRTCP else Rfc7983PacketType.SRTP
            }
            else -> Rfc7983PacketType.UNKNOWN
        }
    }

    fun classify(buf: ByteArray): Rfc7983PacketType = classify(buf, 0, buf.size)

    fun classify(buf: BufferView, offset: Int, length: Int): Rfc7983PacketType {
        if (length < 4 || offset < 0 || offset + 4 > buf.capacity()) return Rfc7983PacketType.UNKNOWN
        val b0 = buf.get(offset).toInt() and 0xFF
        return when {
            b0 in 0..3 -> Rfc7983PacketType.STUN
            b0 in 20..25 -> Rfc7983PacketType.DTLS
            b0 in 128..191 -> {
                val ptOrRtcpType = buf.get(offset + 1).toInt() and 0xFF
                if (ptOrRtcpType in 192..223) Rfc7983PacketType.SRTCP else Rfc7983PacketType.SRTP
            }
            else -> Rfc7983PacketType.UNKNOWN
        }
    }

    fun classify(buf: BufferView): Rfc7983PacketType = classify(buf, 0, buf.capacity())
}
