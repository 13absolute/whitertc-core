package com.whitertc.core.protocol

import kotlin.random.Random
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.time.monotonicNanos

/**
 * High-performance, zero-allocation framer for STUN ChannelData + RTP + VP8/Opus
 * with dynamic padding to evade DPI / TSPU heuristics and SFU validators.
 * Pure Kotlin Multiplatform implementation operating on [BufferView].
 */
class WebRtcMediaFramer(
    private val stunChannelNumber: Short = 0x4001.toShort(),
    private val videoSsrc: Int = Random.nextInt(),
    private val audioSsrc: Int = Random.nextInt()
) {
    private var videoSeq: Int = Random.nextInt(1, 0x8000)
    private var audioSeq: Int = Random.nextInt(1, 0x8000)
    private var videoPictureId: Int = Random.nextInt(0, 0x8000)
    private val baseNanoTime: Long = monotonicNanos()
    private val baseVideoTs: Long = Random.nextLong(0, 0x1_0000_0000L)
    private val baseAudioTs: Long = Random.nextLong(0, 0x1_0000_0000L)
    private val lock = Any()

    companion object {
        const val PT_OPUS: Int = 111
        const val PT_VP8: Int = 96

        // Overheads:
        // VP8: STUN(4) + RTP(12) + VP8Desc(4) + VP8Hdr(3) + LengthPrefix(2) = 25 bytes
        const val HEADER_OVERHEAD_VP8 = 25
        // Opus: STUN(4) + RTP(12) + LengthPrefix(2) = 18 bytes
        const val HEADER_OVERHEAD_OPUS = 18
        const val MAX_HEADER_OVERHEAD = HEADER_OVERHEAD_VP8

        /**
         * Calculates the theoretical safe L3 MTU for classic TURN ChannelData mode
         * over standard Ethernet (physical MTU [physicalMtu] = 1500 bytes).
         *
         * Overhead budget:
         *  - Outer IPv4 (20B) + UDP (8B) = 28 bytes.
         *  - ChannelData + RTP + VP8 framing = 25 bytes.
         *  - Noise AEAD session header (12B) + Poly1305 MAC (16B) = 28 bytes.
         *  Total overhead = 81 bytes -> 1500 - 81 = 1419 bytes.
         *
         * NOTE: For Direct WebRTC SRTP Mimicry mode, 1419 is NOT applicable because
         * standard libwebrtc (Chromium) enforces a strict 1200-byte wire datagram ceiling,
         * and DPI systems immediately flag packets > 1200 bytes as anomalous tunnels.
         * Direct WebRTC mode strictly uses [WebRtcMimicFramer.RECOMMENDED_TUN_MTU] = 1120 bytes.
         */
        fun calculateSafeTunnelMtu(physicalMtu: Int = 1500): Int {
            val udpIpOverhead = 28
            val cryptoOverhead = 28 // NoiseTunnelSession.CRYPTO_OVERHEAD
            return physicalMtu - udpIpOverhead - MAX_HEADER_OVERHEAD - cryptoOverhead
        }
    }

    data class DeframedPacket(
        val isAudio: Boolean,
        val channelNumber: Short,
        val rtpSeq: Int,
        val ssrc: Int,
        val payloadView: BufferView,
        val hasChannelData: Boolean = true
    )

    /**
     * Writes STUN ChannelData + RTP + Codec headers into the headroom before [payloadOffset],
     * and appends dynamic padding at the tail.
     * When [includeChannelData] is false, writes only RTP + Codec headers (for direct peer transmission via TURN).
     * Returns the framed slice of [buffer] ready to be sent over UDP.
     */
    fun framePacket(
        buffer: BufferView,
        payloadOffset: Int,
        payloadLen: Int,
        isEndOfFrame: Boolean = true,
        includeChannelData: Boolean = true
    ): BufferView {
        val isAudioProfile = payloadLen <= 160
        val targetMinSize = if (isAudioProfile) {
            Random.nextInt(80, 180)
        } else {
            maxOf(payloadLen, Random.nextInt(480, 920))
        }

        val paddingBytes = (targetMinSize - payloadLen).coerceIn(0, 255)

        // Fill padding tail with pseudorandom bytes (mimicking encrypted SRTP tail + auth tag)
        val tailPos = payloadOffset + payloadLen
        for (i in 0 until paddingBytes) {
            buffer.put(tailPos + i, Random.nextInt().toByte())
        }

        val elapsedNanos = monotonicNanos() - baseNanoTime
        val fullHeaderSize = if (isAudioProfile) HEADER_OVERHEAD_OPUS else HEADER_OVERHEAD_VP8
        val stunHeaderSize = if (includeChannelData) 4 else 0
        val rtpAndCodecHeaderSize = fullHeaderSize - 4
        val totalHeaderSize = stunHeaderSize + rtpAndCodecHeaderSize
        val startOffset = payloadOffset - totalHeaderSize
        val rtpBodyAndPayloadLen = rtpAndCodecHeaderSize + payloadLen + paddingBytes

        if (includeChannelData) {
            // 1. STUN ChannelData Header (4 bytes, RFC 5766)
            buffer.putShort(startOffset, stunChannelNumber)
            buffer.putShort(startOffset + 2, rtpBodyAndPayloadLen.toShort())
        }

        // 2. RTP Header (12 bytes, RFC 3550)
        val rtpOffset = startOffset + stunHeaderSize
        buffer.put(rtpOffset, 0x80.toByte()) // V=2, P=0, X=0, CC=0

        if (isAudioProfile) {
            // Opus Profile (PT 111, 48 kHz clock)
            buffer.put(rtpOffset + 1, PT_OPUS.toByte())
            val seq = synchronized(lock) {
                audioSeq = (audioSeq + 1) and 0xFFFF
                audioSeq
            }
            buffer.putShort(rtpOffset + 2, seq.toShort())
            val audioTs = (baseAudioTs + (elapsedNanos * 48_000L) / 1_000_000_000L).toInt()
            buffer.putInt(rtpOffset + 4, audioTs)
            buffer.putInt(rtpOffset + 8, audioSsrc)

            // Length prefix for exact payload extraction
            buffer.putShort(rtpOffset + 12, payloadLen.toShort())
        } else {
            // VP8 Video Profile (PT 96, 90 kHz clock, Marker bit on end of frame)
            val markerAndPt = (if (isEndOfFrame) 0x80 else 0x00) or PT_VP8
            buffer.put(rtpOffset + 1, markerAndPt.toByte())
            val (seq, picId) = synchronized(lock) {
                videoSeq = (videoSeq + 1) and 0xFFFF
                if (isEndOfFrame) {
                    videoPictureId = (videoPictureId + 1) and 0x7FFF
                }
                videoSeq to videoPictureId
            }
            buffer.putShort(rtpOffset + 2, seq.toShort())

            val frameIndex = elapsedNanos / 33_333_333L // 30 fps
            val videoTs = (baseVideoTs + frameIndex * 3000L).toInt()
            buffer.putInt(rtpOffset + 4, videoTs)
            buffer.putInt(rtpOffset + 8, videoSsrc)

            // 3. VP8 Payload Descriptor (4 bytes, RFC 7741)
            val vp8Offset = rtpOffset + 12
            buffer.put(vp8Offset, 0x90.toByte())     // X=1, S=1
            buffer.put(vp8Offset + 1, 0x80.toByte()) // I=1 (PictureID present)
            buffer.putShort(vp8Offset + 2, (0x8000 or picId).toShort())

            // 4. VP8 Uncompressed Payload Header (3 bytes, P-frame: P=1, H=1)
            buffer.put(vp8Offset + 4, 0x11.toByte())
            buffer.put(vp8Offset + 5, 0x00.toByte())
            buffer.put(vp8Offset + 6, 0x00.toByte())

            // Length prefix
            buffer.putShort(vp8Offset + 7, payloadLen.toShort())
        }

        val totalLength = totalHeaderSize + payloadLen + paddingBytes
        return buffer.slice(startOffset, totalLength)
    }

    /**
     * Strips STUN ChannelData (if present), RTP, and VP8/Opus headers, returning original payload.
     * Adaptively detects both client ChannelData frames (0x4000..0x7FFF) and raw RTP frames (RFC 5766 peer relay).
     */
    fun deframePacket(
        buffer: BufferView,
        offset: Int = 0,
        length: Int = buffer.capacity() - offset
    ): DeframedPacket? {
        if (length < 12) return null
        val startPos = offset
        val firstByte = buffer.get(startPos).toInt() and 0xFF

        // Check if packet starts with STUN ChannelData (0x4000..0x7FFF)
        val hasChannelData = (firstByte and 0xC0) == 0x40
        val channelNumber: Short
        val channelDataLen: Int
        val rtpOffset: Int

        if (hasChannelData) {
            if (length < 16) return null
            channelNumber = buffer.getShort(startPos)
            channelDataLen = buffer.getShort(startPos + 2).toInt() and 0xFFFF
            if (length < 4 + channelDataLen) return null
            rtpOffset = startPos + 4
        } else {
            // Raw RTP packet from TURN relay peer (RFC 5766 Section 10.4)
            channelNumber = stunChannelNumber
            channelDataLen = length
            rtpOffset = startPos
        }

        val versionAndFlags = buffer.get(rtpOffset).toInt() and 0xFF
        if ((versionAndFlags ushr 6) != 2) return null // Must be RTP v2

        val ptByte = buffer.get(rtpOffset + 1).toInt() and 0xFF
        val payloadType = ptByte and 0x7F
        val seq = buffer.getShort(rtpOffset + 2).toInt() and 0xFFFF
        val ssrc = buffer.getInt(rtpOffset + 8)
        val packetEnd = if (hasChannelData) startPos + 4 + channelDataLen else startPos + channelDataLen

        return when (payloadType) {
            PT_OPUS -> {
                if (channelDataLen < 12 + 2) return null
                val payloadLen = buffer.getShort(rtpOffset + 12).toInt() and 0xFFFF
                val dataOffset = rtpOffset + 14
                if (dataOffset + payloadLen > packetEnd) return null

                val slice = buffer.slice(dataOffset, payloadLen)
                DeframedPacket(
                    isAudio = true,
                    channelNumber = channelNumber,
                    rtpSeq = seq,
                    ssrc = ssrc,
                    payloadView = slice,
                    hasChannelData = hasChannelData
                )
            }
            PT_VP8 -> {
                if (channelDataLen < 12 + 7 + 2) return null
                val vp8Offset = rtpOffset + 12
                val payloadLen = buffer.getShort(vp8Offset + 7).toInt() and 0xFFFF
                val dataOffset = vp8Offset + 9
                if (dataOffset + payloadLen > packetEnd) return null

                val slice = buffer.slice(dataOffset, payloadLen)
                DeframedPacket(
                    isAudio = false,
                    channelNumber = channelNumber,
                    rtpSeq = seq,
                    ssrc = ssrc,
                    payloadView = slice,
                    hasChannelData = hasChannelData
                )
            }
            else -> null
        }
    }
}
