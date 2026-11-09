package com.whitertc.core.protocol

import kotlin.math.abs
import kotlin.math.ceil
import kotlin.math.ln
import kotlin.math.sign
import kotlin.random.Random
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.crypto.CryptoProvider
import com.whitertc.core.engine.ChannelMediaType
import com.whitertc.core.time.monotonicNanos

fun interface TwccCounter {
    fun getAndIncrement(): Int
}

/**
 * High-performance WebRTC SFU Mimicry Framer.
 * Pure Kotlin Multiplatform implementation operating on [BufferView] and [CryptoProvider].
 *
 * Implements:
 * 1. RFC 3550 RTP Header (V=2, X=1)
 * 2. RFC 8285 One-Byte Header Extensions (0xBEDE) with abs-send-time (ID 2/3) and transport-wide-cc (ID 3/5)
 * 3. RFC 7741 VP8 Payload Descriptor with Always-15-bit PictureID (M=1)
 * 4. RFC 7587 Opus Audio Header (25B total) with RFC 6716 TOC byte (0x78)
 * 5. Chromium RtpPacketizerVp8 equal-size frame splitting (intra-frame packet delta <= 1 byte)
 * 6. RFC 8593 Laplacian video frame size distribution generator
 * 7. Single-pass ChaCha20-Poly1305 AEAD wire format matching RFC 7714 SRTP_AEAD_AES_128_GCM
 */
class WebRtcMimicFramer(
    val videoSsrc: Int = Random.nextInt(),
    val audioSsrc: Int = Random.nextInt(),
    val portIndex: Int = 0,
    val profile: MediaTrackProfile = MediaTrackProfile.VP8_SIMULCAST_MID,
    val noiseAeadKey: ByteArray? = null,
    private val twccCounter: TwccCounter? = null,
    private val randomDouble: (() -> Double)? = null
) {
    // Secondary constructor matching research 6 reference implementation
    constructor(
        portIndex: Int,
        localSsrc: Int,
        profile: MediaTrackProfile,
        noiseAeadKey: ByteArray,
        twccCounter: TwccCounter? = null,
        randomDouble: (() -> Double)? = null
    ) : this(
        videoSsrc = localSsrc,
        audioSsrc = localSsrc,
        portIndex = portIndex,
        profile = profile,
        noiseAeadKey = noiseAeadKey,
        twccCounter = twccCounter,
        randomDouble = randomDouble
    )

    private val lock = Any()

    private var videoSeq: Int = Random.nextInt(1, 0x7FFF)
    private var audioSeq: Int = Random.nextInt(1, 0x7FFF)
    private var internalTwccSeq: Int = Random.nextInt(1, 0x8000)
    private var pictureId: Int = Random.nextInt(0, 0x8000)
    private var tl0PicIdx: Int = Random.nextInt(0, 256)
    private var frameCounter: Long = 0L

    var currentRtpTimestamp: Long = Random.nextLong(0, 0x1_0000_0000L)
        private set

    private var audioTimestamp48kHz: Long = Random.nextLong(0, 0x1_0000_0000L)

    private var lastFrameTimeUs: Long = 0L
    private var lastPacketTimeUs: Long = 0L
    private var packetsInCurrentFrame: Int = 0
    private var lastAudioTimeUs: Long = 0L

    private var forceKeyFrame: Boolean = false

    fun requestKeyFrame() = synchronized(lock) {
        forceKeyFrame = true
    }

    // Chromium Temporal Layer pattern: 0 -> 2 -> 1 -> 2
    private val temporalLayerPattern = intArrayOf(0, 2, 1, 2)

    private val scaleB = 0.15
    private val scaleT = 0.15

    companion object {
        /**
         * Strict Chromium / Pion WebRTC ceiling for UDP payload size.
         * Real-world WebRTC implementations (libwebrtc, Chromium, Firefox) limit RTP packets to 1200 bytes
         * to strictly guarantee that outer IP datagrams never exceed the IPv6 minimum link MTU (1280 bytes)
         * or cellular PMTU (typically 1360-1420 bytes), preventing IP fragmentation by middleboxes and TSPU.
         */
        const val MAX_RTP_PACKET_SIZE = 1200

        const val RTP_PLUS_EXT_LEN = 24      // 12B RTP Fixed + 12B RFC 8285 (abs-send-time + twcc)
        const val VP8_PREFIX_LEN = 7         // 4B RFC 7741 Descriptor + 3B VP8 Payload Header
        const val VP8_HEADER_LEN = RTP_PLUS_EXT_LEN + VP8_PREFIX_LEN // 31 bytes
        const val OPUS_HEADER_LEN = 25       // 12B RTP + 12B RFC 8285 + 1B RFC 6716 TOC
        const val POLY1305_TAG_LEN = 16      // 16B AEAD Tag (matches SRTP_AEAD_AES_128_GCM)

        val PT_VP8 = ChannelMediaType.VIDEO.rtpPayloadType
        val PT_OPUS = ChannelMediaType.AUDIO.rtpPayloadType

        const val RTP_CLEAR_HEADER_LEN = 24 // 12B Fixed RTP + 12B 0xBEDE Extension
        const val VP8_DESCRIPTOR_LEN = 7    // 7B VP8 Payload Descriptor
        const val AEAD_TAG_LEN = 16         // 16B Poly1305 / AES-GCM tag
        const val MAX_VP8_CHUNK_PAYLOAD = 1145 // 1200 - 24 (RTP) - 7 (VP8) - 2 (chunk metadata) - 16 (tag) - 6 margin

        const val MAX_INNER_PAYLOAD = MAX_RTP_PACKET_SIZE - VP8_HEADER_LEN - POLY1305_TAG_LEN // 1153 bytes

        /**
         * Recommended MTU for the virtual TUN interface (`tun0`).
         *
         * Exact Encapsulation Breakdown (Inner L3 Packet -> Outer UDP Datagram):
         *  - Clear VP8 SRTP Header:    31 bytes (12B RTP + 12B 0xBEDE TWCC/AST + 7B VP8 Descriptor)
         *  - Noise Session Framing:     12 bytes (4B SessionIndex + 8B Nonce Counter)
         *  - TurnMux Multipath Header:  16 bytes (FrameType, PathId, Timestamp, Seq, FlowHash)
         *  - Poly1305 AEAD Tag:         16 bytes (Authenticates AAD + Ciphertext)
         *  -----------------------------------------------------------------------------------------
         *  Total Tunnel Overhead:       75 bytes (69 bytes for Opus audio)
         *
         *  At TUN MTU = 1120 bytes:
         *   - Max UDP Payload:          1120 + 75 = 1195 bytes (strictly <= 1200B Chromium WebRTC ceiling)
         *   - Outer IPv4 Wire Size:     1195 + 28 = 1223 bytes (Outer IPv4 20B + UDP 8B)
         *   - Outer IPv6 Wire Size:     1195 + 48 = 1243 bytes (Outer IPv6 40B + UDP 8B)
         *
         * Why 1120 is strictly required:
         *  1. DPI / TSPU Invariant: Real WebRTC traffic never emits >1200B UDP packets. Any "WebRTC"
         *     packet >1200B is an immediate forensic anomaly for DPI classifiers.
         *  2. Zero IP Fragmentation: 1223B (IPv4) / 1243B (IPv6) is strictly below the global IPv6
         *     minimum MTU (1280B) and cellular GTP-U MTU (1360-1420B). It guarantees 0% fragmentation drops.
         *  3. SIMD / Block Alignment: 1120 is an exact multiple of 16 bytes.
         *  4. TCP MSS Optimization: Produces an exact TCP MSS of 1080 bytes (1120 - 40B IPv4/TCP header).
         */
        const val RECOMMENDED_TUN_MTU = 1120
    }

    data class DeframedMimicPacket(
        val isAudio: Boolean,
        val rtpSeq: Int,
        val ssrc: Int,
        val headerLen: Int,
        val payload: BufferView,
        val twccSeq: Int = -1,
        val absSendTime24: Int = -1,
        val rtpTimestamp: Long = 0L
    )

    /**
     * Computes Chromium RtpPacketizerVp8 equal-size packet payload lengths for a frame of [frameBytes],
     * ensuring that intra-frame packet size differences are <= 1 byte (defeating IMC '23 delta heuristics).
     */
    fun computeEqualSplitSizes(frameBytes: Int, maxPayload: Int = minOf(RECOMMENDED_TUN_MTU, MAX_INNER_PAYLOAD)): IntArray {
        val numPackets = ceil(frameBytes.toDouble() / maxPayload.toDouble()).toInt().coerceAtLeast(1)
        val baseSize = frameBytes / numPackets
        val remainder = frameBytes % numPackets
        return IntArray(numPackets) { idx ->
            baseSize + if (idx < remainder) 1 else 0
        }
    }

    /**
     * Generates an RFC 8593 Section 5.3 Laplacian-distributed synthetic video frame size target.
     */
    fun sampleLaplacianFrameSize(targetBitrateBps: Long, fps: Int = 30, isKeyFrame: Boolean = false): Int {
        val b0 = (targetBitrateBps / (8 * fps)).toDouble()
        val u = (randomDouble?.invoke() ?: Random.nextDouble()).let { it - 0.5 }.coerceIn(-0.499, 0.499)
        val scaleB = if (isKeyFrame) 0.22 else 0.15
        val deltaB = -scaleB * sign(u) * ln(1.0 - 2.0 * abs(u))
        val multiplier = if (isKeyFrame) 4.8 else 1.0
        return (b0 * multiplier * (1.0 + deltaB)).toInt().coerceIn(300, 24_000)
    }

    /**
     * Advances the Virtual Frame Metronome (33.33ms for 30fps or 16.67ms for 60fps)
     * using RFC 8593 Section 5.3 Laplacian interval and frame-size sampling.
     * Returns the target frame byte budget B_target for this frame window.
     */
    fun advanceVirtualVideoFrame(targetBitrateBps: Long): Int = synchronized(lock) {
        val clampedRate = targetBitrateBps.coerceIn(profile.minBitrateBps, profile.maxBitrateBps)
        val deltaT = sampleLaplacian(scaleT).coerceIn(-0.15, 0.15)
        val baseTicks = profile.clockRateHz / profile.fps
        val frameTicks = (baseTicks * (1.0 + deltaT)).toLong().coerceAtLeast(1L)

        currentRtpTimestamp = (currentRtpTimestamp + frameTicks) and 0xFFFFFFFFL
        pictureId = (pictureId + 1) and 0x7FFF
        val tid = temporalLayerPattern[(frameCounter % 4).toInt()]
        if (tid == 0) {
            tl0PicIdx = (tl0PicIdx + 1) and 0xFF
        }
        frameCounter++

        val b0 = (clampedRate / (8L * profile.fps)).toDouble()
        val deltaB = sampleLaplacian(scaleB).coerceIn(-0.45, 0.85)
        return (b0 * (1.0 + deltaB)).toInt().coerceIn(600, 48_000)
    }

    /**
     * Writes the 31-byte cleartext WebRTC Video (PT 96 VP8) outer header into [dst] at [offset].
     * Synchronized to the Virtual Frame Metronome (30fps / 33.33ms nominal interval) so that
     * all packets within the frame window share identical RTP timestamps and 15-bit PictureID.
     */
    fun writeVp8SrtpHeader(
        dst: BufferView,
        offset: Int = 0,
        isFirstPacketOfFrame: Boolean? = null,
        isLastPacketOfFrame: Boolean? = null,
        isKeyFrame: Boolean = false,
        nowMicros: Long = monotonicNanos() / 1000L
    ): Int = synchronized(lock) {
        val frameIntervalUs = 1_000_000L / profile.fps
        val isNewFrameWindow = (lastFrameTimeUs == 0L || (nowMicros - lastFrameTimeUs >= frameIntervalUs))

        if (isNewFrameWindow) {
            advanceVirtualVideoFrame(targetBitrateBps = 4_000_000L)
            lastFrameTimeUs = nowMicros
            packetsInCurrentFrame = 1
        } else {
            packetsInCurrentFrame++
            if (isFirstPacketOfFrame == true) {
                pictureId = (pictureId + 1) and 0x7FFF
                currentRtpTimestamp = (currentRtpTimestamp + 3000L) and 0xFFFFFFFFL
            }
        }

        val effectiveFirst = isFirstPacketOfFrame ?: isNewFrameWindow

        val effectiveLast = isLastPacketOfFrame ?: run {
            // Standalone or burst boundary if gap > 2.5ms
            (nowMicros - lastPacketTimeUs > 2500L)
        }
        lastPacketTimeUs = nowMicros

        videoSeq = (videoSeq + 1) and 0xFFFF
        val twcc = twccCounter?.getAndIncrement()?.and(0xFFFF) ?: run {
            internalTwccSeq = (internalTwccSeq + 1) and 0xFFFF
            internalTwccSeq
        }

        var cur = offset

        // 1. Fixed 12-Byte RTP Header (Bytes 0..11)
        dst.put(cur, 0x90.toByte()) // V=2, P=0, X=1, CC=0
        val markerAndPt = (if (effectiveLast) 0x80 else 0x00) or PT_VP8
        dst.put(cur + 1, markerAndPt.toByte())
        dst.putShort(cur + 2, videoSeq.toShort())
        dst.putInt(cur + 4, currentRtpTimestamp.toInt())
        dst.putInt(cur + 8, videoSsrc)
        cur += 12

        // 2. 12-Byte RFC 8285 One-Byte Header Extension (Bytes 12..23)
        dst.putShort(cur, 0xBEDE.toShort()) // Magic word
        dst.putShort(cur + 2, 0x0002.toShort()) // 2 x 32-bit words = 8 bytes

        // Extension 1: abs-send-time (ID=2, Len=3 bytes -> 0x22)
        val absSendTime24 = (((nowMicros shl 18) / 1_000_000L) and 0xFFFFFFL).toInt()
        dst.put(cur + 4, 0x22.toByte())
        dst.put(cur + 5, (absSendTime24 ushr 16).toByte())
        dst.put(cur + 6, (absSendTime24 ushr 8).toByte())
        dst.put(cur + 7, absSendTime24.toByte())

        // Extension 2: transport-wide-cc (ID=3, Len=2 bytes -> 0x31) + 1B padding
        dst.put(cur + 8, 0x31.toByte())
        dst.putShort(cur + 9, twcc.toShort())
        dst.put(cur + 11, 0x00.toByte()) // Padding to 32-bit boundary
        cur += 12

        // 3. 4-Byte RFC 7741 VP8 Payload Descriptor (Bytes 24..27)
        val effectiveKeyFrame = isKeyFrame || forceKeyFrame || (frameCounter % 150L == 0L)
        val descByte0 = if (effectiveFirst || effectiveKeyFrame) 0x90 else 0x80
        dst.put(cur, descByte0.toByte())
        dst.put(cur + 1, 0x80.toByte()) // I=1 (PictureID present)
        // Always 15-bit PictureID (M=1)
        dst.putShort(cur + 2, (0x8000 or (pictureId and 0x7FFF)).toShort())
        cur += 4

        // 4. 3-Byte RFC 6386 VP8 Payload Header (Bytes 28..30)
        val vp8Byte0 = if (effectiveKeyFrame) 0x10 else 0x31
        dst.put(cur, vp8Byte0.toByte())
        dst.put(cur + 1, 0x01.toByte())
        dst.put(cur + 2, 0x00.toByte())
        cur += 3

        if (effectiveLast && forceKeyFrame) {
            forceKeyFrame = false
        }

        return cur - offset // 31 bytes written
    }

    /**
     * Writes a 25-byte cleartext WebRTC Audio (PT 111 Opus) header + RFC 6716 TOC byte into [dst] at [offset]
     * for encapsulating small latency-sensitive L3 packets (TCP ACKs, DNS queries) at 20ms cadence.
     */
    fun writeOpusSrtpHeader(
        dst: BufferView,
        offset: Int = 0,
        nowMicros: Long = monotonicNanos() / 1000L
    ): Int = synchronized(lock) {
        audioSeq = (audioSeq + 1) and 0xFFFF
        val twcc = twccCounter?.getAndIncrement()?.and(0xFFFF) ?: run {
            internalTwccSeq = (internalTwccSeq + 1) and 0xFFFF
            internalTwccSeq
        }
        val elapsedUs = if (lastAudioTimeUs == 0L) 20_000L else (nowMicros - lastAudioTimeUs)
        val elapsedFrames = (elapsedUs / 20_000L).coerceAtLeast(1L)
        audioTimestamp48kHz = (audioTimestamp48kHz + elapsedFrames * 960L) and 0xFFFFFFFFL
        lastAudioTimeUs = nowMicros

        var cur = offset

        // 1. Fixed 12-Byte RTP Header
        dst.put(cur, 0x90.toByte()) // V=2, P=0, X=1, CC=0
        dst.put(cur + 1, PT_OPUS.toByte()) // M=0, PT=111 (Opus)
        dst.putShort(cur + 2, audioSeq.toShort())
        dst.putInt(cur + 4, audioTimestamp48kHz.toInt())
        dst.putInt(cur + 8, audioSsrc)
        cur += 12

        // 2. 12-Byte RFC 8285 Header Extension
        dst.putShort(cur, 0xBEDE.toShort())
        dst.putShort(cur + 2, 0x0002.toShort())
        val absSendTime24 = (((nowMicros shl 18) / 1_000_000L) and 0xFFFFFFL).toInt()
        dst.put(cur + 4, 0x22.toByte())
        dst.put(cur + 5, (absSendTime24 ushr 16).toByte())
        dst.put(cur + 6, (absSendTime24 ushr 8).toByte())
        dst.put(cur + 7, absSendTime24.toByte())
        dst.put(cur + 8, 0x31.toByte())
        dst.putShort(cur + 9, twcc.toShort())
        dst.put(cur + 11, 0x00.toByte())
        cur += 12

        // 3. RFC 6716 Opus TOC Byte: config=15 (Fullband 20ms), s=0 (Mono), c=0 (1 frame) -> 0x78
        dst.put(cur, 0x78.toByte())
        cur += 1

        return cur - offset // 25 bytes written
    }

    /**
     * Aggregates a batch of L3 VPN datagrams into a contiguous Virtual Frame buffer,
     * executes Chromium's RtpPacketizerVp8::GeneratePacketsSplitPayloadBalanced so that
     * all packets in the frame differ in length by AT MOST 1 BYTE, sets S=1 on chunk 0
     * and M=1 strictly on chunk N-1, and encrypts each packet in a single pass.
     */
    fun frameAndSplitBalancedVideoBatch(
        l3Datagrams: List<ByteArray>,
        nowMonoNanos: Long = monotonicNanos()
    ): List<ByteArray> {
        if (l3Datagrams.isEmpty()) return emptyList()
        val key = noiseAeadKey ?: error("noiseAeadKey must be configured to use frameAndSplitBalancedVideoBatch")

        val rawTotalLen = l3Datagrams.sumOf { 2 + it.size }
        val maxChunk = MAX_VP8_CHUNK_PAYLOAD
        val minPerPacket = 1000
        val neededPackets = maxOf(1, (rawTotalLen + maxChunk - 1) / maxChunk)
        val jitter = if (neededPackets > 1) (((frameCounter * 37L) and 0x7FFFFFFFL) % 5).toInt() * 40 else 0
        val targetFrameBytes = maxOf(rawTotalLen, neededPackets * minPerPacket) + jitter
        var numPackets = maxOf(neededPackets, (targetFrameBytes + maxChunk - 1) / maxChunk)
        val totalFrameBytes = maxOf(rawTotalLen, targetFrameBytes)

        while ((totalFrameBytes / numPackets) > maxChunk) {
            numPackets++
        }

        val frameArray = ByteArray(totalFrameBytes)
        var writePos = 0
        for (pkt in l3Datagrams) {
            frameArray[writePos] = (pkt.size ushr 8).toByte()
            frameArray[writePos + 1] = (pkt.size and 0xFF).toByte()
            pkt.copyInto(frameArray, writePos + 2)
            writePos += 2 + pkt.size
        }

        val basePayloadSize = totalFrameBytes / numPackets
        val remainder = totalFrameBytes % numPackets

        val outPackets = ArrayList<ByteArray>(numPackets)
        var readOffset = 0
        val tid = temporalLayerPattern[(frameCounter % 4).toInt()]
        frameCounter++

        for (chunkIdx in 0 until numPackets) {
            val chunkLen = basePayloadSize + if (chunkIdx < remainder) 1 else 0
            val isFirstChunk = (chunkIdx == 0)
            val isLastChunk = (chunkIdx == numPackets - 1)

            val srtpPacket = buildSinglePassSrtpPacket(
                key = key,
                payloadSlice = frameArray,
                sliceOffset = readOffset,
                sliceLen = chunkLen,
                isFirstOfFrame = isFirstChunk,
                isLastOfFrame = isLastChunk,
                chunkIndex = chunkIdx,
                totalChunks = numPackets,
                tid = tid,
                nowMonoNanos = nowMonoNanos
            )
            outPackets.add(srtpPacket)
            readOffset += chunkLen
        }
        return outPackets
    }

    private fun buildSinglePassSrtpPacket(
        key: ByteArray,
        payloadSlice: ByteArray,
        sliceOffset: Int,
        sliceLen: Int,
        isFirstOfFrame: Boolean,
        isLastOfFrame: Boolean,
        chunkIndex: Int,
        totalChunks: Int,
        tid: Int,
        nowMonoNanos: Long
    ): ByteArray {
        val seq = videoSeq and 0xFFFF
        videoSeq = (videoSeq + 1) and 0xFFFF
        val twccSeq = twccCounter?.getAndIncrement()?.and(0xFFFF) ?: run {
            internalTwccSeq = (internalTwccSeq + 1) and 0xFFFF
            internalTwccSeq
        }

        val aadHeader = ByteArray(RTP_CLEAR_HEADER_LEN)

        // Byte 0: V=2 (10), P=0 (0), X=1 (1), CC=0 (0000) -> 0x90
        aadHeader[0] = 0x90.toByte()
        val markerBit = if (profile.isVideoVp8 && isLastOfFrame) 0x80 else 0x00
        aadHeader[1] = (markerBit or (profile.payloadType and 0x7F)).toByte()
        aadHeader[2] = (seq ushr 8).toByte()
        aadHeader[3] = (seq and 0xFF).toByte()
        aadHeader[4] = (currentRtpTimestamp ushr 24).toByte()
        aadHeader[5] = (currentRtpTimestamp ushr 16).toByte()
        aadHeader[6] = (currentRtpTimestamp ushr 8).toByte()
        aadHeader[7] = (currentRtpTimestamp and 0xFF).toByte()
        aadHeader[8] = (videoSsrc ushr 24).toByte()
        aadHeader[9] = (videoSsrc ushr 16).toByte()
        aadHeader[10] = (videoSsrc ushr 8).toByte()
        aadHeader[11] = (videoSsrc and 0xFF).toByte()

        // RFC 8285 One-Byte Header Extension (0xBEDE, length = 2 words = 8 bytes)
        aadHeader[12] = 0xBE.toByte()
        aadHeader[13] = 0xDE.toByte()
        aadHeader[14] = 0x00.toByte()
        aadHeader[15] = 0x02.toByte()

        // Extension 1: abs-send-time (ID=3, len=3 bytes -> 0x32): 24-bit 6.18 fixed-point seconds
        val absSendTime24 = (((nowMonoNanos * 262_144L) / 1_000_000_000L) and 0xFFFFFFL).toInt()
        aadHeader[16] = 0x32.toByte()
        aadHeader[17] = ((absSendTime24 ushr 16) and 0xFF).toByte()
        aadHeader[18] = ((absSendTime24 ushr 8) and 0xFF).toByte()
        aadHeader[19] = (absSendTime24 and 0xFF).toByte()

        // Extension 2: transport-wide-cc (ID=5, len=2 bytes -> 0x51): 16-bit sequence + 1B 0x00 pad
        aadHeader[20] = 0x51.toByte()
        aadHeader[21] = (twccSeq ushr 8).toByte()
        aadHeader[22] = (twccSeq and 0xFF).toByte()
        aadHeader[23] = 0x00.toByte()

        val vp8Len = if (profile.isVideoVp8) VP8_DESCRIPTOR_LEN else 0
        val plainArray = ByteArray(vp8Len + 2 + sliceLen)
        if (profile.isVideoVp8) {
            plainArray[0] = (0x80 or (if (isFirstOfFrame) 0x10 else 0x00)).toByte()
            plainArray[1] = 0xE0.toByte()
            val pid = (0x8000 or (pictureId and 0x7FFF))
            plainArray[2] = (pid ushr 8).toByte()
            plainArray[3] = (pid and 0xFF).toByte()
            plainArray[4] = (tl0PicIdx and 0xFF).toByte()
            plainArray[5] = (((tid and 0x03) shl 6) or 0x20).toByte()
            plainArray[6] = 0x11.toByte()
        }
        plainArray[vp8Len] = chunkIndex.toByte()
        plainArray[vp8Len + 1] = totalChunks.toByte()
        payloadSlice.copyInto(plainArray, vp8Len + 2, sliceOffset, sliceOffset + sliceLen)

        val nonce = ByteArray(12)
        nonce[0] = (videoSsrc ushr 24).toByte()
        nonce[1] = (videoSsrc ushr 16).toByte()
        nonce[2] = (videoSsrc ushr 8).toByte()
        nonce[3] = (videoSsrc and 0xFF).toByte()
        nonce[4] = (currentRtpTimestamp ushr 24).toByte()
        nonce[5] = (currentRtpTimestamp ushr 16).toByte()
        nonce[6] = (currentRtpTimestamp ushr 8).toByte()
        nonce[7] = (currentRtpTimestamp and 0xFF).toByte()
        nonce[8] = (portIndex ushr 8).toByte()
        nonce[9] = (portIndex and 0xFF).toByte()
        nonce[10] = (seq ushr 8).toByte()
        nonce[11] = (seq and 0xFF).toByte()

        val ciphertextAndTag = CryptoProvider.chacha20Poly1305Encrypt(
            key = key,
            nonce = nonce,
            plaintext = plainArray,
            aad = aadHeader
        )

        val wirePacket = ByteArray(RTP_CLEAR_HEADER_LEN + ciphertextAndTag.size)
        aadHeader.copyInto(wirePacket, 0, 0, RTP_CLEAR_HEADER_LEN)
        ciphertextAndTag.copyInto(wirePacket, RTP_CLEAR_HEADER_LEN, 0, ciphertextAndTag.size)
        return wirePacket
    }

    /**
     * Inverse transform: Authenticates the 24-byte cleartext RTP + 0xBEDE header as AAD,
     * decrypts the single-pass ChaCha20-Poly1305 payload, and extracts the L3 slice.
     */
    fun unframeSrtpPacket(wireBuf: ByteArray, offset: Int, length: Int): DecryptedSrtpChunk? {
        val key = noiseAeadKey ?: return null
        if (length < RTP_CLEAR_HEADER_LEN + AEAD_TAG_LEN + 2) return null
        val b0 = wireBuf[offset].toInt() and 0xFF
        if ((b0 ushr 6) != 2) return null
        val b1 = wireBuf[offset + 1].toInt() and 0xFF
        val marker = (b1 and 0x80) != 0
        val seq = ((wireBuf[offset + 2].toInt() and 0xFF) shl 8) or (wireBuf[offset + 3].toInt() and 0xFF)
        val rtpTs = ((wireBuf[offset + 4].toLong() and 0xFF) shl 24) or
                ((wireBuf[offset + 5].toLong() and 0xFF) shl 16) or
                ((wireBuf[offset + 6].toLong() and 0xFF) shl 8) or
                (wireBuf[offset + 7].toLong() and 0xFF)
        val senderSsrc = ((wireBuf[offset + 8].toInt() and 0xFF) shl 24) or
                ((wireBuf[offset + 9].toInt() and 0xFF) shl 16) or
                ((wireBuf[offset + 10].toInt() and 0xFF) shl 8) or
                (wireBuf[offset + 11].toInt() and 0xFF)

        val twccSeq = ((wireBuf[offset + 21].toInt() and 0xFF) shl 8) or (wireBuf[offset + 22].toInt() and 0xFF)

        val nonce = ByteArray(12)
        nonce[0] = (senderSsrc ushr 24).toByte()
        nonce[1] = (senderSsrc ushr 16).toByte()
        nonce[2] = (senderSsrc ushr 8).toByte()
        nonce[3] = (senderSsrc and 0xFF).toByte()
        nonce[4] = (rtpTs ushr 24).toByte()
        nonce[5] = (rtpTs ushr 16).toByte()
        nonce[6] = (rtpTs ushr 8).toByte()
        nonce[7] = (rtpTs and 0xFF).toByte()
        nonce[8] = (portIndex ushr 8).toByte()
        nonce[9] = (portIndex and 0xFF).toByte()
        nonce[10] = (seq ushr 8).toByte()
        nonce[11] = (seq and 0xFF).toByte()

        return try {
            val plain = CryptoProvider.chacha20Poly1305Decrypt(
                key = key,
                nonce = nonce,
                ciphertextAndTag = wireBuf,
                offset = offset + RTP_CLEAR_HEADER_LEN,
                length = length - RTP_CLEAR_HEADER_LEN,
                aad = wireBuf.copyOfRange(offset, offset + RTP_CLEAR_HEADER_LEN)
            )

            val vp8Skip = if (profile.isVideoVp8) VP8_DESCRIPTOR_LEN else 0
            if (plain.size < vp8Skip + 2) return null
            val chunkIndex = plain[vp8Skip].toInt() and 0xFF
            val totalChunks = plain[vp8Skip + 1].toInt() and 0xFF
            val sliceBytes = plain.copyOfRange(vp8Skip + 2, plain.size)

            DecryptedSrtpChunk(
                senderSsrc = senderSsrc,
                rtpSeq = seq,
                rtpTimestamp = rtpTs,
                twccSeq = twccSeq,
                marker = marker,
                chunkIndex = chunkIndex,
                totalChunks = totalChunks,
                slicePayload = sliceBytes
            )
        } catch (_: Throwable) {
            null
        }
    }

    fun unframeSrtpPacket(buffer: BufferView, offset: Int = 0, length: Int = buffer.capacity()): DecryptedSrtpChunk? {
        if (length < RTP_CLEAR_HEADER_LEN + AEAD_TAG_LEN + 2) return null
        val arr = ByteArray(length)
        for (i in 0 until length) {
            arr[i] = buffer.get(offset + i)
        }
        return unframeSrtpPacket(arr, 0, length)
    }

    /**
     * Deframes an inbound packet if it matches WebRTC RTP V=2 (PT 96 VP8 or PT 111 Opus).
     * Returns null if the packet is not valid WebRTC media.
     */
    fun deframePacket(
        buffer: BufferView,
        offset: Int = 0,
        length: Int = buffer.capacity()
    ): DeframedMimicPacket? {
        if (length < 28) return null
        val firstByte = buffer.get(offset).toInt() and 0xFF
        val version = (firstByte ushr 6) and 0x03
        if (version != 2) return null

        val hasExtension = (firstByte and 0x10) != 0
        if (!hasExtension) return null
        if (length < 16) return null
        val extMagic = ((buffer.get(offset + 12).toInt() and 0xFF) shl 8) or
                (buffer.get(offset + 13).toInt() and 0xFF)
        if (extMagic != 0xBEDE) return null

        val pt = buffer.get(offset + 1).toInt() and 0x7F
        val rtpSeq = ((buffer.get(offset + 2).toInt() and 0xFF) shl 8) or (buffer.get(offset + 3).toInt() and 0xFF)
        val rtpTs = buffer.getInt(offset + 4).toLong() and 0xFFFFFFFFL
        val ssrc = buffer.getInt(offset + 8)

        var headerLen = 12
        val extLenWords = ((buffer.get(offset + headerLen + 2).toInt() and 0xFF) shl 8) or
                (buffer.get(offset + headerLen + 3).toInt() and 0xFF)

        // Parse RFC 8285 0xBEDE One-Byte Header Extensions
        var twccSeq = -1
        var absSendTime24 = -1
        var extPos = offset + headerLen + 4
        val extEnd = offset + headerLen + 4 + (extLenWords * 4)

        while (extPos < extEnd && extPos < offset + length) {
            val b = buffer.get(extPos).toInt() and 0xFF
            if (b == 0) {
                extPos++
                continue
            }
            val id = (b ushr 4) and 0x0F
            val dataLen = (b and 0x0F) + 1
            extPos++
            if (extPos + dataLen > extEnd || extPos + dataLen > offset + length) break

            if (dataLen == 2 && (id == 3 || id == 5)) {
                twccSeq = ((buffer.get(extPos).toInt() and 0xFF) shl 8) or
                        (buffer.get(extPos + 1).toInt() and 0xFF)
            } else if (dataLen == 3 && (id == 2 || id == 3)) {
                absSendTime24 = ((buffer.get(extPos).toInt() and 0xFF) shl 16) or
                        ((buffer.get(extPos + 1).toInt() and 0xFF) shl 8) or
                        (buffer.get(extPos + 2).toInt() and 0xFF)
            }
            extPos += dataLen
        }

        headerLen += 4 + (extLenWords * 4)

        val isAudio = pt == PT_OPUS
        if (isAudio) {
            headerLen += 1
        } else if (pt == PT_VP8) {
            if (length < headerLen + 1) return null
            val descByte0 = buffer.get(offset + headerLen).toInt() and 0xFF
            var vp8DescLen = 1
            val hasExtended = (descByte0 and 0x80) != 0
            if (hasExtended && length >= headerLen + 2) {
                val descByte1 = buffer.get(offset + headerLen + 1).toInt() and 0xFF
                vp8DescLen = 2
                val hasPictureId = (descByte1 and 0x80) != 0
                if (hasPictureId && length >= headerLen + 3) {
                    val pidByte = buffer.get(offset + headerLen + 2).toInt() and 0xFF
                    val is15BitPid = (pidByte and 0x80) != 0
                    vp8DescLen += if (is15BitPid) 2 else 1
                }
                val hasTl0PicIdx = (descByte1 and 0x40) != 0
                if (hasTl0PicIdx) vp8DescLen += 1
                val hasTidOrKeyIdx = (descByte1 and 0x20) != 0 || (descByte1 and 0x10) != 0
                if (hasTidOrKeyIdx) vp8DescLen += 1
            }
            headerLen += vp8DescLen + 3
        } else {
            return null
        }

        if (length < headerLen + POLY1305_TAG_LEN) return null

        val payloadSlice = buffer.slice(offset + headerLen, length - headerLen)

        return DeframedMimicPacket(
            isAudio = isAudio,
            rtpSeq = rtpSeq,
            ssrc = ssrc,
            headerLen = headerLen,
            payload = payloadSlice,
            twccSeq = twccSeq,
            absSendTime24 = absSendTime24,
            rtpTimestamp = rtpTs
        )
    }

    private fun sampleLaplacian(scale: Double): Double {
        val u = (randomDouble?.invoke() ?: Random.nextDouble()).let { it - 0.5 }.coerceIn(-0.499999, 0.499999)
        return -scale * sign(u) * ln(1.0 - 2.0 * abs(u))
    }
}
