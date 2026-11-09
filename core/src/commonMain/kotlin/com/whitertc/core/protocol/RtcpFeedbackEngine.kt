package com.whitertc.core.protocol

import kotlin.concurrent.Volatile
import kotlin.math.abs
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.crypto.CryptoProvider
import com.whitertc.core.reliability.AtomicCounter
import com.whitertc.core.time.monotonicNanos

/**
 * RtcpFeedbackEngine: Generates and parses RFC 3550 / RFC 4585 / draft-holmer-rmcat-transport-wide-cc-extensions-01
 * compound RTCP packets (Sender Report PT=200 + TransportLayerCC PT=205 FMT=15)
 * wrapped in RFC 7714 Section 9.2 AEAD SRTCP framing.
 * Pure Kotlin Multiplatform implementation operating on byte arrays and [BufferView].
 */
class RtcpFeedbackEngine(
    val localSsrc: Int,
    @Volatile var remoteSsrc: Int,
    val rtpClockRateHz: Int,
    private val srtpKey: ByteArray,   // 16-byte outbound/shared session key
    private val srtpSalt: ByteArray, // 12-byte outbound/shared session salt per RFC 7714 Section 9.1
    val cname: String,
    private val inboundSrtpKey: ByteArray = srtpKey,
    private val inboundSrtpSalt: ByteArray = srtpSalt
) {
    // Outbound Sender Report counters
    private val sentPacketCount = AtomicCounter(0L)
    private val sentOctetCount = AtomicCounter(0L)
    val sentPackets: Long get() = sentPacketCount.get()
    val sentOctets: Long get() = sentOctetCount.get()
    private val srtcpIndexGenerator = AtomicCounter(1L)
    private val twccFbPacketCount = AtomicCounter(0L)

    // Inbound Receiver Report & RFC 3550 Appendix A.8 Jitter state
    private var maxSeqReceived: Int = -1
    private var seqCycles: Int = 0
    private var baseSeqReceived: Int = -1
    private var packetsReceivedCount: Long = 0
    private var prevExpectedPrior: Long = 0
    private var prevReceivedPrior: Long = 0

    // RFC 3550 A.8 integer jitter accumulator (scaled by 16 for fixed-point precision)
    private var jitterScaled16: Long = 0
    private var prevTransitTicks: Long = Long.MIN_VALUE

    // Last received SR NTP middle 32 bits (LSR) and arrival timestamp in nanos
    @Volatile private var lastRemoteSrMidNtp: Int = 0
    @Volatile private var lastRemoteSrArrivalNanos: Long = 0L

    // Zero-allocation TWCC arrival ring buffer (capacity 512 packets per 20-100ms window)
    private val twccRingSize = 512
    private val twccArrivalUs = LongArray(twccRingSize) { Long.MIN_VALUE }
    private var twccWindowMinSeq: Int = -1
    private var twccWindowMaxSeq: Int = -1
    private val twccLock = Any()

    @Volatile var onPliReceived: (() -> Unit)? = null
    @Volatile private var pendingPli: Boolean = false

    fun requestPli() = synchronized(twccLock) {
        pendingPli = true
    }

    @Volatile var onNackReceived: ((lostPacketIds: List<Int>) -> Unit)? = null
    private val pendingNackPids = mutableSetOf<Int>()

    fun requestNack(packetIds: Collection<Int>) = synchronized(twccLock) {
        for (id in packetIds) {
            pendingNackPids.add(id and 0xFFFF)
        }
    }

    fun requestNack(packetId: Int) = synchronized(twccLock) {
        pendingNackPids.add(packetId and 0xFFFF)
    }

    @Volatile var onByeReceived: ((reason: String?) -> Unit)? = null
    @Volatile private var pendingBye: Boolean = false
    @Volatile private var pendingByeReason: String? = null

    fun requestBye(reason: String? = null) = synchronized(twccLock) {
        pendingBye = true
        pendingByeReason = reason
    }

    fun buildByeCompoundSrtcpPacket(
        nowWallMs: Long,
        nowMonoNanos: Long,
        currentRtpTimestamp: Long,
        reason: String? = null
    ): ByteArray? {
        requestBye(reason)
        return buildCompoundSrtcpPacket(nowWallMs, nowMonoNanos, currentRtpTimestamp)
    }

    // Reusable per-port buffer for zero-allocation compound packet assembly
    private val plainScratch = ByteArray(1024)

    /**
     * Record an outbound RTP packet sent on this port for Sender Report (PT 200) accounting.
     */
    fun onRtpPacketSent(payloadOctets: Int) {
        sentPacketCount.incrementAndGet()
        sentOctetCount.addAndGet(payloadOctets.toLong())
    }

    /**
     * Record an inbound RTP packet on this port:
     * 1. Updates extended highest sequence number & loss counters.
     * 2. Computes RFC 3550 Appendix A.8 interarrival jitter in RTP clock units.
     * 3. Records arrival time in microseconds for the 16-bit TWCC sequence number.
     */
    fun onRtpPacketReceived(
        senderSsrc: Int,
        rtpSeq: Int,
        rtpTimestamp: Long,
        twccSeq: Int,
        arrivalNanos: Long
    ) {
        if (remoteSsrc == 0) remoteSsrc = senderSsrc

        val arrivalTicks = (arrivalNanos * rtpClockRateHz) / 1_000_000_000L
        val transit = arrivalTicks - rtpTimestamp

        synchronized(twccLock) {
            // 1. RFC 3550 Appendix A.8 Jitter: J(i) = J(i-1) + (|D(i-1,i)| - J(i-1)) / 16
            if (prevTransitTicks != Long.MIN_VALUE) {
                val d = abs(transit - prevTransitTicks)
                jitterScaled16 += d - ((jitterScaled16 + 8) ushr 4)
            }
            prevTransitTicks = transit

            // 2. Sequence number & rollover tracking
            val uSeq = rtpSeq and 0xFFFF
            if (baseSeqReceived == -1) {
                baseSeqReceived = uSeq
                maxSeqReceived = uSeq
            } else {
                val uDelta = (uSeq - maxSeqReceived) and 0xFFFF
                if (uDelta < 0x8000) {
                    if (uDelta in 2..250) {
                        var missed = (maxSeqReceived + 1) and 0xFFFF
                        while (missed != uSeq) {
                            requestNack(missed)
                            missed = (missed + 1) and 0xFFFF
                        }
                        if (pendingNackPids.size > 256) {
                            val excess = pendingNackPids.size - 256
                            val toDrop = pendingNackPids.take(excess)
                            pendingNackPids.removeAll(toDrop.toSet())
                        }
                    }
                    if (uSeq < maxSeqReceived) seqCycles += (1 shl 16)
                    maxSeqReceived = uSeq
                } else {
                    pendingNackPids.remove(uSeq)
                }
            }
            packetsReceivedCount++

            // 3. TWCC sequence number arrival recording (in microseconds)
            val uTwcc = twccSeq and 0xFFFF
            val arrivalUs = arrivalNanos / 1_000L
            if (twccWindowMinSeq == -1) {
                twccWindowMinSeq = uTwcc
                twccWindowMaxSeq = uTwcc
                twccArrivalUs[uTwcc % twccRingSize] = arrivalUs
            } else {
                val diffFromMax = ((uTwcc - twccWindowMaxSeq) shl 16) shr 16
                if (diffFromMax > 0) {
                    // Clear intermediate unreceived slots in ring buffer
                    var s = (twccWindowMaxSeq + 1) and 0xFFFF
                    while (s != uTwcc) {
                        twccArrivalUs[s % twccRingSize] = Long.MIN_VALUE
                        s = (s + 1) and 0xFFFF
                    }
                    twccWindowMaxSeq = uTwcc
                }
                twccArrivalUs[uTwcc % twccRingSize] = arrivalUs
                val span = (twccWindowMaxSeq - twccWindowMinSeq) and 0xFFFF
                if (span >= twccRingSize - 16) {
                    twccWindowMinSeq = (twccWindowMaxSeq - (twccRingSize - 32)) and 0xFFFF
                }
            }
        }
    }

    /**
     * Builds a complete RFC 7714 Section 9.2 Compound SRTCP packet containing:
     * - Sender Report (PT = 200, RC = 1)
     * - TransportLayerCC Feedback (PT = 205, FMT = 15)
     * - 16-Byte AEAD authentication tag
     * - 4-Byte Cleartext SRTCP trailer (E=1 | 31-bit SRTCP Index)
     */
    fun buildCompoundSrtcpPacket(nowWallMs: Long, nowMonoNanos: Long, currentRtpTimestamp: Long): ByteArray? {
        synchronized(twccLock) {
            var pos = 0

            val isSending = sentPacketCount.get() > 0L
            if (isSending) {
                // --- Part 1: Sender Report (PT = 200, RC = 1, 52 bytes = 13 words -> length = 12) ---
                plainScratch[pos++] = 0x81.toByte() // V=2, P=0, RC=1
                plainScratch[pos++] = 200.toByte()  // PT=200 (SR)
                pos = putShort(plainScratch, pos, 12.toShort()) // length = 12 (52 bytes total)
                pos = putInt(plainScratch, pos, localSsrc)      // SSRC of sender (End of 8-byte cleartext AAD prefix!)

                // NTP 64-bit Timestamp (Epoch 1900)
                val ntpSecs = (nowWallMs / 1000L) + 2_208_988_800L
                val ntpFrac = (((nowWallMs % 1000L) * 1_000_000L) shl 32) / 1_000_000_000L
                pos = putInt(plainScratch, pos, ntpSecs.toInt())
                pos = putInt(plainScratch, pos, ntpFrac.toInt())
                pos = putInt(plainScratch, pos, currentRtpTimestamp.toInt())
                pos = putInt(plainScratch, pos, sentPacketCount.get().toInt())
                pos = putInt(plainScratch, pos, sentOctetCount.get().toInt())
            } else {
                // --- Part 1: Receiver Report (PT = 201, RC = 1, 32 bytes = 8 words -> length = 7) per RFC 3550 Section 6.4 ---
                plainScratch[pos++] = 0x81.toByte() // V=2, P=0, RC=1
                plainScratch[pos++] = 201.toByte()  // PT=201 (RR)
                pos = putShort(plainScratch, pos, 7.toShort())  // length = 7 (32 bytes total)
                pos = putInt(plainScratch, pos, localSsrc)      // SSRC of sender (End of 8-byte cleartext AAD prefix!)
            }

            // Reception Report Block 1 (24 bytes)
            pos = putInt(plainScratch, pos, remoteSsrc)
            val extendedMax = if (baseSeqReceived == -1) 0L else (seqCycles.toLong() + maxSeqReceived)
            val expected = if (baseSeqReceived == -1) 0L else (extendedMax - baseSeqReceived + 1L)
            val cumulativeLost = maxOf(0L, expected - packetsReceivedCount).coerceAtMost(0x7FFFFFL)
            val expectedInterval = expected - prevExpectedPrior
            val receivedInterval = packetsReceivedCount - prevReceivedPrior
            prevExpectedPrior = expected
            prevReceivedPrior = packetsReceivedCount
            val lostInterval = expectedInterval - receivedInterval
            val fractionLost = if (expectedInterval <= 0 || lostInterval <= 0) 0 else ((lostInterval shl 8) / expectedInterval).toInt().coerceIn(0, 255)

            pos = putInt(plainScratch, pos, ((fractionLost and 0xFF) shl 24) or (cumulativeLost.toInt() and 0xFFFFFF))
            pos = putInt(plainScratch, pos, extendedMax.toInt())
            pos = putInt(plainScratch, pos, (jitterScaled16 ushr 4).toInt()) // Unscaled RFC 3550 A.8 jitter
            pos = putInt(plainScratch, pos, lastRemoteSrMidNtp)
            val dlsr = if (lastRemoteSrArrivalNanos == 0L) 0 else (((nowMonoNanos - lastRemoteSrArrivalNanos) * 65536L) / 1_000_000_000L).toInt()
            pos = putInt(plainScratch, pos, dlsr)

            // --- Part 2: SDES Packet with CNAME (RFC 3550 Section 6.5, PT = 202, SC = 1) ---
            pos = appendSdesCnamePacket(plainScratch, pos)

            // --- Part 3: TWCC Feedback (PT = 205, FMT = 15) ---
            if (twccWindowMinSeq != -1 && twccWindowMaxSeq != -1) {
                pos = appendTwccPacket(plainScratch, pos)
            }

            // --- Part 4: PLI Feedback (RFC 4585 Section 6.3.1, PT = 206, FMT = 1) ---
            if (pendingPli) {
                pendingPli = false
                pos = appendPliPacket(plainScratch, pos)
            }

            // --- Part 5: Generic NACK Feedback (RFC 4585 Section 6.2.1, PT = 205, FMT = 1) ---
            if (pendingNackPids.isNotEmpty()) {
                val packed = packNack(pendingNackPids.toList())
                pendingNackPids.clear()
                if (packed.isNotEmpty()) {
                    pos = appendNackPacket(plainScratch, pos, packed)
                }
            }

            // --- Part 6: BYE Packet (RFC 3550 Section 6.6, PT = 203) ---
            if (pendingBye) {
                pendingBye = false
                val reason = pendingByeReason
                pendingByeReason = null
                pos = appendByePacket(plainScratch, pos, reason)
            }

            return encryptCompoundSrtcp(plainScratch, pos)
        }
    }

    /**
     * Appends an RFC 3550 Section 6.6 BYE (PT = 203) packet to [out] at [startPos].
     */
    private fun appendByePacket(out: ByteArray, startPos: Int, reason: String?): Int {
        var pos = startPos
        val reasonBytes = reason?.encodeToByteArray()
        val reasonLen = reasonBytes?.size?.coerceAtMost(255) ?: 0
        val padLen = if (reasonLen > 0) {
            val rem = (1 + reasonLen) % 4
            if (rem == 0) 0 else 4 - rem
        } else {
            0
        }
        val totalBytes = 8 + (if (reasonLen > 0) 1 + reasonLen + padLen else 0)
        if (pos + totalBytes > out.size) return pos
        val lengthWords = (totalBytes / 4) - 1

        out[pos++] = 0x81.toByte() // V=2, P=0, SC=1
        out[pos++] = 203.toByte()  // PT=203 (BYE)
        pos = putShort(out, pos, lengthWords.toShort())
        pos = putInt(out, pos, localSsrc)

        if (reasonLen > 0 && reasonBytes != null) {
            out[pos++] = reasonLen.toByte()
            reasonBytes.copyInto(out, pos, 0, reasonLen)
            pos += reasonLen
            for (i in 0 until padLen) {
                out[pos++] = 0x00.toByte()
            }
        }
        return pos
    }

    /**
     * Appends an RFC 4585 Section 6.2.1 Generic NACK (PT = 205, FMT = 1)
     * feedback packet to [out] at [startPos].
     */
    private fun appendNackPacket(out: ByteArray, startPos: Int, packed: List<PackedNack>): Int {
        var pos = startPos
        val maxItems = (out.size - pos - 12) / 4
        if (maxItems <= 0) return pos
        val itemsToPack = if (packed.size > maxItems) packed.take(maxItems) else packed

        out[pos++] = 0x81.toByte() // V=2, P=0, FMT=1
        out[pos++] = 205.toByte()  // PT=205 (RTPFB)
        val lengthWords = 2 + itemsToPack.size
        pos = putShort(out, pos, lengthWords.toShort())
        pos = putInt(out, pos, localSsrc)
        pos = putInt(out, pos, remoteSsrc)
        for (item in itemsToPack) {
            pos = putShort(out, pos, item.firstPid.toShort())
            pos = putShort(out, pos, item.bitmask.toShort())
        }
        return pos
    }

    /**
     * Appends an RFC 4585 Section 6.3.1 Picture Loss Indication (PLI, PT = 206, FMT = 1)
     * feedback packet to [out] at [startPos].
     */
    private fun appendPliPacket(out: ByteArray, startPos: Int): Int {
        var pos = startPos
        out[pos++] = 0x81.toByte() // V=2, P=0, FMT=1
        out[pos++] = 206.toByte()  // PT=206 (PSFB)
        pos = putShort(out, pos, 2.toShort()) // length = 2 (8 bytes: sender SSRC + media SSRC)
        pos = putInt(out, pos, localSsrc)
        pos = putInt(out, pos, remoteSsrc)
        return pos
    }

    /**
     * Appends an RFC 3550 Section 6.5 Source Description (SDES, PT = 202) packet
     * containing the mandatory CNAME item to [out] at [startPos], matching Chromium rtcp_sender.cc.
     */
    private fun appendSdesCnamePacket(out: ByteArray, startPos: Int): Int {
        var pos = startPos
        val cnameBytes = cname.encodeToByteArray()
        // SDES Item: Type (1B) + Length (1B) + Value (cnameBytes.size)
        // SDES Chunk: SSRC (4B) + SDES Item (2 + cnameBytes.size) + End-of-List (1B null)
        val chunkLen = 4 + 2 + cnameBytes.size + 1
        val padLen = (4 - (chunkLen % 4)) % 4
        val totalPayloadLen = chunkLen + padLen
        val rtcpWordsMinus1 = totalPayloadLen / 4

        out[pos++] = 0x81.toByte() // V=2, P=0, SC=1 (1 chunk)
        out[pos++] = 202.toByte()  // PT=202 (SDES)
        pos = putShort(out, pos, rtcpWordsMinus1.toShort())
        pos = putInt(out, pos, localSsrc)
        out[pos++] = 1.toByte()    // Item Type 1: CNAME
        out[pos++] = cnameBytes.size.toByte()
        cnameBytes.copyInto(out, pos, 0, cnameBytes.size)
        pos += cnameBytes.size
        // End-of-list null terminator (0x00) + 32-bit word alignment padding
        out[pos++] = 0.toByte()
        for (i in 0 until padLen) {
            out[pos++] = 0.toByte()
        }
        return pos
    }

    /**
     * Appends an RFC-compliant Transport-Wide Congestion Control (TWCC, PT=205, FMT=15)
     * RTCP packet to [out] at [startPos] using RunLengthChunk or 2-bit StatusVectorChunks and 250us deltas.
     */
    private fun appendTwccPacket(out: ByteArray, startPos: Int): Int {
        val baseSeq = twccWindowMinSeq
        val count = ((twccWindowMaxSeq - baseSeq) and 0xFFFF) + 1
        if (count <= 0 || count > 256) {
            twccWindowMinSeq = -1
            twccWindowMaxSeq = -1
            return startPos
        }

        // Locate first received packet to anchor the 24-bit 64ms reference time
        var firstRecvUs = 0L
        for (i in 0 until count) {
            val s = (baseSeq + i) and 0xFFFF
            val ts = twccArrivalUs[s % twccRingSize]
            if (ts != Long.MIN_VALUE) {
                firstRecvUs = ts
                break
            }
        }

        val refTime64Ms = (firstRecvUs / 64_000L) and 0xFFFFFFL
        var prevRecvUs = refTime64Ms * 64_000L

        // Compute status symbols (0=not received, 1=small delta [0..255], 2=large/neg delta) and deltas
        val symbols = IntArray(count)
        val deltaBytes = ByteArray(count * 2)
        var deltaLen = 0

        for (i in 0 until count) {
            val s = (baseSeq + i) and 0xFFFF
            val ts = twccArrivalUs[s % twccRingSize]
            twccArrivalUs[s % twccRingSize] = Long.MIN_VALUE // Consume slot
            if (ts == Long.MIN_VALUE) {
                symbols[i] = 0 // 00: Packet not received
            } else {
                val delta250Us = ((ts - prevRecvUs) / 250L).toInt()
                prevRecvUs += delta250Us * 250L
                if (delta250Us in 0..255) {
                    symbols[i] = 1 // 01: Small delta (8-bit unsigned)
                    deltaBytes[deltaLen++] = delta250Us.toByte()
                } else {
                    symbols[i] = 2 // 10: Large or negative delta (16-bit signed)
                    val clamped = delta250Us.coerceIn(-32768, 32767)
                    deltaBytes[deltaLen++] = (clamped ushr 8).toByte()
                    deltaBytes[deltaLen++] = clamped.toByte()
                }
            }
        }
        twccWindowMinSeq = -1
        twccWindowMaxSeq = -1

        // Encode Packet Status Chunks (Run Length Chunk if all identical, otherwise Status Vector Chunks)
        val chunks = ShortArray((count + 6) / 7 + 2)
        var chunkCount = 0
        val allSame = symbols.all { it == symbols[0] }
        if (allSame) {
            // Run Length Chunk: T=0 (1b) | S=symbol (2b) | RunLength=count (13b)
            val rle = ((symbols[0] and 0x03) shl 13) or (count and 0x1FFF)
            chunks[chunkCount++] = rle.toShort()
        } else {
            // 2-bit Status Vector Chunks (T=1, S=1 -> 7 symbols per 16-bit chunk)
            var idx = 0
            while (idx < count) {
                var vec = 0xC000 // T=1 (bit 15), S=1 (bit 14: 2-bit symbols)
                for (k in 0 until 7) {
                    val sym = if (idx + k < count) symbols[idx + k] else 0
                    vec = vec or ((sym and 0x03) shl (12 - k * 2))
                }
                chunks[chunkCount++] = vec.toShort()
                idx += 7
            }
        }

        val unpaddedLen = 20 + (chunkCount * 2) + deltaLen
        val padLen = (4 - (unpaddedLen % 4)) % 4
        val totalLen = unpaddedLen + padLen
        val rtcpWordsMinus1 = (totalLen / 4) - 1

        var pos = startPos
        // Write TWCC Header (20 bytes)
        val firstByte = if (padLen > 0) 0xAF else 0x8F // V=2, P=(padLen>0), FMT=15
        out[pos++] = firstByte.toByte()
        out[pos++] = 205.toByte() // PT = 205 (RTPFB)
        pos = putShort(out, pos, rtcpWordsMinus1.toShort())
        pos = putInt(out, pos, localSsrc)
        pos = putInt(out, pos, remoteSsrc)
        pos = putShort(out, pos, baseSeq.toShort())
        pos = putShort(out, pos, count.toShort())
        out[pos++] = ((refTime64Ms ushr 16) and 0xFF).toByte()
        out[pos++] = ((refTime64Ms ushr 8) and 0xFF).toByte()
        out[pos++] = (refTime64Ms and 0xFF).toByte()
        out[pos++] = (twccFbPacketCount.getAndIncrement().toInt() and 0xFF).toByte()

        for (c in 0 until chunkCount) {
            pos = putShort(out, pos, chunks[c])
        }
        deltaBytes.copyInto(out, pos, 0, deltaLen)
        pos += deltaLen
        if (padLen > 0) {
            for (p in 0 until padLen - 1) {
                out[pos++] = 0
            }
            out[pos++] = padLen.toByte()
        }
        return pos
    }

    /**
     * Encrypts the compound RTCP packet per RFC 7714 Section 9.2 (AEAD_AES_128_GCM):
     * - Bytes 0..7: Cleartext AAD (V=2, P, RC, PT=200, length, SSRC)
     * - Bytes 8..N-1: Encrypted Plaintext
     * - Next 16 Bytes: AEAD Authentication Tag
     * - Last 4 Bytes: Cleartext (E=1 [0x80000000] | 31-bit SRTCP Index) included in AAD!
     */
    private fun encryptCompoundSrtcp(plainCompound: ByteArray, plainLen: Int): ByteArray {
        val srtcpIndex = srtcpIndexGenerator.getAndIncrement().toInt() and 0x7FFFFFFF
        val trailerWord = (1 shl 31) or srtcpIndex // E-bit = 1 | 31-bit SRTCP index

        // RFC 7714 Section 9.1 12-octet IV Formation:
        // [0x00, 0x00, SSRC(4B), 0x00, 0x00, (0 + 31-bit SRTCP Index)(4B)] XOR 12-octet Salt
        val iv = ByteArray(12)
        iv[2] = (localSsrc ushr 24).toByte()
        iv[3] = (localSsrc ushr 16).toByte()
        iv[4] = (localSsrc ushr 8).toByte()
        iv[5] = (localSsrc and 0xFF).toByte()
        iv[8] = (srtcpIndex ushr 24).toByte()
        iv[9] = (srtcpIndex ushr 16).toByte()
        iv[10] = (srtcpIndex ushr 8).toByte()
        iv[11] = (srtcpIndex and 0xFF).toByte()
        for (i in 0 until 12) {
            iv[i] = (iv[i].toInt() xor srtpSalt[i].toInt()).toByte()
        }

        // RFC 7714 Section 9.2 Associated Data (12 bytes): First 8 bytes of RTCP + 4-byte E|SRTCP Index
        val aad = ByteArray(12)
        plainCompound.copyInto(aad, 0, 0, 8)
        aad[8] = (trailerWord ushr 24).toByte()
        aad[9] = (trailerWord ushr 16).toByte()
        aad[10] = (trailerWord ushr 8).toByte()
        aad[11] = (trailerWord and 0xFF).toByte()

        val encryptedBodyAndTag = CryptoProvider.aes128GcmEncrypt(
            key = srtpKey,
            iv = iv,
            plaintext = plainCompound,
            offset = 8,
            length = plainLen - 8,
            aad = aad
        )

        // Wire Output: 8B Cleartext Header + Encrypted Body + 16B Tag + 4B Cleartext Trailer
        val out = ByteArray(8 + encryptedBodyAndTag.size + 4)
        plainCompound.copyInto(out, 0, 0, 8)
        encryptedBodyAndTag.copyInto(out, 8, 0, encryptedBodyAndTag.size)
        val trailerOffset = 8 + encryptedBodyAndTag.size
        out[trailerOffset] = (trailerWord ushr 24).toByte()
        out[trailerOffset + 1] = (trailerWord ushr 16).toByte()
        out[trailerOffset + 2] = (trailerWord ushr 8).toByte()
        out[trailerOffset + 3] = (trailerWord and 0xFF).toByte()
        return out
    }

    /**
     * Authenticates and decrypts an inbound RFC 7714 Section 9.2 SRTCP packet, updating LSR timing.
     */
    fun processInboundSrtcpPacket(
        buf: ByteArray,
        offset: Int,
        length: Int,
        arrivalNanos: Long = monotonicNanos()
    ): Boolean {
        if (length < 8 + 16 + 4) return false // Minimum: 8B header + 16B tag + 4B trailer
        val senderSsrc = ((buf[offset + 4].toInt() and 0xFF) shl 24) or
                ((buf[offset + 5].toInt() and 0xFF) shl 16) or
                ((buf[offset + 6].toInt() and 0xFF) shl 8) or
                (buf[offset + 7].toInt() and 0xFF)
        val trailerOffset = offset + length - 4
        val trailerWord = ((buf[trailerOffset].toInt() and 0xFF) shl 24) or
                ((buf[trailerOffset + 1].toInt() and 0xFF) shl 16) or
                ((buf[trailerOffset + 2].toInt() and 0xFF) shl 8) or
                (buf[trailerOffset + 3].toInt() and 0xFF)
        val eBit = (trailerWord ushr 31) and 1
        val srtcpIndex = trailerWord and 0x7FFFFFFF

        val iv = ByteArray(12)
        iv[2] = (senderSsrc ushr 24).toByte()
        iv[3] = (senderSsrc ushr 16).toByte()
        iv[4] = (senderSsrc ushr 8).toByte()
        iv[5] = (senderSsrc and 0xFF).toByte()
        iv[8] = (srtcpIndex ushr 24).toByte()
        iv[9] = (srtcpIndex ushr 16).toByte()
        iv[10] = (srtcpIndex ushr 8).toByte()
        iv[11] = (srtcpIndex and 0xFF).toByte()
        for (i in 0 until 12) {
            iv[i] = (iv[i].toInt() xor inboundSrtpSalt[i].toInt()).toByte()
        }

        if (eBit == 1) {
            val aad = ByteArray(12)
            buf.copyInto(aad, 0, offset, offset + 8)
            aad[8] = (trailerWord ushr 24).toByte()
            aad[9] = (trailerWord ushr 16).toByte()
            aad[10] = (trailerWord ushr 8).toByte()
            aad[11] = (trailerWord and 0xFF).toByte()

            return try {
                val decrypted = CryptoProvider.aes128GcmDecrypt(
                    key = inboundSrtpKey,
                    iv = iv,
                    ciphertextAndTag = buf,
                    offset = offset + 8,
                    length = length - 12,
                    aad = aad
                )
                val b0First = buf[offset].toInt() and 0xFF
                val pt0 = buf[offset + 1].toInt() and 0xFF
                val len0Words = ((buf[offset + 2].toInt() and 0xFF) shl 8) or (buf[offset + 3].toInt() and 0xFF)
                val totalLen0Bytes = (len0Words + 1) * 4

                if (pt0 == 200 && decrypted.size >= 8) {
                    val ntpHi = ((decrypted[0].toInt() and 0xFF) shl 24) or
                            ((decrypted[1].toInt() and 0xFF) shl 16) or
                            ((decrypted[2].toInt() and 0xFF) shl 8) or
                            (decrypted[3].toInt() and 0xFF)
                    val ntpLo = ((decrypted[4].toInt() and 0xFF) shl 24) or
                            ((decrypted[5].toInt() and 0xFF) shl 16) or
                            ((decrypted[6].toInt() and 0xFF) shl 8) or
                            (decrypted[7].toInt() and 0xFF)
                    lastRemoteSrMidNtp = ((ntpHi and 0xFFFF) shl 16) or ((ntpLo ushr 16) and 0xFFFF)
                    lastRemoteSrArrivalNanos = arrivalNanos
                } else if (pt0 == 206 && (b0First and 0x1F) == 1) {
                    onPliReceived?.invoke()
                } else if (pt0 == 205 && (b0First and 0x1F) == 1) {
                    if (totalLen0Bytes >= 12 && decrypted.size >= totalLen0Bytes - 8) {
                        val fciCount = (totalLen0Bytes - 12) / 4
                        val packed = ArrayList<PackedNack>(fciCount)
                        var fciPos = 4
                        for (i in 0 until fciCount) {
                            val pid = ((decrypted[fciPos].toInt() and 0xFF) shl 8) or (decrypted[fciPos + 1].toInt() and 0xFF)
                            val mask = ((decrypted[fciPos + 2].toInt() and 0xFF) shl 8) or (decrypted[fciPos + 3].toInt() and 0xFF)
                            packed.add(PackedNack(pid, mask))
                            fciPos += 4
                        }
                        val lost = unpackNack(packed)
                        if (lost.isNotEmpty()) {
                            onNackReceived?.invoke(lost)
                        }
                    }
                } else if (pt0 == 203) {
                    val sc = b0First and 0x1F
                    val minLen = 4 + sc * 4
                    var reasonStr: String? = null
                    val minDecLen = ((sc - 1).coerceAtLeast(0) * 4)
                    if (totalLen0Bytes > minLen && decrypted.size > minDecLen) {
                        val rLen = decrypted[minDecLen].toInt() and 0xFF
                        if (rLen > 0 && minDecLen + 1 + rLen <= decrypted.size) {
                            reasonStr = decrypted.decodeToString(minDecLen + 1, minDecLen + 1 + rLen)
                        }
                    }
                    onByeReceived?.invoke(reasonStr)
                }

                // Parse subsequent RTCP packets in compound payload
                var decPos = totalLen0Bytes - 8
                while (decPos + 4 <= decrypted.size) {
                    val b0 = decrypted[decPos].toInt() and 0xFF
                    val pt = decrypted[decPos + 1].toInt() and 0xFF
                    val words = ((decrypted[decPos + 2].toInt() and 0xFF) shl 8) or (decrypted[decPos + 3].toInt() and 0xFF)
                    val pktLen = (words + 1) * 4
                    if (pktLen <= 0 || decPos + pktLen > decrypted.size) break

                    val fmt = b0 and 0x1F
                    if (pt == 206 && fmt == 1) { // RFC 4585 PLI
                        onPliReceived?.invoke()
                    } else if (pt == 205 && fmt == 1) { // RFC 4585 Generic NACK
                        if (pktLen >= 12 && decPos + pktLen <= decrypted.size) {
                            val fciCount = (pktLen - 12) / 4
                            val packed = ArrayList<PackedNack>(fciCount)
                            var fciPos = decPos + 12
                            for (i in 0 until fciCount) {
                                val pid = ((decrypted[fciPos].toInt() and 0xFF) shl 8) or (decrypted[fciPos + 1].toInt() and 0xFF)
                                val mask = ((decrypted[fciPos + 2].toInt() and 0xFF) shl 8) or (decrypted[fciPos + 3].toInt() and 0xFF)
                                packed.add(PackedNack(pid, mask))
                                fciPos += 4
                            }
                            val lost = unpackNack(packed)
                            if (lost.isNotEmpty()) {
                                onNackReceived?.invoke(lost)
                            }
                        }
                    } else if (pt == 203) { // RFC 3550 Section 6.6 BYE
                        val sc = b0 and 0x1F
                        val minLen = 4 + sc * 4
                        var reasonStr: String? = null
                        if (pktLen > minLen && decPos + minLen < decrypted.size) {
                            val rLen = decrypted[decPos + minLen].toInt() and 0xFF
                            if (rLen > 0 && decPos + minLen + 1 + rLen <= decrypted.size) {
                                reasonStr = decrypted.decodeToString(decPos + minLen + 1, decPos + minLen + 1 + rLen)
                            }
                        }
                        onByeReceived?.invoke(reasonStr)
                    }
                    decPos += pktLen
                }
                true
            } catch (_: Exception) {
                false
            }
        }
        return true
    }

    /**
     * Authenticates and decrypts an inbound RFC 7714 Section 9.2 SRTCP packet within [buffer].
     */
    fun processInboundSrtcpPacket(
        buffer: BufferView,
        offset: Int = 0,
        length: Int = buffer.capacity(),
        arrivalNanos: Long = monotonicNanos()
    ): Boolean {
        if (length < 8 + 16 + 4) return false
        val arr = ByteArray(length)
        for (i in 0 until length) {
            arr[i] = buffer.get(offset + i)
        }
        return processInboundSrtcpPacket(arr, 0, length, arrivalNanos)
    }

    private fun putShort(buf: ByteArray, pos: Int, value: Short): Int {
        val v = value.toInt()
        buf[pos] = (v ushr 8).toByte()
        buf[pos + 1] = v.toByte()
        return pos + 2
    }

    private fun putInt(buf: ByteArray, pos: Int, value: Int): Int {
        buf[pos] = (value ushr 24).toByte()
        buf[pos + 1] = (value ushr 16).toByte()
        buf[pos + 2] = (value ushr 8).toByte()
        buf[pos + 3] = value.toByte()
        return pos + 4
    }

    companion object {
        fun seqDiff(a: Int, b: Int): Int = ((a - b) shl 16) shr 16

        /**
         * Packs lost RTP sequence numbers into RFC 4585 Section 6.2.1 Generic NACK items
         * matching Google libwebrtc (modules/rtp_rtcp/source/rtcp_packet/nack.cc).
         */
        fun packNack(packetIds: List<Int>): List<PackedNack> {
            if (packetIds.isEmpty()) return emptyList()
            val distinct = packetIds.map { it and 0xFFFF }.distinct()
            if (distinct.isEmpty()) return emptyList()
            val ref = distinct.first()
            val sorted = distinct.sortedWith { a, b ->
                seqDiff(a, ref).compareTo(seqDiff(b, ref))
            }
            val packed = mutableListOf<PackedNack>()
            var idx = 0
            while (idx < sorted.size) {
                val firstPid = sorted[idx++]
                var bitmask = 0
                while (idx < sorted.size) {
                    val nextSeq = sorted[idx]
                    val shift = (nextSeq - firstPid - 1) and 0xFFFF
                    if (shift <= 15) {
                        bitmask = bitmask or (1 shl shift)
                        idx++
                    } else {
                        break
                    }
                }
                packed.add(PackedNack(firstPid, bitmask))
            }
            return packed
        }

        /**
         * Unpacks RFC 4585 Section 6.2.1 Generic NACK items into lost RTP sequence numbers
         * matching Google libwebrtc (modules/rtp_rtcp/source/rtcp_packet/nack.cc).
         */
        fun unpackNack(packed: List<PackedNack>): List<Int> {
            if (packed.isEmpty()) return emptyList()
            val result = mutableListOf<Int>()
            for (item in packed) {
                result.add(item.firstPid)
                var pid = (item.firstPid + 1) and 0xFFFF
                var mask = item.bitmask and 0xFFFF
                while (mask != 0) {
                    if ((mask and 1) != 0) {
                        result.add(pid)
                    }
                    mask = mask ushr 1
                    pid = (pid + 1) and 0xFFFF
                }
            }
            return result
        }
    }
}

/**
 * RFC 4585 Section 6.2.1 Generic NACK Feedback Control Information (FCI) 4-byte block.
 */
data class PackedNack(
    val firstPid: Int,
    val bitmask: Int
)

