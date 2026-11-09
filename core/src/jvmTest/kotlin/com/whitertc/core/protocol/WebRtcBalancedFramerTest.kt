package com.whitertc.core.protocol

import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView

class WebRtcBalancedFramerTest {

    @Test
    fun testGeneratePacketsSplitPayloadBalancedDeltaAtMostOneByte() {
        val framer = WebRtcMimicFramer()

        val testFrameSizes = intArrayOf(100, 1153, 1154, 2300, 2307, 3450, 4000, 10000)
        for (frameSize in testFrameSizes) {
            val splits = framer.computeEqualSplitSizes(frameSize, maxPayload = 1153)
            val minSize = splits.minOrNull() ?: 0
            val maxSize = splits.maxOrNull() ?: 0
            assertTrue(
                maxSize - minSize <= 1,
                "Intra-frame packet variance must be <= 1 byte for frameSize=$frameSize, got min=$minSize, max=$maxSize"
            )
            assertEquals(frameSize, splits.sum(), "Sum of chunk sizes must equal total frame size")
        }
    }

    @Test
    fun testAlways15BitPictureId() {
        val framer = WebRtcMimicFramer()
        val dst = BufferView.allocate(64)

        for (i in 0 until 50) {
            framer.writeVp8SrtpHeader(
                dst = dst,
                isFirstPacketOfFrame = true,
                isLastPacketOfFrame = false,
                isKeyFrame = (i == 0)
            )

            // Byte 24: X=1, S=1 -> 0x90
            assertEquals(0x90.toByte(), dst.get(24), "First chunk must have X=1, S=1")
            // Byte 25: I=1 -> 0x80
            assertEquals(0x80.toByte(), dst.get(25), "Must indicate PictureID is present (I=1)")

            // Bytes 26..27: 15-bit PictureID with M=1 bit set (0x8000)
            val pidRaw = dst.getShort(26).toInt() and 0xFFFF
            assertTrue((pidRaw and 0x8000) != 0, "M bit (bit 15) must always be set (Chromium 15-bit PictureID)")
        }
    }

    @Test
    fun testSinglePassSrtpFramingRoundtrip() {
        val random = SecureRandom()
        val noiseKey = ByteArray(32).also { random.nextBytes(it) }
        val twccCounter = AtomicInteger(1)

        val senderFramer = WebRtcMimicFramer(
            portIndex = 2,
            localSsrc = 0x12345678,
            profile = MediaTrackProfile.VP8_SIMULCAST_MID,
            noiseAeadKey = noiseKey,
            twccCounter = { twccCounter.getAndIncrement() },
            randomDouble = { random.nextDouble() }
        )

        val receiverFramer = WebRtcMimicFramer(
            portIndex = 2,
            localSsrc = 0x87654321.toInt(),
            profile = MediaTrackProfile.VP8_SIMULCAST_MID,
            noiseAeadKey = noiseKey,
            twccCounter = { twccCounter.getAndIncrement() },
            randomDouble = { random.nextDouble() }
        )

        // Generate 3 sample L3 datagrams (e.g. simulated IP packets)
        val l3Packets = listOf(
            ByteArray(500) { (it and 0xFF).toByte() },
            ByteArray(800) { ((it * 3) and 0xFF).toByte() },
            ByteArray(1200) { ((it * 7) and 0xFF).toByte() }
        )

        val srtpPackets = senderFramer.frameAndSplitBalancedVideoBatch(l3Packets)
        assertTrue(srtpPackets.isNotEmpty(), "Must produce SRTP packets")

        // Verify intra-frame balanced size property (delta <= 1 byte)
        val sizes = srtpPackets.map { it.size }
        val minSize = sizes.minOrNull() ?: 0
        val maxSize = sizes.maxOrNull() ?: 0
        assertTrue(maxSize - minSize <= 1, "SRTP packet sizes must differ by at most 1 byte! sizes=$sizes")

        // Receive and unframe all chunks
        val recoveredSlices = ArrayList<ByteArray>()
        for ((idx, pkt) in srtpPackets.withIndex()) {
            assertEquals(Rfc7983PacketType.SRTP, Rfc7983Demux.classify(pkt, 0, pkt.size))

            val chunk = receiverFramer.unframeSrtpPacket(pkt, 0, pkt.size)
            assertNotNull(chunk, "Chunk $idx must decrypt and unframe successfully")
            assertEquals(idx, chunk.chunkIndex)
            assertEquals(srtpPackets.size, chunk.totalChunks)
            assertEquals(idx == srtpPackets.size - 1, chunk.marker, "M marker bit must only be true on final chunk")
            recoveredSlices.add(chunk.slicePayload)
        }

        // Reassemble full frame buffer and extract original L3 packets
        val totalSize = recoveredSlices.sumOf { it.size }
        val fullBuffer = java.nio.ByteBuffer.allocate(totalSize)
        for (slice in recoveredSlices) {
            fullBuffer.put(slice)
        }
        fullBuffer.flip()

        val unpackedL3 = ArrayList<ByteArray>()
        while (fullBuffer.remaining() >= 2) {
            val len = fullBuffer.short.toInt() and 0xFFFF
            if (len == 0 || fullBuffer.remaining() < len) break
            val bytes = ByteArray(len)
            fullBuffer.get(bytes)
            unpackedL3.add(bytes)
        }

        assertEquals(l3Packets.size, unpackedL3.size, "All original L3 datagrams must be recovered")
        for (i in l3Packets.indices) {
            assertTrue(l3Packets[i].contentEquals(unpackedL3[i]), "Recovered packet $i must match original")
        }
    }

    @Test
    fun testVirtualFrameMetronomeSynchronizesPackets() {
        val framer = WebRtcMimicFramer(
            profile = MediaTrackProfile.VP8_SIMULCAST_MID // 30 fps -> 33,333 µs frame interval
        )
        val buf1 = BufferView.allocate(64)
        val buf2 = BufferView.allocate(64)
        val buf3 = BufferView.allocate(64)

        val t0 = 100_000_000L // arbitrary base micros

        // Packet 1 at t0 (starts Frame 1)
        framer.writeVp8SrtpHeader(buf1, offset = 0, nowMicros = t0)
        val ts1 = buf1.getInt(4)
        val pid1 = buf1.getShort(26).toInt() and 0x7FFF
        val descByte1 = buf1.get(24)
        assertEquals(0x90.toByte(), descByte1, "Packet 1 starting the frame must have S=1 (0x90)")

        // Packet 2 at t0 + 5ms (inside the same 33.33ms frame window)
        framer.writeVp8SrtpHeader(buf2, offset = 0, nowMicros = t0 + 5000L)
        val ts2 = buf2.getInt(4)
        val pid2 = buf2.getShort(26).toInt() and 0x7FFF
        val descByte2 = buf2.get(24)
        assertEquals(ts1, ts2, "Packet 2 in same frame window must have identical RTP timestamp")
        assertEquals(pid1, pid2, "Packet 2 in same frame window must have identical PictureID")
        assertEquals(0x80.toByte(), descByte2, "Packet 2 continuing the frame must have S=0 (0x80)")

        // Packet 3 at t0 + 35ms (> 33.33ms, starts Frame 2)
        framer.writeVp8SrtpHeader(buf3, offset = 0, nowMicros = t0 + 35000L)
        val ts3 = buf3.getInt(4)
        val pid3 = buf3.getShort(26).toInt() and 0x7FFF
        val descByte3 = buf3.get(24)
        assertTrue(ts3 != ts1, "Packet 3 in new frame window must advance RTP timestamp")
        assertTrue(pid3 != pid1, "Packet 3 in new frame window must advance PictureID")
        assertEquals(0x90.toByte(), descByte3, "Packet 3 starting new frame must have S=1 (0x90)")
    }
}
