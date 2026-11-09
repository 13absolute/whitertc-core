package com.whitertc.core.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView

class WebRtcRfc3550RandomizationTest {

    @Test
    fun testWebRtcMimicFramerInitialRtpSequenceNumbersWithinRfc3550Bounds() {
        val buf = BufferView.allocate(128)
        val initialVideoSeqs = mutableListOf<Int>()
        val initialAudioSeqs = mutableListOf<Int>()

        for (i in 0 until 100) {
            val framer = WebRtcMimicFramer()

            // 1. First video packet
            framer.writeVp8SrtpHeader(buf, offset = 0)
            val videoSeq = buf.getShort(2).toInt() and 0xFFFF
            initialVideoSeqs.add(videoSeq)

            // 2. First audio packet
            framer.writeOpusSrtpHeader(buf, offset = 0)
            val audioSeq = buf.getShort(2).toInt() and 0xFFFF
            initialAudioSeqs.add(audioSeq)

            // RFC 3550 Section 5.1 & libwebrtc packet_sequencer.cc kMaxInitRtpSeqNumber = 0x7fff (32767)
            assertTrue(
                videoSeq in 1..0x7FFF,
                "Initial video sequence number $videoSeq must be in [1, 0x7FFF] (libwebrtc kMaxInitRtpSeqNumber)"
            )
            assertTrue(
                audioSeq in 1..0x7FFF,
                "Initial audio sequence number $audioSeq must be in [1, 0x7FFF] (libwebrtc kMaxInitRtpSeqNumber)"
            )
        }

        // Verify distribution entropy across 100 samples
        assertTrue(initialVideoSeqs.distinct().size >= 80, "Expected >= 80 distinct initial video sequences in 100 trials")
        assertTrue(initialAudioSeqs.distinct().size >= 80, "Expected >= 80 distinct initial audio sequences in 100 trials")
    }

    @Test
    fun testWebRtcMimicFramerInitialTimestampFull32BitEntropy() {
        val buf = BufferView.allocate(128)
        val videoTimestamps = mutableListOf<Long>()
        val audioTimestamps = mutableListOf<Long>()

        for (i in 0 until 100) {
            val framer = WebRtcMimicFramer()

            framer.writeVp8SrtpHeader(buf, offset = 0)
            val vTs = buf.getInt(4).toLong() and 0xFFFFFFFFL
            videoTimestamps.add(vTs)

            framer.writeOpusSrtpHeader(buf, offset = 0)
            val aTs = buf.getInt(4).toLong() and 0xFFFFFFFFL
            audioTimestamps.add(aTs)
        }

        // Check that initial timestamps span the full 32-bit unsigned space [0..0xFFFFFFFFL]
        // In particular, they must not be confined to the legacy narrow range (< 10_000_000L).
        val videoLarge = videoTimestamps.count { it > 1_000_000_000L }
        val audioLarge = audioTimestamps.count { it > 1_000_000_000L }

        assertTrue(
            videoLarge >= 50,
            "Initial video RTP timestamps must span full 32-bit range; expected >= 50% > 10^9, got $videoLarge/100"
        )
        assertTrue(
            audioLarge >= 50,
            "Initial audio RTP timestamps must span full 32-bit range; expected >= 50% > 10^9, got $audioLarge/100"
        )
    }

    @Test
    fun testWebRtcMimicFramerInitialPictureId15BitRange() {
        val buf = BufferView.allocate(128)
        val pictureIds = mutableListOf<Int>()

        for (i in 0 until 100) {
            val framer = WebRtcMimicFramer()
            framer.writeVp8SrtpHeader(buf, offset = 0)

            // Byte 24: Desc byte 0 (0x90)
            // Byte 25: Desc byte 1 (0x80 -> I=1)
            // Bytes 26..27: 15-bit Picture ID with M-bit set
            val pidRaw = buf.getShort(26).toInt() and 0xFFFF
            assertEquals(0x8000, pidRaw and 0x8000, "M-bit must always be set (15-bit PictureID)")
            val pid = pidRaw and 0x7FFF
            pictureIds.add(pid)
            assertTrue(pid in 0..0x7FFF, "Picture ID $pid must be in [0, 0x7FFF]")
        }

        assertTrue(pictureIds.distinct().size >= 80, "Expected >= 80 distinct picture IDs in 100 trials")
    }

    @Test
    fun testWebRtcMediaFramerInitialSequenceAndTimestampWithinRfc3550Bounds() {
        val buffer = BufferView.allocate(1500)
        val seqs = mutableListOf<Int>()
        val timestamps = mutableListOf<Long>()

        for (i in 0 until 100) {
            val framer = WebRtcMediaFramer(stunChannelNumber = 0x4001.toShort())
            val framed = framer.framePacket(
                buffer = buffer,
                payloadOffset = 64,
                payloadLen = 100,
                isEndOfFrame = true,
                includeChannelData = false
            )

            // RTP without ChannelData: seq is at offset 2..3, ts is at offset 4..7
            val seq = framed.getShort(2).toInt() and 0xFFFF
            val ts = framed.getInt(4).toLong() and 0xFFFFFFFFL
            seqs.add(seq)
            timestamps.add(ts)

            assertTrue(
                seq in 1..0x7FFF,
                "Initial sequence number $seq in WebRtcMediaFramer must be in [1, 0x7FFF]"
            )
        }

        val largeTsCount = timestamps.count { it > 1_000_000_000L }
        assertTrue(
            largeTsCount >= 50,
            "Initial timestamps in WebRtcMediaFramer must span full 32-bit range; expected >= 50% > 10^9, got $largeTsCount/100"
        )
    }
}
