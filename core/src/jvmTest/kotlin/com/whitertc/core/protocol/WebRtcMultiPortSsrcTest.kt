package com.whitertc.core.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.time.monotonicNanos

class WebRtcMultiPortSsrcTest {

    private val testVideoSsrc = 0x11223344
    private val testAudioSsrc = 0x55667788
    private val testKey = ByteArray(16) { (it + 1).toByte() }
    private val testSalt = ByteArray(12) { (it + 0x10).toByte() }

    @Test
    fun testMediaTrackProfilePortMappingConsistency() {
        // Ports 0, 1 -> Opus Audio (48 kHz, PT 111)
        val p0 = MediaTrackProfile.forPortIndex(0)
        assertFalse(p0.isVideoVp8)
        assertEquals(111, p0.payloadType)
        assertEquals(48_000, p0.clockRateHz)

        val p1 = MediaTrackProfile.forPortIndex(1)
        assertFalse(p1.isVideoVp8)
        assertEquals(111, p1.payloadType)
        assertEquals(48_000, p1.clockRateHz)

        // Ports 2..11 -> VP8 Video (90 kHz, PT 96)
        for (port in 2..11) {
            val p = MediaTrackProfile.forPortIndex(port)
            assertTrue(p.isVideoVp8, "Port $port must be a VP8 video track")
            assertEquals(96, p.payloadType)
            assertEquals(90_000, p.clockRateHz)
        }
    }

    @Test
    fun testVideoPortsStrictlyEmitVp8AndVideoSsrc() {
        val framer = WebRtcMimicFramer(
            videoSsrc = testVideoSsrc,
            audioSsrc = testAudioSsrc
        )
        val buf = BufferView.allocate(128)

        // Write VP8 header
        val written = framer.writeVp8SrtpHeader(buf, offset = 0)
        assertEquals(WebRtcMimicFramer.VP8_HEADER_LEN, written) // 31 bytes

        // Byte 0: V=2, P=0, X=1, CC=0 -> 0x90
        assertEquals(0x90.toByte(), buf.get(0))

        // Byte 1: Marker | PT=96 (0x60)
        val pt = buf.get(1).toInt() and 0x7F
        assertEquals(96, pt, "Video port must strictly use PT 96 (VP8)")

        // Bytes 8..11: SSRC must match videoSsrc
        val ssrc = buf.getInt(8)
        assertEquals(testVideoSsrc, ssrc, "Video packet must strictly carry videoSsrc")

        // Bytes 12..13: RFC 8285 0xBEDE extension magic
        assertEquals(0xBEDE.toShort(), buf.getShort(12))

        // Bytes 24..27: VP8 Payload Descriptor (Always 15-bit PictureID with M=1)
        val descI = buf.get(25).toInt() and 0x80
        assertEquals(0x80, descI, "VP8 Payload Descriptor must have I=1 for PictureID")
        val picIdM = buf.get(26).toInt() and 0x80
        assertEquals(0x80, picIdM, "PictureID must be 15-bit (M=1 per RFC 7741)")
    }

    @Test
    fun testAudioPortsStrictlyEmitOpusAndAudioSsrc() {
        val framer = WebRtcMimicFramer(
            videoSsrc = testVideoSsrc,
            audioSsrc = testAudioSsrc
        )
        val buf = BufferView.allocate(128)

        // Write Opus header
        val written = framer.writeOpusSrtpHeader(buf, offset = 0)
        assertEquals(WebRtcMimicFramer.OPUS_HEADER_LEN, written) // 25 bytes

        // Byte 0: V=2, P=0, X=1, CC=0 -> 0x90
        assertEquals(0x90.toByte(), buf.get(0))

        // Byte 1: PT=111 (0x6F, Opus)
        val pt = buf.get(1).toInt() and 0x7F
        assertEquals(111, pt, "Audio port must strictly use PT 111 (Opus)")

        // Bytes 8..11: SSRC must match audioSsrc
        val ssrc = buf.getInt(8)
        assertEquals(testAudioSsrc, ssrc, "Audio packet must strictly carry audioSsrc")

        // Byte 24: RFC 6716 Opus TOC byte (0x78: config 15, 20ms fullband mono)
        assertEquals(0x78.toByte(), buf.get(24), "Must have RFC 6716 Opus TOC byte 0x78")
    }

    @Test
    fun testRtcpFeedbackEngineAudioVsVideoSsrcAndClockRateSeparation() {
        // Audio RTCP Engine: 48 kHz clock, audio SSRC
        val audioRtcp = RtcpFeedbackEngine(
            localSsrc = testAudioSsrc,
            remoteSsrc = 0x11111111,
            rtpClockRateHz = 48_000,
            srtpKey = testKey,
            srtpSalt = testSalt,
            cname = "wp-audio"
        )
        audioRtcp.onRtpPacketSent(120)

        val audioCompound = audioRtcp.buildCompoundSrtcpPacket(
            nowWallMs = 1700000000000L,
            nowMonoNanos = monotonicNanos(),
            currentRtpTimestamp = 480_000L
        )
        requireNotNull(audioCompound)

        // In RFC 7714 Section 9.2, bytes 4..7 in the cleartext header carry the local SSRC
        val audioBuf = BufferView.allocate(audioCompound.size)
        for (i in audioCompound.indices) audioBuf.put(i, audioCompound[i])
        val audioLocalSsrc = audioBuf.getInt(4)
        assertEquals(testAudioSsrc, audioLocalSsrc, "Audio RTCP compound packet must declare audioSsrc")

        // Video RTCP Engine: 90 kHz clock, video SSRC
        val videoRtcp = RtcpFeedbackEngine(
            localSsrc = testVideoSsrc,
            remoteSsrc = 0x22222222,
            rtpClockRateHz = 90_000,
            srtpKey = testKey,
            srtpSalt = testSalt,
            cname = "wp-video"
        )
        videoRtcp.onRtpPacketSent(1120)

        val videoCompound = videoRtcp.buildCompoundSrtcpPacket(
            nowWallMs = 1700000000000L,
            nowMonoNanos = monotonicNanos(),
            currentRtpTimestamp = 900_000L
        )
        requireNotNull(videoCompound)

        val videoBuf = BufferView.allocate(videoCompound.size)
        for (i in videoCompound.indices) videoBuf.put(i, videoCompound[i])
        val videoLocalSsrc = videoBuf.getInt(4)
        assertEquals(testVideoSsrc, videoLocalSsrc, "Video RTCP compound packet must declare videoSsrc")
    }
}
