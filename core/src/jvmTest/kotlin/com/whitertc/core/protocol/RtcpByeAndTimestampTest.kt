package com.whitertc.core.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView

class RtcpByeAndTimestampTest {

    @Test
    fun testDeframePacketExtractsExactRtpTimestampFromWire() {
        val framer = WebRtcMimicFramer(
            videoSsrc = 0x12345678,
            audioSsrc = 0x12345678
        )
        val buf = BufferView.allocate(1500)

        // Write VP8 header
        val writtenHdrLen = framer.writeVp8SrtpHeader(
            dst = buf,
            offset = 0,
            isFirstPacketOfFrame = true,
            isLastPacketOfFrame = true,
            nowMicros = 1_000_000L
        )
        // Add dummy payload (200 bytes) + Poly1305 tag (16 bytes)
        for (i in 0 until 200 + 16) {
            buf.put(writtenHdrLen + i, 0xAB.toByte())
        }
        val totalLen = writtenHdrLen + 200 + 16

        // Extract expected RTP timestamp from wire header (bytes 4..7)
        val expectedTs = buf.getInt(4).toLong() and 0xFFFFFFFFL
        assertTrue(expectedTs != 0L, "RTP timestamp in header must be non-zero")

        // Deframe
        val deframed = framer.deframePacket(buf, 0, totalLen)
        assertNotNull(deframed)
        assertEquals(expectedTs, deframed.rtpTimestamp)
        assertEquals(0x12345678, deframed.ssrc)
    }

    @Test
    fun testBuildByeCompoundSrtcpPacketWithoutReason() {
        val key = ByteArray(16) { 0x1A.toByte() }
        val salt = ByteArray(12) { 0x2B.toByte() }

        val client = RtcpFeedbackEngine(
            localSsrc = 0x11111111,
            remoteSsrc = 0x22222222,
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "client-bye-test",
            inboundSrtpKey = key,
            inboundSrtpSalt = salt
        )

        val server = RtcpFeedbackEngine(
            localSsrc = 0x22222222,
            remoteSsrc = 0x11111111,
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "server-bye-test",
            inboundSrtpKey = key,
            inboundSrtpSalt = salt
        )

        var byeFired = false
        var receivedReason: String? = "initial"
        server.onByeReceived = { reason ->
            byeFired = true
            receivedReason = reason
        }

        val byePacket = client.buildByeCompoundSrtcpPacket(
            nowWallMs = 1700000000000L,
            nowMonoNanos = 1_000_000_000L,
            currentRtpTimestamp = 90000L,
            reason = null
        )
        assertNotNull(byePacket)
        assertTrue(byePacket.isNotEmpty())

        val processed = server.processInboundSrtcpPacket(byePacket, 0, byePacket.size)
        assertTrue(processed)
        assertTrue(byeFired)
        assertNull(receivedReason)
    }

    @Test
    fun testBuildByeCompoundSrtcpPacketWithReasonString() {
        val key = ByteArray(16) { 0x3C.toByte() }
        val salt = ByteArray(12) { 0x4D.toByte() }

        val client = RtcpFeedbackEngine(
            localSsrc = 0x33333333,
            remoteSsrc = 0x44444444,
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "client-bye-reason",
            inboundSrtpKey = key,
            inboundSrtpSalt = salt
        )

        val server = RtcpFeedbackEngine(
            localSsrc = 0x44444444,
            remoteSsrc = 0x33333333,
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "server-bye-reason",
            inboundSrtpKey = key,
            inboundSrtpSalt = salt
        )

        var byeReason: String? = null
        server.onByeReceived = { reason ->
            byeReason = reason
        }

        val expectedReason = "Call completed gracefully"
        val byePacket = client.buildByeCompoundSrtcpPacket(
            nowWallMs = 1700000000000L,
            nowMonoNanos = 1_000_000_000L,
            currentRtpTimestamp = 90000L,
            reason = expectedReason
        )
        assertNotNull(byePacket)

        val processed = server.processInboundSrtcpPacket(byePacket, 0, byePacket.size)
        assertTrue(processed)
        assertEquals(expectedReason, byeReason)
    }

    @Test
    fun testRequestByeOneShotEmissionInPeriodicCompoundPacket() {
        val key = ByteArray(16) { 0x5E.toByte() }
        val salt = ByteArray(12) { 0x6F.toByte() }

        val client = RtcpFeedbackEngine(
            localSsrc = 0x55555555,
            remoteSsrc = 0x66666666,
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "client-oneshot-bye",
            inboundSrtpKey = key,
            inboundSrtpSalt = salt
        )

        val server = RtcpFeedbackEngine(
            localSsrc = 0x66666666,
            remoteSsrc = 0x55555555,
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "server-oneshot-bye",
            inboundSrtpKey = key,
            inboundSrtpSalt = salt
        )

        var byeReceived: String? = null
        server.onByeReceived = { reason ->
            byeReceived = reason
        }

        client.requestBye("Network roaming")

        // First compound packet should contain the requested BYE
        val pkt1 = client.buildCompoundSrtcpPacket(
            nowWallMs = 1700000000000L,
            nowMonoNanos = 1_000_000_000L,
            currentRtpTimestamp = 90000L
        )
        assertNotNull(pkt1)
        server.processInboundSrtcpPacket(pkt1, 0, pkt1.size)
        assertEquals("Network roaming", byeReceived)

        // Second compound packet should NOT contain BYE (one-shot consumed)
        byeReceived = null
        val pkt2 = client.buildCompoundSrtcpPacket(
            nowWallMs = 1700000000050L,
            nowMonoNanos = 1_050_000_000L,
            currentRtpTimestamp = 94500L
        )
        assertNotNull(pkt2)
        server.processInboundSrtcpPacket(pkt2, 0, pkt2.size)
        assertNull(byeReceived)
    }
}
