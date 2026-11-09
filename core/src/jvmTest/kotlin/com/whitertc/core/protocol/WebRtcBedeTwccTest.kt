package com.whitertc.core.protocol

import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView

class WebRtcBedeTwccTest {

    @Test
    fun testDeframePacketExtractsBedeTwccAndAbsSendTimeForVp8() {
        val twccCounter = AtomicInteger(42)
        val framer = WebRtcMimicFramer(
            twccCounter = { twccCounter.getAndIncrement() }
        )

        val buf = BufferView.allocate(128)
        val sendMicros = 1_700_000_123_456L
        val hdrLen = framer.writeVp8SrtpHeader(buf, offset = 0, nowMicros = sendMicros)

        // Pad payload so deframePacket passes length check (headerLen + POLY1305_TAG_LEN)
        for (i in hdrLen until hdrLen + WebRtcMimicFramer.POLY1305_TAG_LEN + 10) {
            buf.put(i, 0xAA.toByte())
        }

        val deframed = framer.deframePacket(buf, offset = 0, length = hdrLen + WebRtcMimicFramer.POLY1305_TAG_LEN + 10)
        assertNotNull(deframed, "VP8 packet must deframe successfully")
        assertEquals(false, deframed.isAudio)
        assertEquals(42, deframed.twccSeq, "Must extract exact TWCC sequence number from 0xBEDE header extension")

        val expectedAbs = (((sendMicros shl 18) / 1_000_000L) and 0xFFFFFFL).toInt()
        assertEquals(expectedAbs, deframed.absSendTime24, "Must extract 24-bit abs-send-time from 0xBEDE extension")
    }

    @Test
    fun testDeframePacketExtractsBedeTwccAndAbsSendTimeForOpus() {
        val twccCounter = AtomicInteger(1001)
        val framer = WebRtcMimicFramer(
            twccCounter = { twccCounter.getAndIncrement() }
        )

        val buf = BufferView.allocate(128)
        val sendMicros = 1_700_000_654_321L
        val hdrLen = framer.writeOpusSrtpHeader(buf, offset = 0, nowMicros = sendMicros)

        for (i in hdrLen until hdrLen + WebRtcMimicFramer.POLY1305_TAG_LEN + 10) {
            buf.put(i, 0xBB.toByte())
        }

        val deframed = framer.deframePacket(buf, offset = 0, length = hdrLen + WebRtcMimicFramer.POLY1305_TAG_LEN + 10)
        assertNotNull(deframed, "Opus packet must deframe successfully")
        assertEquals(true, deframed.isAudio)
        assertEquals(1001, deframed.twccSeq, "Must extract exact TWCC sequence number from Opus 0xBEDE extension")

        val expectedAbs = (((sendMicros shl 18) / 1_000_000L) and 0xFFFFFFL).toInt()
        assertEquals(expectedAbs, deframed.absSendTime24, "Must extract 24-bit abs-send-time from Opus 0xBEDE extension")
    }

    @Test
    fun testTwccFeedbackGenerationFromParsedBedePackets() {
        val rtcpEngine = RtcpFeedbackEngine(
            localSsrc = 0x11223344,
            remoteSsrc = 0x55667788,
            rtpClockRateHz = 90_000,
            srtpKey = ByteArray(16) { 0x11 },
            srtpSalt = ByteArray(12) { 0x22 },
            cname = "test-endpoint"
        )

        val baseTwcc = 500
        var arrivalNs = 1_000_000_000L

        // Feed 5 consecutive packets with advancing TWCC numbers
        for (i in 0 until 5) {
            rtcpEngine.onRtpPacketReceived(
                senderSsrc = 0x55667788,
                rtpSeq = 1000 + i,
                rtpTimestamp = 90000L * i,
                twccSeq = baseTwcc + i,
                arrivalNanos = arrivalNs
            )
            arrivalNs += 5_000_000L // 5ms spacing
        }

        val compoundPacket = rtcpEngine.buildCompoundSrtcpPacket(
            nowWallMs = arrivalNs / 1_000_000L,
            nowMonoNanos = arrivalNs,
            currentRtpTimestamp = 450000L
        )

        assertNotNull(compoundPacket, "Compound SRTCP packet must be generated")
        assertTrue(compoundPacket.size > 50, "Compound packet must contain Receiver Report and TWCC feedback")

        // Decrypt and verify payload
        val success = rtcpEngine.processInboundSrtcpPacket(
            buffer = BufferView.wrap(compoundPacket),
            offset = 0,
            length = compoundPacket.size,
            arrivalNanos = arrivalNs
        )
        assertTrue(success, "SRTCP must authenticate and decrypt successfully")
    }
}
