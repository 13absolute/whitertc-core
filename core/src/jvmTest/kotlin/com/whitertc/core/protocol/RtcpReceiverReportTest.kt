package com.whitertc.core.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class RtcpReceiverReportTest {

    private val key = ByteArray(16) { 0x42.toByte() }
    private val salt = ByteArray(12) { 0x17.toByte() }

    @Test
    fun testRtcpFeedbackEngineEmitsReceiverReportWhenSentPacketCountIsZero() {
        val engine = RtcpFeedbackEngine(
            localSsrc = 0x12345678,
            remoteSsrc = 0x87654321.toInt(),
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "wp-test-rr"
        )

        // When no RTP packets have been sent (sentPacketCount == 0L),
        // RFC 3550 Section 6.4 dictates emission of a Receiver Report (PT=201).
        assertEquals(0L, engine.sentPackets)

        val wirePacket = engine.buildCompoundSrtcpPacket(
            nowWallMs = 1_700_000_000_000L,
            nowMonoNanos = 10_000_000_000L,
            currentRtpTimestamp = 12345L
        )
        assertNotNull(wirePacket)

        // RFC 7714 Section 9.2: First 8 bytes are cleartext RTCP header + SSRC
        // Byte 0: V=2, P=0, RC=1 -> 0x81
        assertEquals(0x81.toByte(), wirePacket[0])
        // Byte 1: PT must be 201 (Receiver Report), NOT 200 (Sender Report)
        assertEquals(201.toByte(), wirePacket[1], "Must emit Receiver Report (PT=201) when sentPacketCount == 0")

        // In an RR, length = 7 words (32 bytes = 4B header + 4B SSRC + 24B ReportBlock)
        val rtcpWordsMinus1 = ((wirePacket[2].toInt() and 0xFF) shl 8) or (wirePacket[3].toInt() and 0xFF)
        assertEquals(7, rtcpWordsMinus1, "RR length field must be 7 (32 bytes total)")

        // SSRC must match localSsrc
        val ssrc = ((wirePacket[4].toInt() and 0xFF) shl 24) or
                ((wirePacket[5].toInt() and 0xFF) shl 16) or
                ((wirePacket[6].toInt() and 0xFF) shl 8) or
                (wirePacket[7].toInt() and 0xFF)
        assertEquals(0x12345678, ssrc)

        // Verify inbound peer can decrypt and process this Receiver Report
        val peer = RtcpFeedbackEngine(
            localSsrc = 0x87654321.toInt(),
            remoteSsrc = 0x12345678,
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "wp-peer"
        )
        val accepted = peer.processInboundSrtcpPacket(wirePacket, 0, wirePacket.size)
        assertTrue(accepted, "Inbound Receiver Report must be authenticated and decrypted successfully")
    }

    @Test
    fun testRtcpFeedbackEngineEmitsSenderReportWhenPacketsSent() {
        val engine = RtcpFeedbackEngine(
            localSsrc = 0x12345678,
            remoteSsrc = 0x87654321.toInt(),
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "wp-test-sr"
        )

        // Record 3 sent RTP packets
        engine.onRtpPacketSent(1000)
        engine.onRtpPacketSent(1200)
        engine.onRtpPacketSent(800)
        assertEquals(3L, engine.sentPackets)
        assertEquals(3000L, engine.sentOctets)

        val wirePacket = engine.buildCompoundSrtcpPacket(
            nowWallMs = 1_700_000_000_000L,
            nowMonoNanos = 10_000_000_000L,
            currentRtpTimestamp = 98765L
        )
        assertNotNull(wirePacket)

        // First 8 bytes are cleartext RTCP header + SSRC
        assertEquals(0x81.toByte(), wirePacket[0])
        // Byte 1: PT must be 200 (Sender Report)
        assertEquals(200.toByte(), wirePacket[1], "Must emit Sender Report (PT=200) when sentPacketCount > 0")

        // In an SR, length = 12 words (52 bytes = 4B header + 4B SSRC + 20B SenderInfo + 24B ReportBlock)
        val rtcpWordsMinus1 = ((wirePacket[2].toInt() and 0xFF) shl 8) or (wirePacket[3].toInt() and 0xFF)
        assertEquals(12, rtcpWordsMinus1, "SR length field must be 12 (52 bytes total)")

        // Verify peer decrypts and processes SR
        val peer = RtcpFeedbackEngine(
            localSsrc = 0x87654321.toInt(),
            remoteSsrc = 0x12345678,
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "wp-peer"
        )
        val accepted = peer.processInboundSrtcpPacket(wirePacket, 0, wirePacket.size)
        assertTrue(accepted, "Inbound Sender Report must be authenticated and decrypted successfully")
    }
}
