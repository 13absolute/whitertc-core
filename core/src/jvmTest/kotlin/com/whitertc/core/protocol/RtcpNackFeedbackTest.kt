package com.whitertc.core.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class RtcpNackFeedbackTest {

    @Test
    fun testPackAndUnpackMatchingGoogleLibwebrtcVectors() {
        // Test vector 1: from libwebrtc nack_unittest.cc kList
        val kList = listOf(0, 1, 3, 8, 16)
        val packed1 = RtcpFeedbackEngine.packNack(kList)
        assertEquals(1, packed1.size)
        assertEquals(0, packed1[0].firstPid)
        assertEquals(0x8085, packed1[0].bitmask) // (1<<0) | (1<<2) | (1<<7) | (1<<15) = 1 | 4 | 128 | 32768 = 32901 (0x8085)

        val unpacked1 = RtcpFeedbackEngine.unpackNack(packed1)
        assertEquals(kList, unpacked1)

        // Test vector 2: from libwebrtc nack_unittest.cc kWrapList
        val kWrapList = listOf(0xffdc, 0xffec, 0xfffe, 0xffff, 0x0000, 0x0001, 0x0003, 0x0014, 0x0064)
        val packedWrap = RtcpFeedbackEngine.packNack(kWrapList)
        assertEquals(4, packedWrap.size)
        assertEquals(0xffdc, packedWrap[0].firstPid)
        assertEquals(0x8000, packedWrap[0].bitmask)

        assertEquals(0xfffe, packedWrap[1].firstPid)
        assertEquals(0x0017, packedWrap[1].bitmask) // 1 | 2 | 4 | 16 = 23 (0x17)

        assertEquals(0x0014, packedWrap[2].firstPid)
        assertEquals(0x0000, packedWrap[2].bitmask)

        assertEquals(0x0064, packedWrap[3].firstPid)
        assertEquals(0x0000, packedWrap[3].bitmask)

        val unpackedWrap = RtcpFeedbackEngine.unpackNack(packedWrap)
        assertEquals(kWrapList, unpackedWrap)
    }

    @Test
    fun testExplicitNackRequestAppendsRfc4585NackToCompoundPacket() {
        val clientKey = ByteArray(16) { 0x11.toByte() }
        val clientSalt = ByteArray(12) { 0x22.toByte() }
        val serverKey = ByteArray(16) { 0x33.toByte() }
        val serverSalt = ByteArray(12) { 0x44.toByte() }

        val clientRtcp = RtcpFeedbackEngine(
            localSsrc = 0x11111111,
            remoteSsrc = 0x22222222,
            rtpClockRateHz = 90_000,
            srtpKey = clientKey,
            srtpSalt = clientSalt,
            cname = "client-nack-test",
            inboundSrtpKey = serverKey,
            inboundSrtpSalt = serverSalt
        )

        val serverRtcp = RtcpFeedbackEngine(
            localSsrc = 0x22222222,
            remoteSsrc = 0x11111111,
            rtpClockRateHz = 90_000,
            srtpKey = serverKey,
            srtpSalt = serverSalt,
            cname = "server-nack-test",
            inboundSrtpKey = clientKey,
            inboundSrtpSalt = clientSalt
        )

        var receivedLostIds: List<Int>? = null
        serverRtcp.onNackReceived = { ids ->
            receivedLostIds = ids
        }

        // Explicitly request NACK for missing sequence numbers
        val missingSeqs = listOf(1002, 1003, 1007)
        clientRtcp.requestNack(missingSeqs)

        val compoundPacket = clientRtcp.buildCompoundSrtcpPacket(
            nowWallMs = 1700000000000L,
            nowMonoNanos = 1_000_000_000L,
            currentRtpTimestamp = 90000L
        )
        assertTrue(compoundPacket != null && compoundPacket.isNotEmpty())

        val processed = serverRtcp.processInboundSrtcpPacket(compoundPacket, 0, compoundPacket.size)
        assertTrue(processed)
        assertEquals(missingSeqs, receivedLostIds)

        // Subsequent compound packet should have NACK consumed (no duplicates)
        receivedLostIds = null
        val nextPacket = clientRtcp.buildCompoundSrtcpPacket(
            nowWallMs = 1700000000050L,
            nowMonoNanos = 1_050_000_000L,
            currentRtpTimestamp = 94500L
        )
        assertTrue(nextPacket != null && nextPacket.isNotEmpty())
        serverRtcp.processInboundSrtcpPacket(nextPacket, 0, nextPacket.size)
        assertEquals(null, receivedLostIds)
    }

    @Test
    fun testAutomaticSequenceGapDetectionInOnRtpPacketReceived() {
        val key = ByteArray(16) { 0x55.toByte() }
        val salt = ByteArray(12) { 0x66.toByte() }

        val receiver = RtcpFeedbackEngine(
            localSsrc = 0xAAAAAAAA.toInt(),
            remoteSsrc = 0xBBBBBBBB.toInt(),
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "receiver-gap-test",
            inboundSrtpKey = key,
            inboundSrtpSalt = salt
        )

        val sender = RtcpFeedbackEngine(
            localSsrc = 0xBBBBBBBB.toInt(),
            remoteSsrc = 0xAAAAAAAA.toInt(),
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "sender-gap-test",
            inboundSrtpKey = key,
            inboundSrtpSalt = salt
        )

        var nackReceived: List<Int>? = null
        sender.onNackReceived = { lost ->
            nackReceived = lost
        }

        // Deliver seq 2000
        receiver.onRtpPacketReceived(
            senderSsrc = 0xBBBBBBBB.toInt(),
            rtpSeq = 2000,
            rtpTimestamp = 90000L,
            twccSeq = 1,
            arrivalNanos = 1_000_000L
        )

        // Deliver seq 2005 (Gap: 2001, 2002, 2003, 2004 missed!)
        receiver.onRtpPacketReceived(
            senderSsrc = 0xBBBBBBBB.toInt(),
            rtpSeq = 2005,
            rtpTimestamp = 90000L,
            twccSeq = 6,
            arrivalNanos = 2_000_000L
        )

        // Receiver builds compound RTCP feedback
        val rtcpPkt = receiver.buildCompoundSrtcpPacket(
            nowWallMs = 1700000000000L,
            nowMonoNanos = 3_000_000L,
            currentRtpTimestamp = 90000L
        )
        assertTrue(rtcpPkt != null && rtcpPkt.isNotEmpty())

        sender.processInboundSrtcpPacket(rtcpPkt, 0, rtcpPkt.size)
        assertEquals(listOf(2001, 2002, 2003, 2004), nackReceived)
    }

    @Test
    fun testLateOutOfOrderPacketCancelsPendingNack() {
        val key = ByteArray(16) { 0x77.toByte() }
        val salt = ByteArray(12) { 0x88.toByte() }

        val receiver = RtcpFeedbackEngine(
            localSsrc = 0x12121212,
            remoteSsrc = 0x34343434,
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "receiver-ooo-test",
            inboundSrtpKey = key,
            inboundSrtpSalt = salt
        )

        val sender = RtcpFeedbackEngine(
            localSsrc = 0x34343434,
            remoteSsrc = 0x12121212,
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "sender-ooo-test",
            inboundSrtpKey = key,
            inboundSrtpSalt = salt
        )

        var nackReceived: List<Int>? = null
        sender.onNackReceived = { lost ->
            nackReceived = lost
        }

        // Deliver seq 3000
        receiver.onRtpPacketReceived(0x34343434, 3000, 90000L, 1, 1_000_000L)
        // Jump to seq 3003 (missing 3001, 3002)
        receiver.onRtpPacketReceived(0x34343434, 3003, 90000L, 4, 2_000_000L)

        // Late arrival of seq 3001 arrives before RTCP compound packet is assembled
        receiver.onRtpPacketReceived(0x34343434, 3001, 90000L, 2, 2_500_000L)

        val rtcpPkt = receiver.buildCompoundSrtcpPacket(
            nowWallMs = 1700000000000L,
            nowMonoNanos = 3_000_000L,
            currentRtpTimestamp = 90000L
        )
        assertTrue(rtcpPkt != null && rtcpPkt.isNotEmpty())

        sender.processInboundSrtcpPacket(rtcpPkt, 0, rtcpPkt.size)
        // Only 3002 should be in NACK!
        assertEquals(listOf(3002), nackReceived)
    }
}
