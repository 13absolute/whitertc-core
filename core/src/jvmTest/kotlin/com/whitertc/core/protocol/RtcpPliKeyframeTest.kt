package com.whitertc.core.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView

class RtcpPliKeyframeTest {

    private val key = ByteArray(16) { 0x55.toByte() }
    private val salt = ByteArray(12) { 0x33.toByte() }

    @Test
    fun testBuildAndParseCompoundSrtcpWithPli() {
        val clientRtcp = RtcpFeedbackEngine(
            localSsrc = 0x11112222,
            remoteSsrc = 0x33334444,
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "wp-client"
        )
        val serverRtcp = RtcpFeedbackEngine(
            localSsrc = 0x33334444,
            remoteSsrc = 0x11112222,
            rtpClockRateHz = 90_000,
            srtpKey = key,
            srtpSalt = salt,
            cname = "wp-server"
        )

        var pliCount = 0
        serverRtcp.onPliReceived = {
            pliCount++
        }

        // 1. Without requesting PLI, compound packet does NOT trigger onPliReceived
        val normalSrtcp = clientRtcp.buildCompoundSrtcpPacket(
            nowWallMs = 1_700_000_000_000L,
            nowMonoNanos = 10_000_000_000L,
            currentRtpTimestamp = 1000L
        )
        assertNotNull(normalSrtcp)
        val normalOk = serverRtcp.processInboundSrtcpPacket(normalSrtcp, 0, normalSrtcp.size)
        assertTrue(normalOk)
        assertEquals(0, pliCount, "onPliReceived must not fire when no PLI is present")

        // 2. Client requests PLI (RFC 4585 Section 6.3.1 PT=206 FMT=1)
        clientRtcp.requestPli()

        val pliSrtcp = clientRtcp.buildCompoundSrtcpPacket(
            nowWallMs = 1_700_000_000_000L,
            nowMonoNanos = 10_000_000_000L,
            currentRtpTimestamp = 1000L
        )
        assertNotNull(pliSrtcp)

        val pliOk = serverRtcp.processInboundSrtcpPacket(pliSrtcp, 0, pliSrtcp.size)
        assertTrue(pliOk)
        assertEquals(1, pliCount, "onPliReceived must be triggered upon receiving decrypted PLI packet")

        // 3. Subsequent compound packet must not trigger onPliReceived again (pendingPli consumed)
        val postPliSrtcp = clientRtcp.buildCompoundSrtcpPacket(
            nowWallMs = 1_700_000_000_000L,
            nowMonoNanos = 10_000_000_000L,
            currentRtpTimestamp = 1000L
        )
        assertNotNull(postPliSrtcp)
        serverRtcp.processInboundSrtcpPacket(postPliSrtcp, 0, postPliSrtcp.size)
        assertEquals(1, pliCount, "pendingPli must be one-shot and consumed")
    }

    @Test
    fun testPliTriggersImmediateVp8KeyframeInMimicFramer() {
        val framer = WebRtcMimicFramer()
        val buf = BufferView.allocate(128)

        // Write first packet (let metronome initialize)
        framer.writeVp8SrtpHeader(buf, offset = 0, isFirstPacketOfFrame = true, isLastPacketOfFrame = true)

        // Advance to a regular inter-frame (frame 1)
        framer.advanceVirtualVideoFrame(targetBitrateBps = 2_000_000L)
        framer.writeVp8SrtpHeader(buf, offset = 0, isFirstPacketOfFrame = true, isLastPacketOfFrame = true)

        // Byte 28 is VP8 payload header byte 0: 0x31 for inter-frame, 0x10 for keyframe
        val regularByte = buf.get(28)
        assertEquals(0x31.toByte(), regularByte, "Regular frame must be encoded as inter-frame (0x31)")

        // Request keyframe via PLI reactive hook
        framer.requestKeyFrame()

        // Advance and write next frame
        framer.advanceVirtualVideoFrame(targetBitrateBps = 2_000_000L)
        framer.writeVp8SrtpHeader(buf, offset = 0, isFirstPacketOfFrame = true, isLastPacketOfFrame = true)

        val keyframeByte = buf.get(28)
        assertEquals(0x10.toByte(), keyframeByte, "Next frame after requestKeyFrame() must be an IDR keyframe (0x10)")

        // Next frame should revert to inter-frame (keyframe request consumed)
        framer.advanceVirtualVideoFrame(targetBitrateBps = 2_000_000L)
        framer.writeVp8SrtpHeader(buf, offset = 0, isFirstPacketOfFrame = true, isLastPacketOfFrame = true)

        val revertedByte = buf.get(28)
        assertEquals(0x31.toByte(), revertedByte, "Subsequent frame must revert to inter-frame")
    }
}
