package com.whitertc.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.protocol.WebRtcMediaFramer
import com.whitertc.core.protocol.*

class WebRtcMediaFramerTest {

    @Test
    fun testFrameAndDeframeVideoProfileWithChannelData() {
        val framer = WebRtcMediaFramer(stunChannelNumber = 0x4001.toShort())
        val buffer = BufferView.allocate(1500)
        val payloadOffset = 64
        val payload = ByteArray(600) { (it % 250).toByte() }

        for (i in payload.indices) {
            buffer.put(payloadOffset + i, payload[i])
        }

        val framed = framer.framePacket(
            buffer = buffer,
            payloadOffset = payloadOffset,
            payloadLen = payload.size,
            isEndOfFrame = true,
            includeChannelData = true
        )

        // Starts with ChannelData 0x4001
        assertTrue((framed.get(0).toInt() and 0xC0) == 0x40)
        assertEquals(0x4001.toShort(), framed.getShort(0))

        val deframed = framer.deframePacket(framed)
        assertNotNull(deframed)
        assertTrue(deframed.hasChannelData)
        assertEquals(0x4001.toShort(), deframed.channelNumber)
        assertFalse(deframed.isAudio)

        val recoveredBytes = ByteArray(deframed.payloadView.capacity())
        for (i in 0 until deframed.payloadView.capacity()) {
            recoveredBytes[i] = deframed.payloadView.get(i)
        }
        assertEquals(payload.toList(), recoveredBytes.toList())
    }

    @Test
    fun testFrameAndDeframeVideoProfileRawRtpPeerRelay() {
        val framer = WebRtcMediaFramer(stunChannelNumber = 0x4001.toShort())
        val buffer = BufferView.allocate(1500)
        val payloadOffset = 64
        val payload = ByteArray(600) { ((it + 7) % 250).toByte() }

        for (i in payload.indices) {
            buffer.put(payloadOffset + i, payload[i])
        }

        // Server framing: includeChannelData = false
        val framed = framer.framePacket(
            buffer = buffer,
            payloadOffset = payloadOffset,
            payloadLen = payload.size,
            isEndOfFrame = true,
            includeChannelData = false
        )

        // Starts directly with RTP V=2 (0x80)
        assertEquals(0x80.toByte(), framed.get(0))

        // Server deframing: correctly identifies raw RTP
        val deframed = framer.deframePacket(framed)
        assertNotNull(deframed)
        assertFalse(deframed.hasChannelData)
        assertEquals(0x4001.toShort(), deframed.channelNumber)
        assertFalse(deframed.isAudio)

        val recoveredBytes = ByteArray(deframed.payloadView.capacity())
        for (i in 0 until deframed.payloadView.capacity()) {
            recoveredBytes[i] = deframed.payloadView.get(i)
        }
        assertEquals(payload.toList(), recoveredBytes.toList())
    }

    @Test
    fun testAudioProfileSmallPayload() {
        val framer = WebRtcMediaFramer(stunChannelNumber = 0x4001.toShort())
        val buffer = BufferView.allocate(1500)
        val payloadOffset = 64
        val audioPayload = ByteArray(80) { (it * 3).toByte() }

        for (i in audioPayload.indices) {
            buffer.put(payloadOffset + i, audioPayload[i])
        }

        // With ChannelData
        val framedWithCd = framer.framePacket(
            buffer = buffer,
            payloadOffset = payloadOffset,
            payloadLen = audioPayload.size,
            includeChannelData = true
        )
        val deframedWithCd = framer.deframePacket(framedWithCd)
        assertNotNull(deframedWithCd)
        assertTrue(deframedWithCd.isAudio)
        assertTrue(deframedWithCd.hasChannelData)
        val recoveredAudio1 = ByteArray(deframedWithCd.payloadView.capacity())
        for (i in 0 until deframedWithCd.payloadView.capacity()) {
            recoveredAudio1[i] = deframedWithCd.payloadView.get(i)
        }
        assertEquals(audioPayload.toList(), recoveredAudio1.toList())

        // Without ChannelData
        for (i in audioPayload.indices) {
            buffer.put(payloadOffset + i, audioPayload[i])
        }

        val framedRaw = framer.framePacket(
            buffer = buffer,
            payloadOffset = payloadOffset,
            payloadLen = audioPayload.size,
            includeChannelData = false
        )
        val deframedRaw = framer.deframePacket(framedRaw)
        assertNotNull(deframedRaw)
        assertTrue(deframedRaw.isAudio)
        assertFalse(deframedRaw.hasChannelData)
        val recoveredAudio2 = ByteArray(deframedRaw.payloadView.capacity())
        for (i in 0 until deframedRaw.payloadView.capacity()) {
            recoveredAudio2[i] = deframedRaw.payloadView.get(i)
        }
        assertEquals(audioPayload.toList(), recoveredAudio2.toList())
    }
}
