package com.whitertc.core.reliability

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.protocol.MediaTrackProfile

class TrackAwareSchedulingTest {

    private fun createDummyIpv4Packet(srcPort: Int, dstPort: Int, payloadSize: Int, isUdp: Boolean = false): BufferView {
        val totalSize = 20 + 8 + payloadSize
        val buf = BufferView.allocate(totalSize)
        // IPv4 Header
        buf.put(0, 0x45.toByte()) // Version 4, IHL 5
        buf.putShort(2, totalSize.toShort()) // Total Length
        buf.put(9, (if (isUdp) 17 else 6).toByte()) // Protocol: UDP (17) or TCP (6)
        buf.putInt(12, 0x0A080002) // Src IP: 10.8.0.2
        buf.putInt(16, 0x08080808) // Dst IP: 8.8.8.8
        // Ports
        buf.putShort(20, srcPort.toShort())
        buf.putShort(22, dstPort.toShort())
        return buf
    }

    @Test
    fun testSmallInteractivePacketsSteerToAudioPaths() {
        // In an 8-channel scheduler:
        // Paths 0, 1 -> OPUS_AUDIO (isVideoVp8 = false)
        // Paths 2..7 -> VP8_SIMULCAST_* (isVideoVp8 = true)
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 8)
        scheduler.setDirectWebRtcMode(true)

        // Test small DNS UDP packet (60 bytes payload, 88 bytes total)
        val dnsPacket = createDummyIpv4Packet(srcPort = 53535, dstPort = 53, payloadSize = 60, isUdp = true)
        val decisionDns = scheduler.schedulePacket(dnsPacket, offset = 0, pktLenBytes = 88)
        val isAudioDns = !MediaTrackProfile.forPortIndex(decisionDns.pathId).isVideoVp8
        assertTrue(isAudioDns, "Small DNS query should be scheduled on an audio path (0 or 1), got pathId ${decisionDns.pathId}")
        assertTrue(decisionDns.pathId in 0..1)

        // Test small TCP ACK packet (0 bytes payload, 52 bytes total)
        val ackPacket = createDummyIpv4Packet(srcPort = 44444, dstPort = 443, payloadSize = 24, isUdp = false)
        val decisionAck = scheduler.schedulePacket(ackPacket, offset = 0, pktLenBytes = 52)
        val isAudioAck = !MediaTrackProfile.forPortIndex(decisionAck.pathId).isVideoVp8
        assertTrue(isAudioAck, "TCP ACK should be scheduled on an audio path (0 or 1), got pathId ${decisionAck.pathId}")
        assertTrue(decisionAck.pathId in 0..1)
    }

    @Test
    fun testBulkPacketsSteerToVideoPaths() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 8)
        scheduler.setDirectWebRtcMode(true)

        // Bulk 1320-byte packet (e.g. file download or video streaming)
        val bulkPacket = createDummyIpv4Packet(srcPort = 45000, dstPort = 443, payloadSize = 1292, isUdp = false)
        val decision = scheduler.schedulePacket(bulkPacket, offset = 0, pktLenBytes = 1320)
        val isVideo = MediaTrackProfile.forPortIndex(decision.pathId).isVideoVp8
        assertTrue(isVideo, "Bulk packet should be scheduled on a video simulcast path (2..7), got pathId ${decision.pathId}")
        assertTrue(decision.pathId in 2..7)
    }


    @Test
    fun testWaterfallSpilloverWhenPreferredPoolExhausted() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 8)
        scheduler.setDirectWebRtcMode(true)

        // Deplete audio channels 0 and 1 by artificially pumping small packets
        val packet = createDummyIpv4Packet(srcPort = 12345, dstPort = 53, payloadSize = 180, isUdp = true)
        val smallPktLen = 208

        // Paths 0 and 1 have 64 KB token budget each (128 KB total in direct mode).
        // Pumping up to 1500 packets (~312 KB) will exhaust audio channels
        // and force waterfall spillover to video channels.
        var spilledToVideo = false
        for (i in 0 until 1500) {
            val decision = scheduler.schedulePacket(packet, offset = 0, pktLenBytes = smallPktLen)
            if (decision.pathId in 2..7) {
                spilledToVideo = true
                break
            }
        }

        assertTrue(spilledToVideo, "When audio paths are depleted of tokens, small packets must safely waterfall to video paths")
    }

    @Test
    fun testAudioCadenceSpillsRapidInteractivePacketsToVideo() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 8)
        scheduler.setDirectWebRtcMode(true)

        val packet = createDummyIpv4Packet(srcPort = 44444, dstPort = 443, payloadSize = 24, isUdp = false)
        val t0 = 1_000_000_000L

        // Packet 1 at t0 -> Audio path 0
        val d1 = scheduler.schedulePacket(packet, offset = 0, pktLenBytes = 52, nowNs = t0)
        assertEquals(0, d1.pathId, "First ACK should pick audio channel 0")

        // Packet 2 at t0 + 1ms -> Audio path 1
        val d2 = scheduler.schedulePacket(packet, offset = 0, pktLenBytes = 52, nowNs = t0 + 1_000_000L)
        assertEquals(1, d2.pathId, "Second ACK should pick audio channel 1")

        // Packet 3 at t0 + 2ms -> Both audio channels 0 and 1 are within the 18ms cadence window!
        // Must spill to video channel (2..7) with 0ms added latency!
        val d3 = scheduler.schedulePacket(packet, offset = 0, pktLenBytes = 52, nowNs = t0 + 2_000_000L)
        assertTrue(d3.pathId in 2..7, "Third rapid ACK within 18ms cadence must spill to video channel (2..7), got ${d3.pathId}")

        // Packet 4 at t0 + 20ms -> Audio path 0 has passed the 18ms cadence threshold (20ms > 18ms)
        val d4 = scheduler.schedulePacket(packet, offset = 0, pktLenBytes = 52, nowNs = t0 + 20_000_000L)
        assertTrue(d4.pathId in 0..1, "ACK after 18ms cadence window should safely route back to audio channel, got ${d4.pathId}")
    }
}
