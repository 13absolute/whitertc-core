package com.whitertc.core.protocol

import java.net.Inet6Address
import java.net.InetSocketAddress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.crypto.*
import com.whitertc.core.reliability.*

class TurnMuxProtocolTest {

    @Test
    fun testTelemetryCodecRoundtrip() {
        val reports = listOf(
            PathTelemetryReport(pathId = 0, sampleOwdUs = 12500L, deliveredBps = 240000.0, lostPkts = 0, totalPkts = 150),
            PathTelemetryReport(pathId = 1, sampleOwdUs = 18200L, deliveredBps = 180000.0, lostPkts = 3, totalPkts = 120),
            PathTelemetryReport(pathId = 7, sampleOwdUs = 35000L, deliveredBps = 95000.0, lostPkts = 12, totalPkts = 80)
        )

        val buf = BufferView.allocate(256)
        val written = TurnMuxTelemetryCodec.encode(buf, offset = 10, reports = reports)
        assertEquals(1 + 3 * TurnMuxTelemetryCodec.REPORT_RECORD_SIZE, written)

        val decoded = TurnMuxTelemetryCodec.decode(buf, offset = 10, length = written)
        assertEquals(3, decoded.size)

        assertEquals(0, decoded[0].pathId)
        assertEquals(12500L, decoded[0].sampleOwdUs)
        assertEquals(240000.0, decoded[0].deliveredBps)
        assertEquals(0, decoded[0].lostPkts)
        assertEquals(150, decoded[0].totalPkts)

        assertEquals(1, decoded[1].pathId)
        assertEquals(3, decoded[1].lostPkts)

        assertEquals(7, decoded[2].pathId)
        assertEquals(12, decoded[2].lostPkts)
        assertEquals(80, decoded[2].totalPkts)
    }

    @Test
    fun testSubpathTrackerLossAndOwd() {
        val tracker = TurnMuxSubpathTracker(maxPaths = 8)
        val t0 = TurnMuxFrame.nowTimestamp100us()

        // Receive packets 1, 2, 3 on path 0
        tracker.onPacketReceived(pathId = 0, pathSeqNum = 1L, timestamp100us = t0, bytes = 1200)
        tracker.onPacketReceived(pathId = 0, pathSeqNum = 2L, timestamp100us = t0, bytes = 1200)
        tracker.onPacketReceived(pathId = 0, pathSeqNum = 3L, timestamp100us = t0, bytes = 1200)

        // Receive packet 1, then skip 2, 3 and receive 4 on path 1 (2 lost)
        tracker.onPacketReceived(pathId = 1, pathSeqNum = 1L, timestamp100us = t0, bytes = 1200)
        tracker.onPacketReceived(pathId = 1, pathSeqNum = 4L, timestamp100us = t0, bytes = 1200)

        val reports = tracker.generateFeedbackReports()
        assertEquals(2, reports.size)

        val r0 = reports.first { it.pathId == 0 }
        assertEquals(0, r0.lostPkts)
        assertEquals(3, r0.totalPkts)

        val r1 = reports.first { it.pathId == 1 }
        assertEquals(2, r1.lostPkts)
        assertEquals(2, r1.totalPkts)
    }

    @Test
    fun testNoiseWithTurnMuxFrameInPlaceRoundtrip() {
        val secret = ByteArray(32) { it.toByte() }
        val senderSession = NoiseTunnelSession.createClient(secret, sessionIndex = 1)
        val receiverSession = NoiseTunnelSession.createServer(secret, sessionIndex = 1)

        val bufferHeadroom = 48
        val payloadLen = 100
        val buf = BufferView.allocate(512)

        // Write dummy payload at bufferHeadroom + TurnMuxFrame.HEADER_SIZE
        val ipOffset = bufferHeadroom + TurnMuxFrame.HEADER_SIZE
        for (i in 0 until payloadLen) {
            buf.put(ipOffset + i, (i and 0xFF).toByte())
        }

        // Write TurnMuxFrame header at bufferHeadroom
        val ts = TurnMuxFrame.nowTimestamp100us()
        TurnMuxFrame.writeHeader(
            buffer = buf,
            offset = bufferHeadroom,
            frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
            pathId = 2,
            timestamp100us = ts,
            pathSeqNum = 777L,
            streamOrFlowId = 0xABCD,
            flagsOrReserved = 0,
            seqOrOffset = 0L
        )

        // Encrypt in place (TurnMuxFrame + IP payload)
        val totalPlainLen = TurnMuxFrame.HEADER_SIZE + payloadLen
        val cipherLen = senderSession.encryptInPlace(
            buffer = buf,
            payloadOffset = bufferHeadroom,
            payloadLen = totalPlainLen
        )

        val cipherOffset = bufferHeadroom - NoiseTunnelSession.HEADER_SIZE

        // Decrypt in place on receiver
        val decryptedPlainLen = receiverSession.decryptInPlace(
            buffer = buf,
            frameOffset = cipherOffset,
            frameLen = cipherLen
        )
        assertEquals(totalPlainLen, decryptedPlainLen)

        // Parse TurnMuxFrame header from decrypted buffer
        val plainOffset = cipherOffset + NoiseTunnelSession.HEADER_SIZE
        val header = TurnMuxFrame.readHeader(buf, plainOffset)
        assertEquals(TurnMuxFrame.TYPE_L3_DATAGRAM, header.frameType)
        assertEquals(2, header.pathId)
        assertEquals(777L, header.pathSeqNum)
        assertEquals(0xABCD, header.streamOrFlowId)
        assertEquals(0L, header.seqOrOffset)

        // Verify IP payload matches
        for (i in 0 until payloadLen) {
            assertEquals((i and 0xFF).toByte(), buf.get(plainOffset + TurnMuxFrame.HEADER_SIZE + i))
        }
    }

    @Test
    fun testPerFlowSequencerUnsequencedBypass() {
        val sequencer = PerFlowSequencer()
        val delivered = mutableListOf<Byte>()

        val pkt = BufferView.wrap(byteArrayOf(1, 2, 3))
        sequencer.onPacketReceived(flowId = 123, flowSeq = 0L, packet = pkt) {
            delivered.add(it.get(0))
        }

        assertEquals(1, delivered.size)
        assertEquals(1.toByte(), delivered[0])
    }

    @Test
    fun testPerFlowSequencerOutOfOrderReassemblyAndBufferIsolation() {
        val sequencer = PerFlowSequencer(passthrough = false)
        val delivered = mutableListOf<Int>()

        // Shared ephemeral buffer simulating network read buffer
        val ephemeralBuf = BufferView.allocate(10)

        // Packet 2 arrives FIRST (out-of-order, flowSeq = 2)
        ephemeralBuf.put(0, 0x02.toByte())
        ephemeralBuf.put(1, 0x22.toByte())
        val pkt2 = ephemeralBuf.slice(0, 2)

        sequencer.onPacketReceived(flowId = 42, flowSeq = 2L, packet = pkt2) {
            delivered.add(it.get(0).toInt())
        }
        // Packet 2 should be buffered waiting for Packet 1
        assertEquals(0, delivered.size)

        // Ephemeral buffer is clobbered by subsequent network read!
        ephemeralBuf.put(0, 0xFF.toByte())
        ephemeralBuf.put(1, 0xFF.toByte())

        // Packet 1 arrives SECOND (flowSeq = 1)
        val pkt1 = BufferView.wrap(byteArrayOf(0x01, 0x11))
        sequencer.onPacketReceived(flowId = 42, flowSeq = 1L, packet = pkt1) {
            delivered.add(it.get(0).toInt())
        }

        // Both Packet 1 and Packet 2 should be delivered in order!
        // AND Packet 2 must retain its original 0x02 byte, not the overwritten 0xFF!
        assertEquals(2, delivered.size)
        assertEquals(1, delivered[0])
        assertEquals(2, delivered[1])
    }

    @Test
    fun testStunCreateDataIndication() {
        val targetBuf = BufferView.allocate(512)
        val peerAddr = InetSocketAddress("198.51.100.42", 50004)
        val payload = "turn-data-indication-test-payload".toByteArray(Charsets.UTF_8)
        val txId = ByteArray(12) { (it + 1).toByte() }

        val len = StunCodec.createDataIndication(
            peerAddress = peerAddr,
            data = payload,
            transactionId = txId,
            targetBuffer = targetBuf
        )
        assertTrue(len > 20)

        val decoded = StunCodec.decodeMessage(targetBuf, 0, len)
        assertNotNull(decoded)
        assertEquals(StunCodec.DATA_INDICATION, decoded.messageType)

        val peerAttr = decoded.getAttribute(StunCodec.ATTR_XOR_PEER_ADDRESS) as? StunCodec.StunAttribute.XorSocketAddress
        assertNotNull(peerAttr)
        assertEquals(peerAddr.port, peerAttr.address.port)
        assertEquals(peerAddr.address.hostAddress, peerAttr.address.address.hostAddress)

        val dataAttr = decoded.getAttribute(StunCodec.ATTR_DATA) as? StunCodec.StunAttribute.Data
        assertNotNull(dataAttr)
        assertTrue(payload.contentEquals(dataAttr.data))
    }

    @Test
    fun testStunIpv6XorAddressRoundtrip() {
        val targetBuf = BufferView.allocate(512)
        val ipv6Addr = Inet6Address.getByName("2001:db8:85a3::8a2e:370:7334")
        val socketAddr = InetSocketAddress(ipv6Addr, 44321)
        val txId = ByteArray(12) { 0x77.toByte() }

        val attrs = listOf(
            StunCodec.StunAttribute.XorSocketAddress(StunCodec.ATTR_XOR_MAPPED_ADDRESS, socketAddr)
        )
        val encodedLen = StunCodec.encodeMessage(
            messageType = StunCodec.BINDING_SUCCESS,
            transactionId = txId,
            attributes = attrs,
            targetBuffer = targetBuf
        )
        assertTrue(encodedLen >= 44) // 20B STUN header + 4B attr header + 20B IPv6 XOR address

        val decoded = StunCodec.decodeMessage(targetBuf, 0, encodedLen)
        assertNotNull(decoded)

        val xorAttr = decoded.getAttribute(StunCodec.ATTR_XOR_MAPPED_ADDRESS) as? StunCodec.StunAttribute.XorSocketAddress
        assertNotNull(xorAttr)
        assertEquals(socketAddr.port, xorAttr.address.port)
        assertEquals(socketAddr.address.hostAddress, xorAttr.address.address.hostAddress)
    }

    @Test
    fun testMediaTrackProfileForPortIndex() {
        assertEquals(MediaTrackProfile.OPUS_AUDIO, MediaTrackProfile.forPortIndex(0))
        assertEquals(MediaTrackProfile.OPUS_AUDIO, MediaTrackProfile.forPortIndex(1))
        assertEquals(MediaTrackProfile.VP8_SIMULCAST_LOW, MediaTrackProfile.forPortIndex(2))
        assertEquals(MediaTrackProfile.VP8_SIMULCAST_MID, MediaTrackProfile.forPortIndex(3))
        assertEquals(MediaTrackProfile.VP8_SIMULCAST_HIGH, MediaTrackProfile.forPortIndex(4))
        assertEquals(MediaTrackProfile.VP8_SCREEN_60FPS, MediaTrackProfile.forPortIndex(5))
        assertEquals(MediaTrackProfile.VP8_SIMULCAST_MID, MediaTrackProfile.forPortIndex(6))
        assertEquals(MediaTrackProfile.VP8_SCREEN_60FPS, MediaTrackProfile.forPortIndex(7))
        assertEquals(MediaTrackProfile.VP8_SIMULCAST_MID, MediaTrackProfile.forPortIndex(8))
        assertEquals(MediaTrackProfile.VP8_SIMULCAST_HIGH, MediaTrackProfile.forPortIndex(9))
        assertEquals(MediaTrackProfile.VP8_SCREEN_60FPS, MediaTrackProfile.forPortIndex(10))
        assertEquals(MediaTrackProfile.VP8_SIMULCAST_MID, MediaTrackProfile.forPortIndex(11))
    }

    @Test
    fun testWebRtcMimicFramerBufferViewUnframing() {
        val key = ByteArray(32) { (it + 5).toByte() }
        val framer = WebRtcMimicFramer(
            portIndex = 2,
            profile = MediaTrackProfile.VP8_SIMULCAST_LOW,
            noiseAeadKey = key
        )

        val testL3 = "vpn-l3-frame-content-data".toByteArray(Charsets.UTF_8)
        val srtpPackets = framer.frameAndSplitBalancedVideoBatch(listOf(testL3))
        assertEquals(1, srtpPackets.size)

        // Test unframeSrtpPacket(BufferView)
        val bufferView = BufferView.wrap(srtpPackets[0])
        val chunk = framer.unframeSrtpPacket(bufferView)
        assertNotNull(chunk)
        assertEquals(0, chunk.chunkIndex)
        assertEquals(1, chunk.totalChunks)
        assertTrue(chunk.slicePayload.isNotEmpty())
    }

    @Test
    fun testTurnMuxFrameInBandTransportTierSignaling() {
        for (tier in TransportTier.entries) {
            val flags = TurnMuxFrame.encodeFlags(tier = tier, flags = 0x55)
            val extractedTier = TurnMuxFrame.extractTier(flags)
            assertEquals(tier, extractedTier)

            val buf = BufferView.allocate(32)
            TurnMuxFrame.writeHeader(
                buffer = buf,
                offset = 0,
                frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                pathId = 3,
                timestamp100us = 1234.toShort(),
                pathSeqNum = 999L,
                streamOrFlowId = 42,
                flagsOrReserved = flags,
                seqOrOffset = 100L
            )

            val header = TurnMuxFrame.readHeader(buf, 0)
            assertEquals(tier, header.transportTier)
            assertEquals(3, header.pathId)
            assertEquals(999L, header.pathSeqNum)
            assertEquals(42, header.streamOrFlowId)
        }
    }
}
