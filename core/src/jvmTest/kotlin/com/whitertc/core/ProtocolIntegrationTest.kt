package com.whitertc.core

import java.net.InetSocketAddress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.crypto.*
import com.whitertc.core.protocol.*
import com.whitertc.core.reliability.*

class ProtocolIntegrationTest {

    @Test
    fun testStunEncodeDecode() {
        val txId = ByteArray(12) { it.toByte() }
        val addr = InetSocketAddress("192.168.1.100", 3478)

        val attrs = listOf(
            StunCodec.StunAttribute.Text(StunCodec.ATTR_USERNAME, "test_user"),
            StunCodec.StunAttribute.Lifetime(600),
            StunCodec.StunAttribute.ChannelNumber(0x4001.toShort()),
            StunCodec.StunAttribute.XorSocketAddress(StunCodec.ATTR_XOR_PEER_ADDRESS, addr)
        )

        val buf = BufferView.allocate(1024)
        val written = StunCodec.encodeMessage(
            messageType = StunCodec.ALLOCATE_REQUEST,
            transactionId = txId,
            attributes = attrs,
            targetBuffer = buf,
            integrityKey = "secret_key".encodeToByteArray()
        )
        assertTrue(written > 20)

        assertTrue(StunCodec.isStunMessage(buf, 0))

        val decoded = StunCodec.decodeMessage(buf, 0, written)
        assertNotNull(decoded)
        assertEquals(StunCodec.ALLOCATE_REQUEST, decoded.messageType)
        assertTrue(decoded.transactionId.contentEquals(txId))

        val userAttr = decoded.getAttribute(StunCodec.ATTR_USERNAME) as? StunCodec.StunAttribute.Text
        assertEquals("test_user", userAttr?.text)

        val chAttr = decoded.getAttribute(StunCodec.ATTR_CHANNEL_NUMBER) as? StunCodec.StunAttribute.ChannelNumber
        assertEquals(0x4001.toShort(), chAttr?.channel)

        val xorAttr = decoded.getAttribute(StunCodec.ATTR_XOR_PEER_ADDRESS) as? StunCodec.StunAttribute.XorSocketAddress
        assertEquals(addr.port, xorAttr?.address?.port)
        assertEquals(addr.address.hostAddress, xorAttr?.address?.address?.hostAddress)
    }

    @Test
    fun testWebRtcFramerAudioAndVideo() {
        val framer = WebRtcMediaFramer(stunChannelNumber = 0x4001.toShort())

        // 1. Audio profile (small packet: 60 bytes)
        val audioPayload = ByteArray(60) { (it * 3).toByte() }
        val audioBuf = BufferView.allocate(1024)
        for (i in audioPayload.indices) {
            audioBuf.put(64 + i, audioPayload[i])
        }

        val framedAudio = framer.framePacket(audioBuf, payloadOffset = 64, payloadLen = audioPayload.size)
        val deframedAudio = framer.deframePacket(framedAudio)
        assertNotNull(deframedAudio)
        assertTrue(deframedAudio.isAudio)
        assertEquals(0x4001.toShort(), deframedAudio.channelNumber)
        val recoveredAudio = ByteArray(deframedAudio.payloadView.capacity())
        for (i in 0 until deframedAudio.payloadView.capacity()) {
            recoveredAudio[i] = deframedAudio.payloadView.get(i)
        }
        assertTrue(audioPayload.contentEquals(recoveredAudio))

        // 2. Video profile (large packet: 800 bytes)
        val videoPayload = ByteArray(800) { (it * 7).toByte() }
        val videoBuf = BufferView.allocate(2048)
        for (i in videoPayload.indices) {
            videoBuf.put(64 + i, videoPayload[i])
        }

        val framedVideo = framer.framePacket(videoBuf, payloadOffset = 64, payloadLen = videoPayload.size)
        val deframedVideo = framer.deframePacket(framedVideo)
        assertNotNull(deframedVideo)
        assertTrue(!deframedVideo.isAudio)
        val recoveredVideo = ByteArray(deframedVideo.payloadView.capacity())
        for (i in 0 until deframedVideo.payloadView.capacity()) {
            recoveredVideo[i] = deframedVideo.payloadView.get(i)
        }
        assertTrue(videoPayload.contentEquals(recoveredVideo))
    }

    @Test
    fun testFastBufferXor() {
        val a = BufferView.wrap(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10))
        val b = BufferView.wrap(byteArrayOf(10, 20, 30, 40, 50, 60, 70, 80, 90, 100))
        val dest = BufferView.allocate(10)

        // dest = a
        for (i in 0 until 10) {
            dest.put(i, a.get(i))
        }

        // dest = a xor b
        FastBufferXor.xorBuffers(dest, 0, b, 0, 10)

        // dest = (a xor b) xor b == a
        FastBufferXor.xorBuffers(dest, 0, b, 0, 10)

        for (i in 0 until 10) {
            assertEquals(a.get(i), dest.get(i))
        }
    }

    @Test
    fun testPerFlowSequencer() {
        val sequencer = PerFlowSequencer(passthrough = false)
        val delivered = mutableListOf<Long>()

        fun deliver(buf: BufferView) {
            delivered.add(buf.getLong(0))
        }

        fun makePacket(seq: Long): BufferView {
            return BufferView.allocate(8).apply {
                putLong(0, seq)
            }
        }

        val flowId = 12345

        // Receive out of order: 1, 3, 2, 4
        sequencer.onPacketReceived(flowId, 1L, makePacket(1L), deliverToTun = ::deliver)
        assertEquals(listOf(1L), delivered)

        sequencer.onPacketReceived(flowId, 3L, makePacket(3L), deliverToTun = ::deliver)
        // 3 is buffered, waiting for 2
        assertEquals(listOf(1L), delivered)

        sequencer.onPacketReceived(flowId, 2L, makePacket(2L), deliverToTun = ::deliver)
        // 2 arrives -> both 2 and 3 are delivered in order!
        assertEquals(listOf(1L, 2L, 3L), delivered)

        sequencer.onPacketReceived(flowId, 4L, makePacket(4L), deliverToTun = ::deliver)
        assertEquals(listOf(1L, 2L, 3L, 4L), delivered)
    }

    @Test
    fun testSlidingWindowFecRecovery() {
        val fec = SlidingWindowFec(horizontalStep = 3, diagonalStep = 5)
        val encoder = fec.createEncoder()
        val decoder = fec.createDecoder()

        val p1 = BufferView.wrap(byteArrayOf(0, 6, 10, 20, 30, 40))
        val p2 = BufferView.wrap(byteArrayOf(0, 6, 11, 21, 31, 41))
        val p3 = BufferView.wrap(byteArrayOf(0, 6, 12, 22, 32, 42))

        val parities1 = encoder.onDataPacket(1L, p1)
        val parities2 = encoder.onDataPacket(2L, p2)
        val parities3 = encoder.onDataPacket(3L, p3)

        // p1 and p2 arrive at decoder, p3 is DROPPED in network!
        decoder.onDataPacket(1L, p1)
        decoder.onDataPacket(2L, p2)

        // Parity from encoder step 3 arrives
        assertTrue(parities3.isNotEmpty())
        val parity = parities3.first { !it.isDiagonal }

        val recoveredList = decoder.onParityPacket(parity)
        assertEquals(1, recoveredList.size)
        val (recSeq, recBuf) = recoveredList.first()
        assertEquals(3L, recSeq)

        val recBytes = ByteArray(recBuf.capacity())
        for (i in 0 until recBuf.capacity()) {
            recBytes[i] = recBuf.get(i)
        }

        val originalBytes = ByteArray(p3.capacity())
        for (i in 0 until p3.capacity()) {
            originalBytes[i] = p3.get(i)
        }

        assertTrue(originalBytes.contentEquals(recBytes))
    }

    @Test
    fun testNoiseTunnelSessionEncryption() {
        val secret = ByteArray(32) { (it + 1).toByte() }

        // Client and Server have reciprocal keys derived via HKDF and disjoint nonce directions
        val clientSession = NoiseTunnelSession.createClient(sharedSecret = secret, sessionIndex = 1)
        val serverSession = NoiseTunnelSession.createServer(sharedSecret = secret, sessionIndex = 2)

        val plaintext = "Hello WebRTC WhiteRtc Secure Tunnel!".encodeToByteArray()
        val buffer = BufferView.allocate(512)
        for (i in plaintext.indices) {
            buffer.put(64 + i, plaintext[i])
        }

        // 1. Uplink: Encrypt on client, Decrypt on server
        val encryptedLen = clientSession.encryptInPlace(buffer, payloadOffset = 64, payloadLen = plaintext.size)
        val encryptedOffset = 64 - NoiseTunnelSession.HEADER_SIZE

        val decryptedLen = serverSession.decryptInPlace(buffer, frameOffset = encryptedOffset, frameLen = encryptedLen)
        assertEquals(plaintext.size, decryptedLen)

        val decryptedBytes = ByteArray(decryptedLen)
        val plainOffset = encryptedOffset + NoiseTunnelSession.HEADER_SIZE
        for (i in 0 until decryptedLen) {
            decryptedBytes[i] = buffer.get(plainOffset + i)
        }

        assertEquals(String(plaintext), String(decryptedBytes))

        // Test Replay attack: decrypting the exact same counter again must fail!
        val replayAttempt = serverSession.decryptInPlace(buffer, frameOffset = encryptedOffset, frameLen = encryptedLen)
        assertEquals(NoiseTunnelSession.ERR_REPLAY, replayAttempt)

        // 2. Downlink: Encrypt on server, Decrypt on client
        val serverPlaintext = "Server to Client Downlink Response".encodeToByteArray()
        for (i in serverPlaintext.indices) {
            buffer.put(64 + i, serverPlaintext[i])
        }
        val serverEncLen = serverSession.encryptInPlace(buffer, payloadOffset = 64, payloadLen = serverPlaintext.size)
        val clientDecLen = clientSession.decryptInPlace(buffer, frameOffset = encryptedOffset, frameLen = serverEncLen)
        assertEquals(serverPlaintext.size, clientDecLen)
        val serverDecBytes = ByteArray(clientDecLen)
        for (i in 0 until clientDecLen) {
            serverDecBytes[i] = buffer.get(plainOffset + i)
        }
        assertEquals(String(serverPlaintext), String(serverDecBytes))

        // 3. Cross-direction attack test:
        // A fresh server session receiving downlink packet as uplink fails authentication due to mismatched key/nonce direction
        val freshServerSession = NoiseTunnelSession.createServer(sharedSecret = secret, sessionIndex = 2)
        val crossAttempt = freshServerSession.decryptInPlace(buffer, frameOffset = encryptedOffset, frameLen = serverEncLen)
        assertEquals(NoiseTunnelSession.ERR_CIPHER, crossAttempt, "Server must reject downlink ciphertext sent as uplink")
    }

    @Test
    fun testNoiseTunnelSessionReconnectResync() {
        val secret = ByteArray(32) { (it + 1).toByte() }

        var clientSession = NoiseTunnelSession.createClient(sharedSecret = secret, sessionIndex = 1)
        val serverSession = NoiseTunnelSession.createServer(sharedSecret = secret, sessionIndex = 2)

        val plaintext = "Packet payload test".encodeToByteArray()
        val buffer = BufferView.allocate(512)

        // Client sends 50 packets to advance counter past 32
        for (i in 0 until 50) {
            for (j in plaintext.indices) {
                buffer.put(64 + j, plaintext[j])
            }
            val encLen = clientSession.encryptInPlace(buffer, 64, plaintext.size)
            val decLen = serverSession.decryptInPlace(buffer, 64 - NoiseTunnelSession.HEADER_SIZE, encLen)
            assertEquals(plaintext.size, decLen)
        }

        // Client app restarts and creates a brand-new session with counter starting at 0
        clientSession = NoiseTunnelSession.createClient(sharedSecret = secret, sessionIndex = 1)

        for (j in plaintext.indices) {
            buffer.put(64 + j, plaintext[j])
        }
        val encLen0 = clientSession.encryptInPlace(buffer, 64, plaintext.size)

        // Server receives packet 0: must resynchronize and successfully decrypt!
        val decLen0 = serverSession.decryptInPlace(buffer, 64 - NoiseTunnelSession.HEADER_SIZE, encLen0)
        assertEquals(plaintext.size, decLen0)
        assertTrue(serverSession.takeSessionResynced())

        // Next packet 1 must also decrypt normally
        for (j in plaintext.indices) {
            buffer.put(64 + j, plaintext[j])
        }
        val encLen1 = clientSession.encryptInPlace(buffer, 64, plaintext.size)
        val decLen1 = serverSession.decryptInPlace(buffer, 64 - NoiseTunnelSession.HEADER_SIZE, encLen1)
        assertEquals(plaintext.size, decLen1)
    }
}
