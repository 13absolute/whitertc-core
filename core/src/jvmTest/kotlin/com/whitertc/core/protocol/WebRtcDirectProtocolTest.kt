package com.whitertc.core.protocol

import java.net.InetSocketAddress
import java.security.MessageDigest
import java.util.zip.CRC32
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.crypto.*

class WebRtcDirectProtocolTest {

    @Test
    fun testStunIceBindingRequestAndResponse() {
        val serverUfrag = "srvUfrag"
        val clientUfrag = "clntUfrag"
        val serverIcePwd = "superSecretIcePassword12345".toByteArray(Charsets.UTF_8)
        val clientAddr = InetSocketAddress("198.51.100.42", 54321)

        val buf = BufferView.allocate(1024)

        // 1. Client creates authentic RFC 8489 ICE STUN Binding Request
        val txId = ByteArray(12) { it.toByte() }
        val reqLen = StunCodec.createIceBindingRequest(
            serverUfrag = serverUfrag,
            clientUfrag = clientUfrag,
            serverIcePwd = serverIcePwd,
            transactionId = txId,
            priority = 0x6e0000ffL,
            tieBreaker = 0x1122334455667788L,
            targetBuffer = buf
        )
        assertTrue(reqLen > 20)

        // Verify with StunCodec.decodeMessage
        val decodedReq = StunCodec.decodeMessage(buf, 0, reqLen)
        assertNotNull(decodedReq)
        assertEquals(StunCodec.BINDING_REQUEST, decodedReq.messageType)
        assertTrue(txId.contentEquals(decodedReq.transactionId))

        // Check attributes
        val usernameAttr = decodedReq.getAttribute(StunCodec.ATTR_USERNAME) as? StunCodec.StunAttribute.Text
        assertNotNull(usernameAttr)
        assertEquals("$serverUfrag:$clientUfrag", usernameAttr.text)

        val priorityAttr = decodedReq.getAttribute(StunCodec.ATTR_PRIORITY) as? StunCodec.StunAttribute.UInt32
        assertNotNull(priorityAttr)
        assertEquals(0x6e0000ffL, priorityAttr.value)

        val useCandidateAttr = decodedReq.getAttribute(StunCodec.ATTR_USE_CANDIDATE) as? StunCodec.StunAttribute.Empty
        assertNotNull(useCandidateAttr)

        val iceControllingAttr = decodedReq.getAttribute(StunCodec.ATTR_ICE_CONTROLLING) as? StunCodec.StunAttribute.UInt64
        assertNotNull(iceControllingAttr)
        assertEquals(0x1122334455667788L, iceControllingAttr.value)

        val miAttr = decodedReq.getAttribute(StunCodec.ATTR_MESSAGE_INTEGRITY) as? StunCodec.StunAttribute.MessageIntegrity
        assertNotNull(miAttr)
        assertEquals(20, miAttr.hmac.size)

        val fpAttr = decodedReq.getAttribute(StunCodec.ATTR_FINGERPRINT) as? StunCodec.StunAttribute.Fingerprint
        assertNotNull(fpAttr)

        // Verify FINGERPRINT CRC32
        val computedCrc = StunCodec.computeFingerprint(buf, 0, reqLen - 8)
        assertEquals(fpAttr.crc.toInt(), computedCrc)

        // Verify MESSAGE-INTEGRITY HMAC-SHA1
        val miOk = StunCodec.verifyMessageIntegrity(buf, serverIcePwd, 0, reqLen)
        assertTrue(miOk, "verifyMessageIntegrity must return true for authentic request")
        
        // Verify MESSAGE-INTEGRITY fails with wrong key
        val wrongKey = "wrongKey123".toByteArray(Charsets.UTF_8)
        val miFail = StunCodec.verifyMessageIntegrity(buf, wrongKey, 0, reqLen)
        assertTrue(!miFail, "verifyMessageIntegrity must fail with wrong key")

        // 2. Server creates STUN Binding Success Response
        val respBuf = BufferView.allocate(1024)
        val respLen = StunCodec.createIceBindingSuccess(
            transactionId = txId,
            clientAddress = clientAddr,
            serverIcePwd = serverIcePwd,
            targetBuffer = respBuf
        )
        assertTrue(respLen > 20)

        val decodedResp = StunCodec.decodeMessage(respBuf, 0, respLen)
        assertNotNull(decodedResp)
        assertEquals(StunCodec.BINDING_SUCCESS, decodedResp.messageType)
        assertTrue(txId.contentEquals(decodedResp.transactionId))

        val xorMapped = decodedResp.getAttribute(StunCodec.ATTR_XOR_MAPPED_ADDRESS) as? StunCodec.StunAttribute.XorSocketAddress
        assertNotNull(xorMapped)
        assertEquals(clientAddr.port, xorMapped.address.port)
        assertEquals(clientAddr.address.hostAddress, xorMapped.address.address.hostAddress)
    }

    @Test
    fun testWebRtcMimicFramerVp8AndOpus() {
        val framer = WebRtcMimicFramer(videoSsrc = 0x12345678, audioSsrc = 0x87654321.toInt())
        val buf = BufferView.allocate(2048)

        // 1. Test VP8 Header
        val vp8HdrLen = framer.writeVp8SrtpHeader(
            dst = buf,
            offset = 0,
            isFirstPacketOfFrame = true,
            isLastPacketOfFrame = true,
            isKeyFrame = false
        )
        assertEquals(31, vp8HdrLen)

        // Append 100 bytes of dummy payload + 16 bytes auth tag
        val dummyPayloadLen = 100
        val dummyTagLen = 16
        for (i in 0 until dummyPayloadLen + dummyTagLen) {
            buf.put(31 + i, (i and 0xFF).toByte())
        }

        val totalVp8Len = 31 + dummyPayloadLen + dummyTagLen
        val deframedVp8 = framer.deframePacket(buf, 0, totalVp8Len)
        assertNotNull(deframedVp8)
        assertEquals(false, deframedVp8.isAudio)
        assertEquals(0x12345678, deframedVp8.ssrc)
        assertEquals(31, deframedVp8.headerLen)
        assertEquals(dummyPayloadLen + dummyTagLen, deframedVp8.payload.capacity())

        // 2. Test Opus Header
        val bufOpus = BufferView.allocate(2048)
        val opusHdrLen = framer.writeOpusSrtpHeader(dst = bufOpus, offset = 0)
        assertEquals(25, opusHdrLen)

        for (i in 0 until dummyPayloadLen + dummyTagLen) {
            bufOpus.put(25 + i, (i and 0xFF).toByte())
        }
        val totalOpusLen = 25 + dummyPayloadLen + dummyTagLen

        val deframedOpus = framer.deframePacket(bufOpus, 0, totalOpusLen)
        assertNotNull(deframedOpus)
        assertEquals(true, deframedOpus.isAudio)
        assertEquals(0x87654321.toInt(), deframedOpus.ssrc)
        assertEquals(25, deframedOpus.headerLen)
        assertEquals(dummyPayloadLen + dummyTagLen, deframedOpus.payload.capacity())
    }

    @Test
    fun testChromiumEqualSplitSizes() {
        val framer = WebRtcMimicFramer()

        // Test single packet frame (1140B fits in 1153B maxPayload)
        val single = framer.computeEqualSplitSizes(1140, maxPayload = 1153)
        assertEquals(1, single.size)
        assertEquals(1140, single[0])

        // Test multi-packet frame (e.g. 2500 bytes)
        val multi = framer.computeEqualSplitSizes(2500, maxPayload = 1153)
        assertEquals(3, multi.size)
        assertEquals(2500, multi.sum())

        // Verify intra-frame delta <= 1 byte (Chromium equal-split property)
        val minSize = multi.min()
        val maxSize = multi.max()
        assertTrue(maxSize - minSize <= 1, "Chromium RtpPacketizerVp8 delta must be <= 1 byte, got min=$minSize, max=$maxSize")

        // Test frame size generator
        val frameSize = framer.sampleLaplacianFrameSize(targetBitrateBps = 2_000_000L, fps = 30)
        assertTrue(frameSize in 300..24_000, "Laplacian frame size out of bounds: $frameSize")
    }

    @Test
    fun testNoiseWithAadAuthentication() {
        val key = ByteArray(32) { (it * 7).toByte() }
        val sessionA = NoiseTunnelSession(sendKeyBytes = key, recvKeyBytes = key, sessionIndex = 0x0A080002)
        val sessionB = NoiseTunnelSession(sendKeyBytes = key, recvKeyBytes = key, sessionIndex = 0x0A080002)

        val buffer = BufferView.allocate(1024)
        val aadLen = 31
        val payloadLen = 200

        // Put dummy AAD (e.g. 31-byte VP8 header) at offset 0
        for (i in 0 until aadLen) {
            buffer.put(i, (i + 1).toByte())
        }

        // Put dummy IP packet at offset 64 (headroom for Noise header)
        val payloadOffset = 64
        for (i in 0 until payloadLen) {
            buffer.put(payloadOffset + i, (0xAA xor i).toByte())
        }

        // Encrypt with AAD at offset 0..31
        val cipherLen = sessionA.encryptInPlace(
            buffer = buffer,
            payloadOffset = payloadOffset,
            payloadLen = payloadLen,
            aadOffset = 0,
            aadLen = aadLen
        )
        val frameOffset = payloadOffset - NoiseTunnelSession.HEADER_SIZE

        // 1. Decrypt with valid AAD
        val plainLen = sessionB.decryptInPlace(
            buffer = buffer,
            frameOffset = frameOffset,
            frameLen = cipherLen,
            aadOffset = 0,
            aadLen = aadLen
        )
        assertEquals(payloadLen, plainLen)

        // Verify plaintext content matches original
        for (i in 0 until payloadLen) {
            assertEquals((0xAA xor i).toByte(), buffer.get(payloadOffset + i))
        }

        // 2. Encrypt another packet and tamper with AAD on wire
        val sessionA2 = NoiseTunnelSession(sendKeyBytes = key, recvKeyBytes = key, sessionIndex = 0x0A080002)
        val sessionB2 = NoiseTunnelSession(sendKeyBytes = key, recvKeyBytes = key, sessionIndex = 0x0A080002)

        val cipherLen2 = sessionA2.encryptInPlace(
            buffer = buffer,
            payloadOffset = payloadOffset,
            payloadLen = payloadLen,
            aadOffset = 0,
            aadLen = aadLen
        )

        // Tamper with 1 byte of AAD (mimicking DPI tampering)
        buffer.put(10, (buffer.get(10).toInt() xor 0xFF).toByte())

        val failLen = sessionB2.decryptInPlace(
            buffer = buffer,
            frameOffset = frameOffset,
            frameLen = cipherLen2,
            aadOffset = 0,
            aadLen = aadLen
        )
        assertEquals(NoiseTunnelSession.ERR_CIPHER, failLen)
    }

    @Test
    fun testIceConsentFreshnessOmitsUseCandidate() {
        val serverUfrag = "srvUfrag"
        val clientUfrag = "clntUfrag"
        val serverIcePwd = "superSecretIcePassword12345".toByteArray(Charsets.UTF_8)
        val buf = BufferView.allocate(1024)

        // RFC 7675 Section 4.1: Consent freshness requests MUST NOT include USE-CANDIDATE
        val reqLen = StunCodec.createIceBindingRequest(
            serverUfrag = serverUfrag,
            clientUfrag = clientUfrag,
            serverIcePwd = serverIcePwd,
            useCandidate = false,
            targetBuffer = buf
        )

        val decoded = StunCodec.decodeMessage(buf, 0, reqLen)
        assertNotNull(decoded)
        assertEquals(StunCodec.BINDING_REQUEST, decoded.messageType)

        // USE-CANDIDATE must NOT be present
        val useCandidateAttr = decoded.getAttribute(StunCodec.ATTR_USE_CANDIDATE)
        assertNull(useCandidateAttr, "RFC 7675 Section 4.1 forbids USE-CANDIDATE on consent keepalives")

        // Other required attributes must still be intact
        assertNotNull(decoded.getAttribute(StunCodec.ATTR_USERNAME))
        assertNotNull(decoded.getAttribute(StunCodec.ATTR_PRIORITY))
        assertNotNull(decoded.getAttribute(StunCodec.ATTR_ICE_CONTROLLING))
        assertNotNull(decoded.getAttribute(StunCodec.ATTR_MESSAGE_INTEGRITY))
        assertNotNull(decoded.getAttribute(StunCodec.ATTR_FINGERPRINT))
    }

    @Test
    fun testStunToDtlsHandshakeEndToEndWithAsymmetricSrtcpKeys() {
        val serverUfrag = "srvUfrag"
        val clientUfrag = "clntUfrag"
        val serverIcePwd = "superSecretIcePassword12345".toByteArray(Charsets.UTF_8)
        val clientAddr = InetSocketAddress("198.51.100.42", 54321)

        val stunBuf = BufferView.allocate(1024)

        // 1. Client creates STUN ICE Binding Request
        val txId = ByteArray(12) { (it * 3).toByte() }
        val reqLen = StunCodec.createIceBindingRequest(
            serverUfrag = serverUfrag,
            clientUfrag = clientUfrag,
            serverIcePwd = serverIcePwd,
            transactionId = txId,
            priority = 0x6e0000ffL,
            tieBreaker = 0x1122334455667788L,
            targetBuffer = stunBuf
        )

        // 2. Server validates STUN request and creates STUN Binding Success
        val decodedReq = StunCodec.decodeMessage(stunBuf, 0, reqLen)
        assertNotNull(decodedReq)
        assertEquals(StunCodec.BINDING_REQUEST, decodedReq.messageType)
        assertTrue(StunCodec.verifyMessageIntegrity(stunBuf, serverIcePwd, 0, reqLen))

        val respBytes = StunCodec.createIceBindingSuccess(
            transactionId = decodedReq.transactionId,
            clientAddress = clientAddr,
            serverIcePwd = serverIcePwd
        )

        // 3. Client receives STUN Binding Success
        val decodedResp = StunCodec.decodeMessage(BufferView.wrap(respBytes), 0, respBytes.size)
        assertNotNull(decodedResp)
        assertEquals(StunCodec.BINDING_SUCCESS, decodedResp.messageType)

        // 4. Client and Server initialize Covert-DTLS 1.2 engines post-STUN
        val clientDtls = CovertDtlsEngine(isClient = true, portIndex = 1)
        val serverDtls = CovertDtlsEngine(isClient = false, portIndex = 1)

        serverDtls.onStunBindingValidated()
        val flight1 = clientDtls.onStunBindingValidated()
        assertNotNull(flight1)
        assertEquals(PortHandshakeState.DTLS_HANDSHAKING, clientDtls.state.get())
        assertEquals(PortHandshakeState.DTLS_HANDSHAKING, serverDtls.state.get())

        // Flight 1 -> Server produces Flight 2
        val flight2 = serverDtls.processInboundDtlsPacket(flight1, 0, flight1.size)
        assertNotNull(flight2)

        // Flight 2 -> Client produces Flight 3
        val flight3 = clientDtls.processInboundDtlsPacket(flight2, 0, flight2.size)
        assertNotNull(flight3)

        // Flight 3 -> Server produces Flight 4 and enters SRTP_ACTIVE
        val flight4 = serverDtls.processInboundDtlsPacket(flight3, 0, flight3.size)
        assertNotNull(flight4)
        assertEquals(PortHandshakeState.SRTP_ACTIVE, serverDtls.state.get())

        // Flight 4 -> Client enters SRTP_ACTIVE
        val clientResp = clientDtls.processInboundDtlsPacket(flight4, 0, flight4.size)
        assertNull(clientResp)
        assertEquals(PortHandshakeState.SRTP_ACTIVE, clientDtls.state.get())

        // 5. Verify RFC 5705 DTLS-SRTP key material matching
        val clientKeys = clientDtls.exportedKeys
        val serverKeys = serverDtls.exportedKeys
        assertNotNull(clientKeys)
        assertNotNull(serverKeys)
        assertTrue(clientKeys.clientWriteKey.contentEquals(serverKeys.clientWriteKey))
        assertTrue(clientKeys.serverWriteKey.contentEquals(serverKeys.serverWriteKey))
        assertTrue(clientKeys.clientWriteSalt.contentEquals(serverKeys.clientWriteSalt))
        assertTrue(clientKeys.serverWriteSalt.contentEquals(serverKeys.serverWriteSalt))

        // 6. Asymmetric SRTCP feedback initialization:
        // Client encrypts with clientWriteKey, decrypts with serverWriteKey
        val clientRtcp = RtcpFeedbackEngine(
            localSsrc = 0x11112222,
            remoteSsrc = 0x33334444,
            rtpClockRateHz = 90_000,
            srtpKey = clientKeys.clientWriteKey,
            srtpSalt = clientKeys.clientWriteSalt,
            cname = "wp-client-test",
            inboundSrtpKey = clientKeys.serverWriteKey,
            inboundSrtpSalt = clientKeys.serverWriteSalt
        )

        // Server encrypts with serverWriteKey, decrypts with clientWriteKey
        val serverRtcp = RtcpFeedbackEngine(
            localSsrc = 0x33334444,
            remoteSsrc = 0x11112222,
            rtpClockRateHz = 90_000,
            srtpKey = serverKeys.serverWriteKey,
            srtpSalt = serverKeys.serverWriteSalt,
            cname = "wp-server-test",
            inboundSrtpKey = serverKeys.clientWriteKey,
            inboundSrtpSalt = serverKeys.clientWriteSalt
        )

        // Simulate client sending 5 RTP packets
        val nowNanos = System.nanoTime()
        for (i in 1..5) {
            clientRtcp.onRtpPacketSent(1000)
            serverRtcp.onRtpPacketReceived(
                senderSsrc = 0x11112222,
                rtpSeq = i,
                rtpTimestamp = 100_000L + i * 3000L,
                twccSeq = i,
                arrivalNanos = nowNanos + i * 33_000_000L
            )
        }

        // Server generates Compound SRTCP (encrypted with serverWriteKey)
        val serverSrtcp = serverRtcp.buildCompoundSrtcpPacket(
            nowWallMs = System.currentTimeMillis(),
            nowMonoNanos = System.nanoTime(),
            currentRtpTimestamp = 500_000L
        )
        assertNotNull(serverSrtcp)

        // Client decrypts Server's Compound SRTCP (decrypting with serverWriteKey via inboundSrtpKey)
        val clientProcessed = clientRtcp.processInboundSrtcpPacket(
            buf = serverSrtcp,
            offset = 0,
            length = serverSrtcp.size,
            arrivalNanos = System.nanoTime()
        )
        assertTrue(clientProcessed, "Client must decrypt and process Server's SRTCP successfully")

        // Client generates Compound SRTCP (encrypted with clientWriteKey)
        val clientSrtcp = clientRtcp.buildCompoundSrtcpPacket(
            nowWallMs = System.currentTimeMillis(),
            nowMonoNanos = System.nanoTime(),
            currentRtpTimestamp = 600_000L
        )
        assertNotNull(clientSrtcp)

        // Server decrypts Client's Compound SRTCP (decrypting with clientWriteKey via inboundSrtpKey)
        val serverProcessed = serverRtcp.processInboundSrtcpPacket(
            buf = clientSrtcp,
            offset = 0,
            length = clientSrtcp.size,
            arrivalNanos = System.nanoTime()
        )
        assertTrue(serverProcessed, "Server must decrypt and process Client's SRTCP successfully")
    }
}

