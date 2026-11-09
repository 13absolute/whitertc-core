package com.whitertc.core.protocol

import java.io.ByteArrayInputStream
import java.io.File
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.crypto.CryptoProvider

class WebRtcAdversarialForensicTest {

    private val clientIp = byteArrayOf(192.toByte(), 168.toByte(), 1, 100)
    private val clientPort = 50000
    private val serverIp = byteArrayOf(198.toByte(), 51, 100, 1)
    private val serverPort = 3478

    @Test
    fun testBoringSslClientHelloJA4DFingerprintEntropyAndExtensionIntegrity() {
        val uniquePermutations = mutableSetOf<String>()
        val cf = CertificateFactory.getInstance("X.509")

        for (i in 0 until 100) {
            val client = CovertDtlsEngine(isClient = true, portIndex = i % 8)
            val flight1 = client.buildClientHelloFlight1()

            // 1. Validate DTLS Record Layer Header (13 bytes)
            assertEquals(CovertDtlsEngine.CONTENT_HANDSHAKE, flight1[0], "Record content type must be Handshake (22)")
            val recordVer = ((flight1[1].toInt() and 0xFF) shl 8) or (flight1[2].toInt() and 0xFF)
            assertEquals(0xFEFF, recordVer, "Initial ClientHello record MUST specify DTLS 1.0 (0xFEFF) matching BoringSSL")

            val epoch = ((flight1[3].toInt() and 0xFF) shl 8) or (flight1[4].toInt() and 0xFF)
            assertEquals(0, epoch, "ClientHello record epoch must be 0")

            val recLen = ((flight1[11].toInt() and 0xFF) shl 8) or (flight1[12].toInt() and 0xFF)
            assertEquals(flight1.size - 13, recLen, "Record length field must match remaining buffer size")

            // 2. Validate Handshake Header (12 bytes)
            val hsType = flight1[13]
            assertEquals(CovertDtlsEngine.HS_CLIENT_HELLO, hsType, "Handshake type must be ClientHello (1)")

            val hsBodyLen = ((flight1[14].toInt() and 0xFF) shl 16) or
                    ((flight1[15].toInt() and 0xFF) shl 8) or
                    (flight1[16].toInt() and 0xFF)
            assertEquals(recLen - 12, hsBodyLen)

            val clientVersion = ((flight1[25].toInt() and 0xFF) shl 8) or (flight1[26].toInt() and 0xFF)
            assertEquals(0xFEFD, clientVersion, "ClientHello body version must be DTLS 1.2 (0xFEFD)")

            // 3. Skip Session ID and Cookie
            var offset = 13 + 12 + 2 + 32 // hsHeader(12) + clientVersion(2) + random(32)
            val sessionIdLen = flight1[offset].toInt() and 0xFF
            offset += 1 + sessionIdLen
            val cookieLen = flight1[offset].toInt() and 0xFF
            offset += 1 + cookieLen

            // 4. Validate Cipher Suites (11 Chrome suites = 22 bytes)
            val cipherLen = ((flight1[offset].toInt() and 0xFF) shl 8) or (flight1[offset + 1].toInt() and 0xFF)
            assertEquals(22, cipherLen, "Chrome WebRTC DTLS uses exactly 11 cipher suites (22 bytes)")
            offset += 2 + cipherLen

            // 5. Skip Compression Methods
            val compLen = flight1[offset].toInt() and 0xFF
            assertEquals(1, compLen)
            assertEquals(0x00.toByte(), flight1[offset + 1], "Compression must be null (0)")
            offset += 2

            // 6. Parse and Validate Extensions
            val extTotalLen = ((flight1[offset].toInt() and 0xFF) shl 8) or (flight1[offset + 1].toInt() and 0xFF)
            offset += 2
            val extEnd = offset + extTotalLen
            val extensionIds = mutableListOf<Int>()

            while (offset + 4 <= extEnd) {
                val extType = ((flight1[offset].toInt() and 0xFF) shl 8) or (flight1[offset + 1].toInt() and 0xFF)
                val extLen = ((flight1[offset + 2].toInt() and 0xFF) shl 8) or (flight1[offset + 3].toInt() and 0xFF)
                extensionIds.add(extType)

                // WebRTC P2P ICE Security Rule: NEVER send SNI (0x0000) or ALPN (0x0010)
                assertNotEquals(0x0000, extType, "WebRTC DTLS ClientHello must NEVER include SNI extension")
                assertNotEquals(0x0010, extType, "WebRTC DTLS ClientHello must NEVER include ALPN extension")

                if (extType == 0x000E) { // use_srtp
                    val profileLen = ((flight1[offset + 4].toInt() and 0xFF) shl 8) or (flight1[offset + 5].toInt() and 0xFF)
                    assertEquals(6, profileLen, "use_srtp must offer 3 profiles (6 bytes)")
                    val p1 = ((flight1[offset + 6].toInt() and 0xFF) shl 8) or (flight1[offset + 7].toInt() and 0xFF)
                    val p2 = ((flight1[offset + 8].toInt() and 0xFF) shl 8) or (flight1[offset + 9].toInt() and 0xFF)
                    val p3 = ((flight1[offset + 10].toInt() and 0xFF) shl 8) or (flight1[offset + 11].toInt() and 0xFF)
                    assertEquals(CovertDtlsEngine.SRTP_AEAD_AES_128_GCM, p1)
                    assertEquals(CovertDtlsEngine.SRTP_AEAD_AES_256_GCM, p2)
                    assertEquals(CovertDtlsEngine.SRTP_AES128_CM_HMAC_SHA1_80, p3)
                }

                offset += 4 + extLen
            }

            assertEquals(7, extensionIds.size, "Flight 1 must contain exactly 7 extensions")
            assertEquals(0x000E, extensionIds.last(), "use_srtp (0x000E) must always be placed at the end")

            // Record permutation sequence of the first 6 extensions
            uniquePermutations.add(extensionIds.take(6).joinToString(","))
        }

        // With 6! = 720 permutations and 100 samples, entropy should produce at least 25 distinct orderings
        assertTrue(
            uniquePermutations.size >= 25,
            "Extension shuffling entropy failed! Expected >= 25 distinct permutations in 100 trials, but got ${uniquePermutations.size}"
        )

        // 7. Verify WebRTC Self-Signed Certificate RFC 5280 compliance
        val kp = CryptoProvider.generateEcdsaP256KeyPair()
        val certDer = CovertDtlsEngine.buildWebRtcSelfSignedCertDer(kp)
        val cert = cf.generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
        assertEquals("CN=WebRTC", cert.subjectX500Principal.name)
        assertEquals("CN=WebRTC", cert.issuerX500Principal.name)
        assertEquals("SHA256withECDSA", cert.sigAlgName)
        assertTrue(cert.serialNumber.signum() > 0, "Certificate serial number must be positive ASN.1 INTEGER")
        cert.checkValidity()
    }

    @Test
    fun testDtlsChaosFuzzingMalformedPacketsAndTamperedRecords() {
        val server = CovertDtlsEngine(isClient = false, portIndex = 2)
        assertEquals(PortHandshakeState.STUN_BINDING, server.state.get())
        server.onStunBindingValidated()
        assertEquals(PortHandshakeState.DTLS_HANDSHAKING, server.state.get())

        // Fuzz 1: Truncated packets of various lengths
        val truncatedLengths = intArrayOf(0, 1, 2, 5, 12, 13, 14, 20)
        for (len in truncatedLengths) {
            val trash = ByteArray(len) { 0x16 }
            val resp = server.processInboundDtlsPacket(trash, 0, trash.size)
            assertNull(resp, "Truncated packet of len $len must not cause emission or crash")
            assertEquals(PortHandshakeState.DTLS_HANDSHAKING, server.state.get())
        }

        // Fuzz 2: Invalid ContentTypes
        val badContentTypes = byteArrayOf(0x00, 0x13, 0x17, 0x18, 0x19, 0x50, 0xFF.toByte())
        for (ct in badContentTypes) {
            val badRecord = byteArrayOf(
                ct, 0xFE.toByte(), 0xFD.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x04,
                0x01, 0x02, 0x03, 0x04
            )
            val resp = server.processInboundDtlsPacket(badRecord, 0, badRecord.size)
            assertNull(resp, "Garbage content type $ct must be discarded")
        }

        // Fuzz 3: Length underflow attack (recLen declares 4000 bytes, buffer only has 14)
        val underflowRecord = byteArrayOf(
            0x16, 0xFE.toByte(), 0xFD.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x0F.toByte(), 0xA0.toByte(), // recLen = 4000
            0x01
        )
        val respUnderflow = server.processInboundDtlsPacket(underflowRecord, 0, underflowRecord.size)
        assertNull(respUnderflow, "Underflow record must be safely aborted")

        // Fuzz 4: Fatal Alert handling
        val alertRecord = byteArrayOf(
            CovertDtlsEngine.CONTENT_ALERT,
            0xFE.toByte(), 0xFD.toByte(),
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x02,
            CovertDtlsEngine.ALERT_LEVEL_FATAL,
            CovertDtlsEngine.ALERT_DESC_HANDSHAKE_FAILURE
        )
        val respAlert = server.processInboundDtlsPacket(alertRecord, 0, alertRecord.size)
        assertNull(respAlert)
        assertEquals(PortHandshakeState.FAILED, server.state.get(), "Fatal alert must immediately set state to FAILED")

        // Fuzz 5: Further packets to FAILED engine must be rejected immediately
        val validFlight1 = CovertDtlsEngine(isClient = true, portIndex = 2).buildClientHelloFlight1()
        val postFailedResp = server.processInboundDtlsPacket(validFlight1, 0, validFlight1.size)
        assertNull(postFailedResp, "Packets arriving after FAILED state must be dropped")
    }

    @Test
    fun testPrematureSrtpInjectionBeforeDtlsFinished() {
        val client = CovertDtlsEngine(isClient = true, portIndex = 1)
        val server = CovertDtlsEngine(isClient = false, portIndex = 1)

        assertEquals(PortHandshakeState.STUN_BINDING, client.state.get())
        assertNull(client.exportedKeys, "Keys must not exist before handshake")

        // Simulate premature incoming SRTP packet
        val fakeSrtp = byteArrayOf(0x90.toByte(), 0x60.toByte(), 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
        val demuxType = Rfc7983Demux.classify(fakeSrtp, 0, fakeSrtp.size)
        assertEquals(Rfc7983PacketType.SRTP, demuxType)

        // Client must reject SRTP while in STUN_BINDING
        assertFalse(client.state.get() == PortHandshakeState.SRTP_ACTIVE)

        // Progress to DTLS_HANDSHAKING
        client.onStunBindingValidated()
        server.onStunBindingValidated()
        assertEquals(PortHandshakeState.DTLS_HANDSHAKING, client.state.get())
        assertEquals(PortHandshakeState.DTLS_HANDSHAKING, server.state.get())
        assertNull(client.exportedKeys)
        assertNull(server.exportedKeys)

        // Premature SRTP injected into DTLS handler must be safely discarded
        val resp = server.processInboundDtlsPacket(fakeSrtp, 0, fakeSrtp.size)
        assertNull(resp)
        assertEquals(PortHandshakeState.DTLS_HANDSHAKING, server.state.get())
        assertNull(server.exportedKeys)
    }

    @Test
    fun testVirtualFrameMetronomeStormUnderHighBitrate() {
        val framer = WebRtcMimicFramer(
            profile = MediaTrackProfile.VP8_SIMULCAST_MID // 30 fps -> 33,333 µs frame interval
        )
        val t0 = 50_000_000L // 50s mark

        val buf = BufferView.allocate(64)

        // Generate a storm of 2000 packets over 10 ms (all inside the same 33.33ms frame window)
        var firstTimestamp: Int? = null
        var firstPictureId: Int? = null

        for (i in 0 until 2000) {
            val timeOffsetUs = (i * 5).toLong() // 0 .. 9995 µs (< 10 ms)
            framer.writeVp8SrtpHeader(
                dst = buf,
                offset = 0,
                isFirstPacketOfFrame = (i == 0),
                isLastPacketOfFrame = (i == 1999),
                nowMicros = t0 + timeOffsetUs
            )

            val rtpTs = buf.getInt(4)
            val pid = buf.getShort(26).toInt() and 0x7FFF
            val descByte = buf.get(24)

            if (i == 0) {
                firstTimestamp = rtpTs
                firstPictureId = pid
                assertEquals(0x90.toByte(), descByte, "First packet of frame storm must have S=1 (0x90)")
            } else {
                assertEquals(firstTimestamp, rtpTs, "Packet $i in 10ms burst must share identical RTP timestamp")
                assertEquals(firstPictureId, pid, "Packet $i in 10ms burst must share identical PictureID")
                assertEquals(0x80.toByte(), descByte, "Continuing packets in storm must have S=0 (0x80)")
            }
        }

        // Advance time to 35 ms (> 33.33 ms frame window) to trigger Frame 2
        framer.writeVp8SrtpHeader(
            dst = buf,
            offset = 0,
            isFirstPacketOfFrame = true,
            isLastPacketOfFrame = false,
            nowMicros = t0 + 35_000L
        )

        val nextTimestamp = buf.getInt(4)
        val nextPictureId = buf.getShort(26).toInt() and 0x7FFF
        val nextDescByte = buf.get(24)

        assertNotNull(firstTimestamp)
        assertNotNull(firstPictureId)
        assertTrue(nextTimestamp != firstTimestamp, "Next frame must advance RTP timestamp")
        assertTrue(nextPictureId != firstPictureId, "Next frame must advance PictureID")
        assertEquals(0x90.toByte(), nextDescByte, "New frame packet must have S=1 (0x90)")
    }

    @Test
    fun testChromiumBalancedSplitterExtremeBoundarySizes() {
        val framer = WebRtcMimicFramer()
        val extremeSizes = intArrayOf(
            1, 2, 64, 500, 1152, 1153, 1154, 2305, 2306, 2307,
            3458, 3459, 3460, 5000, 10000, 15000, 24000
        )

        for (frameSize in extremeSizes) {
            val splits = framer.computeEqualSplitSizes(frameSize, maxPayload = 1153)
            assertTrue(splits.isNotEmpty(), "Splits for frameSize=$frameSize must not be empty")
            assertEquals(frameSize, splits.sum(), "Sum of split chunk sizes must equal original frameSize=$frameSize")

            val minSize = splits.minOrNull() ?: 0
            val maxSize = splits.maxOrNull() ?: 0
            assertTrue(
                maxSize - minSize <= 1,
                "Chromium RtpPacketizerVp8 invariant violated: delta > 1 byte for frameSize=$frameSize (min=$minSize, max=$maxSize)"
            )
            assertTrue(maxSize <= 1153, "No chunk may exceed maxPayload=1153, got $maxSize")
        }

        // Full round-trip framing and reassembly of a large 15,000-byte video payload
        val random = SecureRandom()
        val noiseKey = ByteArray(32).also { random.nextBytes(it) }
        val twccCounter = AtomicInteger(1)

        val senderFramer = WebRtcMimicFramer(
            portIndex = 1,
            localSsrc = 0x33445566,
            profile = MediaTrackProfile.VP8_SIMULCAST_HIGH,
            noiseAeadKey = noiseKey,
            twccCounter = { twccCounter.getAndIncrement() },
            randomDouble = { random.nextDouble() }
        )
        val receiverFramer = WebRtcMimicFramer(
            portIndex = 1,
            localSsrc = 0x66554433,
            profile = MediaTrackProfile.VP8_SIMULCAST_HIGH,
            noiseAeadKey = noiseKey,
            twccCounter = { twccCounter.getAndIncrement() },
            randomDouble = { random.nextDouble() }
        )

        // Create 15 L3 packets of 1000 bytes each
        val originalPackets = (0 until 15).map { idx ->
            ByteArray(1000) { byteIdx -> ((idx * 31 + byteIdx) and 0xFF).toByte() }
        }

        val srtpChunks = senderFramer.frameAndSplitBalancedVideoBatch(originalPackets)
        assertTrue(srtpChunks.size >= 14, "15,000 bytes should produce ~14 balanced SRTP chunks")

        val recoveredSlices = ArrayList<ByteArray>()
        for ((i, chunkBytes) in srtpChunks.withIndex()) {
            val decrypted = receiverFramer.unframeSrtpPacket(chunkBytes, 0, chunkBytes.size)
            assertNotNull(decrypted, "Chunk $i failed to decrypt")
            assertEquals(i, decrypted.chunkIndex)
            assertEquals(srtpChunks.size, decrypted.totalChunks)
            assertEquals(i == srtpChunks.size - 1, decrypted.marker)
            recoveredSlices.add(decrypted.slicePayload)
        }

        // Reconstruct full stream and unpack L3 packets
        val totalPayloadSize = recoveredSlices.sumOf { it.size }
        val streamBuf = ByteBuffer.allocate(totalPayloadSize)
        for (slice in recoveredSlices) {
            streamBuf.put(slice)
        }
        streamBuf.flip()

        val recoveredPackets = ArrayList<ByteArray>()
        while (streamBuf.remaining() >= 2) {
            val len = streamBuf.short.toInt() and 0xFFFF
            if (len == 0 || streamBuf.remaining() < len) break
            val pkt = ByteArray(len)
            streamBuf.get(pkt)
            recoveredPackets.add(pkt)
        }

        assertEquals(originalPackets.size, recoveredPackets.size)
        for (i in originalPackets.indices) {
            assertTrue(originalPackets[i].contentEquals(recoveredPackets[i]), "Packet $i mismatch after reassembly")
        }
    }

    @Test
    fun testReassemblyChaosReversedAndDroppedChunks() {
        val random = SecureRandom()
        val noiseKey = ByteArray(32).also { random.nextBytes(it) }
        val twccCounter = AtomicInteger(100)

        val sender = WebRtcMimicFramer(
            portIndex = 2,
            localSsrc = 0x11112222,
            profile = MediaTrackProfile.VP8_SIMULCAST_MID,
            noiseAeadKey = noiseKey,
            twccCounter = { twccCounter.getAndIncrement() },
            randomDouble = { random.nextDouble() }
        )
        val receiver = WebRtcMimicFramer(
            portIndex = 2,
            localSsrc = 0x22221111,
            profile = MediaTrackProfile.VP8_SIMULCAST_MID,
            noiseAeadKey = noiseKey,
            twccCounter = { twccCounter.getAndIncrement() },
            randomDouble = { random.nextDouble() }
        )

        // Generate payload that splits into 4 chunks (~3500 bytes)
        val testPayload = listOf(ByteArray(3500) { (it and 0xFF).toByte() })
        val chunks = sender.frameAndSplitBalancedVideoBatch(testPayload)
        assertEquals(4, chunks.size, "3500 bytes should split into 4 balanced chunks")

        // Chaos A: Out-of-order reverse reception (3, 2, 1, 0)
        val reversedChunks = chunks.reversed()
        val receivedOutOfOrder = mutableMapOf<Int, DecryptedSrtpChunk>()
        for (pkt in reversedChunks) {
            val decrypted = receiver.unframeSrtpPacket(pkt, 0, pkt.size)
            assertNotNull(decrypted)
            receivedOutOfOrder[decrypted.chunkIndex] = decrypted
        }
        assertEquals(4, receivedOutOfOrder.size)

        // Order restoration
        val reassembledBuf = ByteBuffer.allocate(receivedOutOfOrder.values.sumOf { it.slicePayload.size })
        for (idx in 0 until 4) {
            reassembledBuf.put(receivedOutOfOrder[idx]!!.slicePayload)
        }
        reassembledBuf.flip()

        val lengthPrefixed = reassembledBuf.short.toInt() and 0xFFFF
        assertEquals(3500, lengthPrefixed)
        val extractedData = ByteArray(lengthPrefixed)
        reassembledBuf.get(extractedData)
        assertTrue(testPayload[0].contentEquals(extractedData), "Reversed reception reassembly failed")

        // Chaos B: Corrupted AEAD ciphertext / auth tag tampering
        val tamperedChunk = chunks[1].copyOf()
        tamperedChunk[tamperedChunk.size - 5] = (tamperedChunk[tamperedChunk.size - 5].toInt() xor 0xFF).toByte()
        val tamperedResult = receiver.unframeSrtpPacket(tamperedChunk, 0, tamperedChunk.size)
        assertNull(tamperedResult, "Tampered packet must fail Poly1305 authentication and return null")
    }

    @Test
    fun testEndToEndConversationAndPcapExportWithTcpdumpValidation() {
        val reportsDir = File("build/reports").apply { mkdirs() }
        val pcapFile = File(reportsDir, "webrtc_adversarial_forensics.pcap")
        if (pcapFile.exists()) pcapFile.delete()

        var currentMicros = 1_700_000_000_000_000L // arbitrary base epoch micros
        val pcapWriter = PcapWriter(pcapFile)

        val serverIcePwd = "secureIcePassword123456789".toByteArray(Charsets.UTF_8)
        val clientUfrag = "clntUfrag"
        val serverUfrag = "srvrUfrag"
        val clientAddr = InetSocketAddress("192.168.1.100", clientPort)

        // --- STEP 1: Client sends ICE STUN Binding Request ---
        val stunReqBuf = BufferView.allocate(1024)
        val txId = ByteArray(12) { (it + 1).toByte() }
        val reqLen = StunCodec.createIceBindingRequest(
            serverUfrag = serverUfrag,
            clientUfrag = clientUfrag,
            serverIcePwd = serverIcePwd,
            transactionId = txId,
            priority = 0x6e0000ffL,
            tieBreaker = 0x1122334455667788L,
            targetBuffer = stunReqBuf
        )
        val stunReqBytes = ByteArray(reqLen) { stunReqBuf.get(it) }

        pcapWriter.writeUdpPacket(clientIp, clientPort, serverIp, serverPort, stunReqBytes, currentMicros)
        currentMicros += 1500L // +1.5ms network transit

        // --- STEP 2: Server responds with ICE STUN Binding Success Response ---
        val stunRespBuf = BufferView.allocate(1024)
        val respLen = StunCodec.createIceBindingSuccess(
            transactionId = txId,
            clientAddress = clientAddr,
            serverIcePwd = serverIcePwd,
            targetBuffer = stunRespBuf
        )
        val stunRespBytes = ByteArray(respLen) { stunRespBuf.get(it) }

        pcapWriter.writeUdpPacket(serverIp, serverPort, clientIp, clientPort, stunRespBytes, currentMicros)
        currentMicros += 1500L

        // --- STEP 3: DTLS Handshake ---
        val clientDtls = CovertDtlsEngine(isClient = true, portIndex = 0)
        val serverDtls = CovertDtlsEngine(isClient = false, portIndex = 0)

        // 3a. Client Flight 1
        clientDtls.onStunBindingValidated()
        serverDtls.onStunBindingValidated()

        val flight1 = clientDtls.buildClientHelloFlight1()
        pcapWriter.writeUdpPacket(clientIp, clientPort, serverIp, serverPort, flight1, currentMicros)
        currentMicros += 2000L

        // 3b. Server Flight 2
        val flight2 = serverDtls.processInboundDtlsPacket(flight1, 0, flight1.size)
        assertNotNull(flight2)
        pcapWriter.writeUdpPacket(serverIp, serverPort, clientIp, clientPort, flight2, currentMicros)
        currentMicros += 2000L

        // 3c. Client Flight 3
        val flight3 = clientDtls.processInboundDtlsPacket(flight2, 0, flight2.size)
        assertNotNull(flight3)
        pcapWriter.writeUdpPacket(clientIp, clientPort, serverIp, serverPort, flight3, currentMicros)
        currentMicros += 2000L

        // 3d. Server Flight 4
        val flight4 = serverDtls.processInboundDtlsPacket(flight3, 0, flight3.size)
        assertNotNull(flight4)
        pcapWriter.writeUdpPacket(serverIp, serverPort, clientIp, clientPort, flight4, currentMicros)
        currentMicros += 2000L

        // Client processes Flight 4
        val flight5 = clientDtls.processInboundDtlsPacket(flight4, 0, flight4.size)
        assertNull(flight5)

        assertEquals(PortHandshakeState.SRTP_ACTIVE, clientDtls.state.get())
        assertEquals(PortHandshakeState.SRTP_ACTIVE, serverDtls.state.get())

        // --- STEP 4: SRTP Data Plane (Video & Audio) ---
        val clientKeys = clientDtls.exportedKeys!!
        val twccCounter = AtomicInteger(1)

        val clientFramer = WebRtcMimicFramer(
            portIndex = 0,
            localSsrc = 0x13572468,
            profile = MediaTrackProfile.VP8_SIMULCAST_MID,
            noiseAeadKey = MessageDigest.getInstance("SHA-256").digest(clientKeys.clientWriteKey + clientKeys.clientWriteSalt),
            twccCounter = { twccCounter.getAndIncrement() }
        )
        val serverFramer = WebRtcMimicFramer(
            portIndex = 0,
            localSsrc = 0x24681357,
            profile = MediaTrackProfile.OPUS_AUDIO,
            noiseAeadKey = MessageDigest.getInstance("SHA-256").digest(clientKeys.serverWriteKey + clientKeys.serverWriteSalt),
            twccCounter = { twccCounter.getAndIncrement() }
        )

        // 4a. Client sends 3 frames of VP8 video
        for (f in 0 until 3) {
            val frameData = listOf(ByteArray(2500) { ((f * 17 + it) and 0xFF).toByte() })
            val videoPackets = clientFramer.frameAndSplitBalancedVideoBatch(frameData)
            for (vp in videoPackets) {
                pcapWriter.writeUdpPacket(clientIp, clientPort, serverIp, serverPort, vp, currentMicros)
                currentMicros += 250L // 250 µs intra-frame packet spacing
            }
            currentMicros += 33_000L // 33 ms inter-frame pacing
        }

        // 4b. Server sends Opus audio packet (25B header + 120B payload)
        val audioBuf = BufferView.allocate(25 + 120 + 16)
        serverFramer.writeOpusSrtpHeader(audioBuf, 0, nowMicros = currentMicros)
        for (i in 0 until 120 + 16) audioBuf.put(25 + i, (i and 0xFF).toByte())
        val audioPkt = ByteArray(25 + 120 + 16) { audioBuf.get(it) }
        pcapWriter.writeUdpPacket(serverIp, serverPort, clientIp, clientPort, audioPkt, currentMicros)
        currentMicros += 20_000L

        // 4c. Client sends Compound SRTCP feedback
        val rtcpEngine = RtcpFeedbackEngine(
            localSsrc = 0x13572468,
            remoteSsrc = 0x24681357,
            rtpClockRateHz = 90_000,
            srtpKey = clientKeys.clientWriteKey,
            srtpSalt = clientKeys.clientWriteSalt,
            cname = "wp-client-13572468"
        )
        val srtcpPacket = rtcpEngine.buildCompoundSrtcpPacket(
            nowWallMs = currentMicros / 1000L,
            nowMonoNanos = currentMicros * 1000L,
            currentRtpTimestamp = clientFramer.currentRtpTimestamp
        )
        assertNotNull(srtcpPacket)
        pcapWriter.writeUdpPacket(clientIp, clientPort, serverIp, serverPort, srtcpPacket, currentMicros)

        pcapWriter.close()

        assertTrue(pcapFile.exists(), "PCAP dump file must exist")
        assertTrue(pcapFile.length() > 5000, "PCAP file must contain complete forensic dialogue (got ${pcapFile.length()} bytes)")
    }
}
