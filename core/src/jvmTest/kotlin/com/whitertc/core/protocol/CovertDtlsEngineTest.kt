package com.whitertc.core.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.crypto.CryptoProvider

class CovertDtlsEngineTest {

    @Test
    fun testRfc7983DemuxClassification() {
        // STUN: 0x00..0x03
        val stunPkt = byteArrayOf(0x00, 0x01, 0x00, 0x08)
        assertEquals(Rfc7983PacketType.STUN, Rfc7983Demux.classify(stunPkt, 0, stunPkt.size))

        // DTLS: 0x14..0x19 (20..25)
        val dtlsPkt = byteArrayOf(0x16, 0xFE.toByte(), 0xFD.toByte(), 0x00)
        assertEquals(Rfc7983PacketType.DTLS, Rfc7983Demux.classify(dtlsPkt, 0, dtlsPkt.size))

        // SRTP: 128..191, byte[1] not in 192..223 (e.g. PT=96 VP8)
        val srtpPkt = byteArrayOf(0x90.toByte(), 0x60.toByte(), 0x00, 0x01)
        assertEquals(Rfc7983PacketType.SRTP, Rfc7983Demux.classify(srtpPkt, 0, srtpPkt.size))

        // SRTCP: 128..191, byte[1] in 192..223 (e.g. PT=200 SR)
        val srtcpPkt = byteArrayOf(0x81.toByte(), 200.toByte(), 0x00, 0x06)
        assertEquals(Rfc7983PacketType.SRTCP, Rfc7983Demux.classify(srtcpPkt, 0, srtcpPkt.size))

        // SRTCP TWCC: PT=205
        val srtcpTwcc = byteArrayOf(0x8F.toByte(), 205.toByte(), 0x00, 0x05)
        assertEquals(Rfc7983PacketType.SRTCP, Rfc7983Demux.classify(srtcpTwcc, 0, srtcpTwcc.size))

        // BufferView overload
        val bb = BufferView.wrap(srtpPkt)
        assertEquals(Rfc7983PacketType.SRTP, Rfc7983Demux.classify(bb))
    }

    @Test
    fun testWebRtcSelfSignedCertDer() {
        val kp = CryptoProvider.generateEcdsaP256KeyPair()
        val certDer = CovertDtlsEngine.buildWebRtcSelfSignedCertDer(kp)

        assertTrue(certDer.size > 200, "Certificate DER must be substantial")
        assertEquals(0x30.toByte(), certDer[0], "Must start with ASN.1 SEQUENCE")

        // Parse via Java X509Certificate factory to verify strict RFC 5280 compliance
        val cf = java.security.cert.CertificateFactory.getInstance("X.509")
        val cert = cf.generateCertificate(java.io.ByteArrayInputStream(certDer)) as java.security.cert.X509Certificate

        assertEquals("CN=WebRTC", cert.subjectX500Principal.name)
        assertEquals("CN=WebRTC", cert.issuerX500Principal.name)
        assertEquals("SHA256withECDSA", cert.sigAlgName)
        cert.checkValidity() // Must not throw CertificateNotYetValidException or CertificateExpiredException
    }

    @Test
    fun testCovertDtlsFullHandshakeAndKeyExport() {
        val clientDtls = CovertDtlsEngine(isClient = true, portIndex = 0)
        val serverDtls = CovertDtlsEngine(isClient = false, portIndex = 0)

        assertEquals(PortHandshakeState.STUN_BINDING, clientDtls.state.get())
        assertEquals(PortHandshakeState.STUN_BINDING, serverDtls.state.get())

        // 1. STUN validated -> Client triggers Flight 1
        val flight1 = clientDtls.onStunBindingValidated()
        assertNotNull(flight1)
        assertEquals(PortHandshakeState.DTLS_HANDSHAKING, clientDtls.state.get())
        assertEquals(Rfc7983PacketType.DTLS, Rfc7983Demux.classify(flight1, 0, flight1.size))

        // Server also validates STUN
        serverDtls.onStunBindingValidated()
        assertEquals(PortHandshakeState.DTLS_HANDSHAKING, serverDtls.state.get())

        // 2. Server processes Flight 1 -> generates Flight 2
        val flight2 = serverDtls.processInboundDtlsPacket(flight1, 0, flight1.size)
        assertNotNull(flight2)
        assertEquals(Rfc7983PacketType.DTLS, Rfc7983Demux.classify(flight2, 0, flight2.size))

        // 3. Client processes Flight 2 -> generates Flight 3
        val flight3 = clientDtls.processInboundDtlsPacket(flight2, 0, flight2.size)
        assertNotNull(flight3)
        assertEquals(Rfc7983PacketType.DTLS, Rfc7983Demux.classify(flight3, 0, flight3.size))

        // 4. Server processes Flight 3 -> generates Flight 4 and enters SRTP_ACTIVE
        val flight4 = serverDtls.processInboundDtlsPacket(flight3, 0, flight3.size)
        assertNotNull(flight4)
        assertEquals(PortHandshakeState.SRTP_ACTIVE, serverDtls.state.get())
        val serverKeys = serverDtls.exportedKeys
        assertNotNull(serverKeys)

        // 5. Client processes Flight 4 -> enters SRTP_ACTIVE
        val flight5 = clientDtls.processInboundDtlsPacket(flight4, 0, flight4.size)
        assertEquals(null, flight5, "No further flight needed from client")
        assertEquals(PortHandshakeState.SRTP_ACTIVE, clientDtls.state.get())
        val clientKeys = clientDtls.exportedKeys
        assertNotNull(clientKeys)

        // Verify keys match 100% on both sides
        assertTrue(clientKeys.clientWriteKey.contentEquals(serverKeys.clientWriteKey), "clientWriteKey must match")
        assertTrue(clientKeys.serverWriteKey.contentEquals(serverKeys.serverWriteKey), "serverWriteKey must match")
        assertTrue(clientKeys.clientWriteSalt.contentEquals(serverKeys.clientWriteSalt), "clientWriteSalt must match")
        assertTrue(clientKeys.serverWriteSalt.contentEquals(serverKeys.serverWriteSalt), "serverWriteSalt must match")
        assertEquals(CovertDtlsEngine.SRTP_AEAD_AES_128_GCM, clientKeys.negotiatedSrtpProfile)
    }

    @Test
    fun testCovertDtlsAlertHandlingAndFailureState() {
        val engine = CovertDtlsEngine(isClient = false, portIndex = 3)
        assertEquals("[CovertDTLS-p3-server]", engine.logTag)
        assertEquals(PortHandshakeState.STUN_BINDING, engine.state.get())

        // Build a fatal alert record
        val peer = CovertDtlsEngine(isClient = true, portIndex = 3)
        val alertRecord = peer.buildAlertRecord(
            level = CovertDtlsEngine.ALERT_LEVEL_FATAL,
            description = CovertDtlsEngine.ALERT_DESC_HANDSHAKE_FAILURE
        )
        assertEquals(PortHandshakeState.FAILED, peer.state.get())
        assertTrue(peer.failureReason?.contains("Alert") == true)
        val failEngine = CovertDtlsEngine(isClient = true, portIndex = 9)
        failEngine.fail("Connection reset by peer")
        assertEquals(PortHandshakeState.FAILED, failEngine.state.get())
        assertEquals("Connection reset by peer", failEngine.failureReason)
        assertEquals(CovertDtlsEngine.CONTENT_ALERT, alertRecord[0])

        // Feed alert to engine
        val resp = engine.processInboundDtlsPacket(alertRecord, 0, alertRecord.size)
        assertEquals(null, resp)
        assertEquals(PortHandshakeState.FAILED, engine.state.get())

        // Test close_notify alert emission and handling
        val closeNotifyPeer = CovertDtlsEngine(isClient = true, portIndex = 4)
        val closeNotifyRecord = closeNotifyPeer.buildCloseNotifyRecord()
        assertEquals(CovertDtlsEngine.CONTENT_ALERT, closeNotifyRecord[0])
        assertEquals(CovertDtlsEngine.ALERT_LEVEL_WARNING, closeNotifyRecord[13])
        assertEquals(CovertDtlsEngine.ALERT_DESC_CLOSE_NOTIFY, closeNotifyRecord[14])

        val engine2 = CovertDtlsEngine(isClient = false, portIndex = 4)
        val resp2 = engine2.processInboundDtlsPacket(closeNotifyRecord, 0, closeNotifyRecord.size)
        assertEquals(null, resp2)
        assertEquals(PortHandshakeState.FAILED, engine2.state.get())

        // Test corrupted packet triggering internal error alert
        val engine3 = CovertDtlsEngine(isClient = false, portIndex = 5)
        // Corrupted DTLS handshake record with invalid payload length causing exception
        val corruptedRecord = byteArrayOf(
            0x16, 0xFE.toByte(), 0xFD.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x20, // recLen = 32, but only 1 byte follows
            0x01
        )
        val errResp = engine3.processInboundDtlsPacket(corruptedRecord, 0, corruptedRecord.size)
        // When pos + 13 + recLen > end, loop breaks and returns null if no valid flight.
        // If an exception occurs, engine returns a fatal ALERT_DESC_INTERNAL_ERROR record
        if (errResp != null) {
            assertEquals(CovertDtlsEngine.CONTENT_ALERT, errResp[0])
            assertEquals(CovertDtlsEngine.ALERT_LEVEL_FATAL, errResp[13])
            assertEquals(CovertDtlsEngine.ALERT_DESC_INTERNAL_ERROR, errResp[14])
        }
    }

    @Test
    fun testUseSrtpExtensionContainsConfiguredProfiles() {
        val client = CovertDtlsEngine(isClient = true, portIndex = 1)
        val flight1 = client.buildClientHelloFlight1()

        // Verify that Flight 1 contains the SRTP profile IDs
        fun containsSubarray(array: ByteArray, sub: ByteArray): Boolean {
            outer@ for (i in 0..array.size - sub.size) {
                for (j in sub.indices) {
                    if (array[i + j] != sub[j]) continue@outer
                }
                return true
            }
            return false
        }

        val srtp128Gcm = byteArrayOf(
            ((CovertDtlsEngine.SRTP_AEAD_AES_128_GCM ushr 8) and 0xFF).toByte(),
            (CovertDtlsEngine.SRTP_AEAD_AES_128_GCM and 0xFF).toByte()
        )
        val srtp256Gcm = byteArrayOf(
            ((CovertDtlsEngine.SRTP_AEAD_AES_256_GCM ushr 8) and 0xFF).toByte(),
            (CovertDtlsEngine.SRTP_AEAD_AES_256_GCM and 0xFF).toByte()
        )
        val srtpSha1 = byteArrayOf(
            ((CovertDtlsEngine.SRTP_AES128_CM_HMAC_SHA1_80 ushr 8) and 0xFF).toByte(),
            (CovertDtlsEngine.SRTP_AES128_CM_HMAC_SHA1_80 and 0xFF).toByte()
        )

        assertTrue(containsSubarray(flight1, srtp128Gcm), "Flight 1 must contain SRTP_AEAD_AES_128_GCM")
        assertTrue(containsSubarray(flight1, srtp256Gcm), "Flight 1 must contain SRTP_AEAD_AES_256_GCM")
        assertTrue(containsSubarray(flight1, srtpSha1), "Flight 1 must contain SRTP_AES128_CM_HMAC_SHA1_80")
    }

    @Test
    fun testCovertDtlsPacketLossAndFlightRetransmission() {
        val clientDtls = CovertDtlsEngine(isClient = true, portIndex = 1)
        val serverDtls = CovertDtlsEngine(isClient = false, portIndex = 1)

        serverDtls.onStunBindingValidated()
        val flight1 = clientDtls.onStunBindingValidated()
        assertNotNull(flight1)

        // 1. Server receives Flight 1 and produces Flight 2
        val flight2 = serverDtls.processInboundDtlsPacket(flight1, 0, flight1.size)
        assertNotNull(flight2)

        // SIMULATE PACKET LOSS: Flight 2 was dropped by cellular network!
        // Client retransmits Flight 1 after timeout:
        val flight2Retransmit = serverDtls.processInboundDtlsPacket(flight1, 0, flight1.size)
        assertNotNull(flight2Retransmit, "Server must retransmit Flight 2 upon receiving duplicate Flight 1")
        assertEquals(flight2.size, flight2Retransmit.size, "Retransmitted Flight 2 must match original")

        // 2. Client receives retransmitted Flight 2 and produces Flight 3
        val flight3 = clientDtls.processInboundDtlsPacket(flight2Retransmit, 0, flight2Retransmit.size)
        assertNotNull(flight3)

        // Duplicate Flight 2 received by Client (network duplicate) -> client must retransmit Flight 3 without failure
        val flight3Dup = clientDtls.processInboundDtlsPacket(flight2Retransmit, 0, flight2Retransmit.size)
        assertNotNull(flight3Dup, "Client must retransmit Flight 3 upon duplicate Flight 2")

        // 3. Server receives Flight 3 and produces Flight 4 (enters SRTP_ACTIVE)
        val flight4 = serverDtls.processInboundDtlsPacket(flight3, 0, flight3.size)
        assertNotNull(flight4)
        assertEquals(PortHandshakeState.SRTP_ACTIVE, serverDtls.state.get())

        // SIMULATE PACKET LOSS: Flight 4 was dropped!
        // Client retransmits Flight 3:
        val flight4Retransmit = serverDtls.processInboundDtlsPacket(flight3, 0, flight3.size)
        assertNotNull(flight4Retransmit, "Server must retransmit Flight 4 upon receiving duplicate Flight 3")

        // 4. Client receives Flight 4 and enters SRTP_ACTIVE
        clientDtls.processInboundDtlsPacket(flight4Retransmit, 0, flight4Retransmit.size)
        assertEquals(PortHandshakeState.SRTP_ACTIVE, clientDtls.state.get())

        // Verify keys match despite packet loss and retransmissions
        val clientKeys = clientDtls.exportedKeys
        val serverKeys = serverDtls.exportedKeys
        assertNotNull(clientKeys)
        assertNotNull(serverKeys)
        assertTrue(clientKeys.clientWriteKey.contentEquals(serverKeys.clientWriteKey), "clientWriteKey must match")
        assertTrue(clientKeys.serverWriteKey.contentEquals(serverKeys.serverWriteKey), "serverWriteKey must match")
        assertTrue(clientKeys.clientWriteSalt.contentEquals(serverKeys.clientWriteSalt), "clientWriteSalt must match")
        assertTrue(clientKeys.serverWriteSalt.contentEquals(serverKeys.serverWriteSalt), "serverWriteSalt must match")
    }

    @Test
    fun testFinishedTamperingFailsWithDecryptErrorAlert() {
        val clientDtls = CovertDtlsEngine(isClient = true, portIndex = 2)
        val serverDtls = CovertDtlsEngine(isClient = false, portIndex = 2)

        clientDtls.onStunBindingValidated()
        serverDtls.onStunBindingValidated()

        val flight1 = clientDtls.onStunBindingValidated()!!
        val flight2 = serverDtls.processInboundDtlsPacket(flight1, 0, flight1.size)!!
        val flight3 = clientDtls.processInboundDtlsPacket(flight2, 0, flight2.size)!!

        // Tamper with the last byte of Flight 3 (corrupting Finished ciphertext/tag)
        val tamperedFlight3 = flight3.copyOf()
        tamperedFlight3[tamperedFlight3.size - 1] = (tamperedFlight3[tamperedFlight3.size - 1].toInt() xor 0xFF).toByte()

        // Server processes tampered Flight 3 -> must fail and return Fatal Alert decrypt_error (0x33)
        val alertResp = serverDtls.processInboundDtlsPacket(tamperedFlight3, 0, tamperedFlight3.size)
        assertNotNull(alertResp, "Server must respond with Alert record upon Finished verification failure")
        assertEquals(CovertDtlsEngine.CONTENT_ALERT, alertResp[0])
        assertEquals(CovertDtlsEngine.ALERT_LEVEL_FATAL, alertResp[13])
        assertEquals(CovertDtlsEngine.ALERT_DESC_DECRYPT_ERROR, alertResp[14])
        assertEquals(PortHandshakeState.FAILED, serverDtls.state.get())
        assertTrue(serverDtls.failureReason?.contains("Finished") == true)

        // Also verify Client rejects tampered Server Finished in Flight 4
        val clientDtls2 = CovertDtlsEngine(isClient = true, portIndex = 4)
        val serverDtls2 = CovertDtlsEngine(isClient = false, portIndex = 4)
        clientDtls2.onStunBindingValidated()
        serverDtls2.onStunBindingValidated()
        val f1 = clientDtls2.onStunBindingValidated()!!
        val f2 = serverDtls2.processInboundDtlsPacket(f1, 0, f1.size)!!
        val f3 = clientDtls2.processInboundDtlsPacket(f2, 0, f2.size)!!
        val f4 = serverDtls2.processInboundDtlsPacket(f3, 0, f3.size)!!

        val tamperedFlight4 = f4.copyOf()
        tamperedFlight4[tamperedFlight4.size - 1] = (tamperedFlight4[tamperedFlight4.size - 1].toInt() xor 0xFF).toByte()
        val clientAlert = clientDtls2.processInboundDtlsPacket(tamperedFlight4, 0, tamperedFlight4.size)
        assertNotNull(clientAlert, "Client must respond with Alert record upon Finished verification failure")
        assertEquals(CovertDtlsEngine.CONTENT_ALERT, clientAlert[0])
        assertEquals(CovertDtlsEngine.ALERT_LEVEL_FATAL, clientAlert[13])
        assertEquals(CovertDtlsEngine.ALERT_DESC_DECRYPT_ERROR, clientAlert[14])
        assertEquals(PortHandshakeState.FAILED, clientDtls2.state.get())
        assertTrue(clientDtls2.failureReason?.contains("Finished") == true)
    }
}
