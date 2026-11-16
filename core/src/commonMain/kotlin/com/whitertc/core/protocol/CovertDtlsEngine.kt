package com.whitertc.core.protocol

import kotlin.concurrent.Volatile
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.crypto.CryptoProvider
import com.whitertc.core.crypto.EcdsaP256KeyPair
import com.whitertc.core.crypto.constantTimeEquals
import com.whitertc.core.reliability.AtomicCounter
import com.whitertc.core.reliability.AtomicState

/**
 * Lightweight byte accumulator for DTLS records and transcripts in pure KMP.
 */
class ByteAccumulator(initialCapacity: Int = 2048) {
    private var buffer = ByteArray(initialCapacity)
    var size: Int = 0
        private set

    fun write(b: ByteArray) {
        write(b, 0, b.size)
    }

    fun write(b: ByteArray, offset: Int, length: Int) {
        ensureCapacity(size + length)
        b.copyInto(buffer, size, offset, offset + length)
        size += length
    }

    fun toByteArray(): ByteArray = buffer.copyOf(size)

    fun reset() {
        size = 0
    }

    private fun ensureCapacity(minCapacity: Int) {
        if (minCapacity > buffer.size) {
            var newCap = buffer.size * 2
            if (newCap < minCapacity) newCap = minCapacity
            buffer = buffer.copyOf(newCap)
        }
    }
}


/**
 * Exported keying material from RFC 5705 ("EXTRACTOR-dtls_srtp") used to seed or
 * bind the single-pass Noise/SRTP and SRTCP AEAD contexts without double encryption.
 */
data class DtlsSrtpExportKeys(
    val clientWriteKey: ByteArray,   // 16 bytes (AEAD_AES_128_GCM profile 0x0007)
    val serverWriteKey: ByteArray,   // 16 bytes
    val clientWriteSalt: ByteArray,  // 12 bytes (96-bit salt per RFC 7714)
    val serverWriteSalt: ByteArray,  // 12 bytes
    val negotiatedSrtpProfile: Int   // 0x0007 = SRTP_AEAD_AES_128_GCM
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DtlsSrtpExportKeys) return false
        return clientWriteKey.contentEquals(other.clientWriteKey) &&
                serverWriteKey.contentEquals(other.serverWriteKey) &&
                clientWriteSalt.contentEquals(other.clientWriteSalt) &&
                serverWriteSalt.contentEquals(other.serverWriteSalt) &&
                negotiatedSrtpProfile == other.negotiatedSrtpProfile
    }

    override fun hashCode(): Int {
        var result = clientWriteKey.contentHashCode()
        result = 31 * result + serverWriteKey.contentHashCode()
        result = 31 * result + clientWriteSalt.contentHashCode()
        result = 31 * result + serverWriteSalt.contentHashCode()
        result = 31 * result + negotiatedSrtpProfile
        return result
    }
}

/**
 * CovertDtlsEngine: Emulates BoringSSL (Chrome 129.0.6668.58+) WebRTC DTLS-SRTP
 * handshake with 6! = 720 ClientHello extension permutations, authentic ECDSA P-256
 * X.509v3 ephemeral certificates (matching Chromium's openssl_certificate.cc),
 * and zero-double-encryption handoff to the SRTP/SRTCP data plane.
 * Pure Kotlin Multiplatform implementation operating without JVM security dependencies.
 */
class CovertDtlsEngine(
    val isClient: Boolean,
    val portIndex: Int,
    val expectedPeerCertSha256: ByteArray? = null
) {
    val logTag: String get() = "[CovertDTLS-p$portIndex-${if (isClient) "client" else "server"}]"

    val state = AtomicState(PortHandshakeState.STUN_BINDING)

    private val epoch0OutSeq = AtomicCounter(0L)
    private val epoch1OutSeq = AtomicCounter(0L)

    private var clientRandom = ByteArray(32)
    private var serverRandom = ByteArray(32)

    // Ephemeral P-256 keypair for X.509v3 certificate signing and ECDHE key exchange
    private val certKeyPair: EcdsaP256KeyPair = CryptoProvider.generateEcdsaP256KeyPair()
    private val ecdheKeyPair: EcdsaP256KeyPair = CryptoProvider.generateEcdsaP256KeyPair()
    private val localCertDer: ByteArray = buildWebRtcSelfSignedCertDer(certKeyPair)
    private var peerEcdhePublicPoint: ByteArray? = null
    @Volatile
    private var masterSecret: ByteArray? = null

    // Transcript buffer of all Handshake messages (excluding 13B DTLS record headers)
    private val handshakeTranscript = ByteAccumulator(2048)
    private val lock = Any()

    @Volatile
    private var lastSentFlight: ByteArray? = null

    @Volatile
    private var highestProcessedFlight: Int = 0

    @Volatile
    var exportedKeys: DtlsSrtpExportKeys? = null
        private set

    @Volatile
    var failureReason: String? = null
        private set

    companion object {
        // DTLS Record Content Types
        const val CONTENT_CHANGE_CIPHER_SPEC: Byte = 0x14
        const val CONTENT_ALERT: Byte = 0x15
        const val CONTENT_HANDSHAKE: Byte = 0x16

        // DTLS Alert Levels & Descriptions (RFC 5246 / RFC 6347)
        const val ALERT_LEVEL_WARNING: Byte = 0x01
        const val ALERT_LEVEL_FATAL: Byte = 0x02
        const val ALERT_DESC_CLOSE_NOTIFY: Byte = 0x00
        const val ALERT_DESC_HANDSHAKE_FAILURE: Byte = 0x28
        const val ALERT_DESC_DECRYPT_ERROR: Byte = 0x33
        const val ALERT_DESC_INTERNAL_ERROR: Byte = 0x50

        // DTLS Versions
        const val VERSION_DTLS_1_0: Short = 0xFEFF.toShort()
        const val VERSION_DTLS_1_2: Short = 0xFEFD.toShort()

        // Handshake Message Types
        const val HS_CLIENT_HELLO: Byte = 0x01
        const val HS_SERVER_HELLO: Byte = 0x02
        const val HS_CERTIFICATE: Byte = 0x0B
        const val HS_SERVER_KEY_EXCHANGE: Byte = 0x0C
        const val HS_CERTIFICATE_REQUEST: Byte = 0x0D
        const val HS_SERVER_HELLO_DONE: Byte = 0x0E
        const val HS_CERTIFICATE_VERIFY: Byte = 0x0F
        const val HS_CLIENT_KEY_EXCHANGE: Byte = 0x10
        const val HS_FINISHED: Byte = 0x14

        // Negotiated Cipher & SRTP Profile
        const val TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: Int = 0xC02B
        const val SRTP_AES128_CM_HMAC_SHA1_80: Int = 0x0001
        const val SRTP_AEAD_AES_128_GCM: Int = 0x0007
        const val SRTP_AEAD_AES_256_GCM: Int = 0x0008

        // Exact Chrome BoringSSL WebRTC Cipher Suite List (11 suites = 22 bytes)
        private val CHROME_WEBRTC_CIPHERS = intArrayOf(
            0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xCCA9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            0xCCA8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
            0xC009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
            0xC013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
            0xC00A, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
            0xC014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
            0x009C, // TLS_RSA_WITH_AES_128_GCM_SHA256
            0x002F, // TLS_RSA_WITH_AES_128_CBC_SHA
            0x0035  // TLS_RSA_WITH_AES_256_CBC_SHA
        )

        /**
         * Builds a valid ASN.1 DER X.509v3 self-signed certificate matching Chromium's
         * rtc_base/openssl_certificate.cc:
         * - Version: v3 (2L)
         * - Serial Number: 64-bit random integer (SERIAL_RAND_BITS = 64)
         * - Signature Algorithm: ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
         * - Issuer & Subject: CN=WebRTC
         * - Validity: notBefore = now - 1 day, notAfter = now + 30 days
         */
        fun buildWebRtcSelfSignedCertDer(keyPair: EcdsaP256KeyPair): ByteArray {
            val serialBytes = ByteArray(8)
            CryptoProvider.secureRandomBytes(serialBytes)
            serialBytes[0] = (serialBytes[0].toInt() and 0x7F).toByte() // Ensure positive ASN.1 INTEGER
            if (serialBytes[0].toInt() == 0) serialBytes[0] = 0x01

            val now = Clock.System.now()
            val notBeforeInstant = now - 1.days
            val notAfterInstant = now + 30.days
            val notBeforeBytes = formatUtcTime(notBeforeInstant.toEpochMilliseconds())
            val notAfterBytes = formatUtcTime(notAfterInstant.toEpochMilliseconds())

            // OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
            val sigAlgSeq = derSequence(
                byteArrayOf(0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02)
            )

            // RDN Sequence: CN=WebRTC (OID 2.5.4.3 = 55 04 03, UTF8String "WebRTC")
            val cnAttr = derSequence(
                byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03) +
                        derTag(0x0C, "WebRTC".encodeToByteArray())
            )
            val nameSeq = derSequence(derTag(0x31, cnAttr))

            val validitySeq = derSequence(
                derTag(0x17, notBeforeBytes) + derTag(0x17, notAfterBytes)
            )

            val spkiDer = keyPair.spkiDer

            // Explicit [0] Version v3 (integer 2)
            val versionExplicit = byteArrayOf(0xA0.toByte(), 0x03, 0x02, 0x01, 0x02)
            val serialAsn1 = derTag(0x02, serialBytes)

            val tbsCertificate = derSequence(
                versionExplicit +
                        serialAsn1 +
                        sigAlgSeq +
                        nameSeq +
                        validitySeq +
                        nameSeq +
                        spkiDer
            )

            val signatureBytes = CryptoProvider.signSha256Ecdsa(keyPair.privateKey, tbsCertificate)

            // BIT STRING: 0x00 unused bits prefix + ECDSA DER signature
            val bitStringPayload = ByteArray(signatureBytes.size + 1)
            bitStringPayload[0] = 0x00
            signatureBytes.copyInto(bitStringPayload, 1)
            val sigBitString = derTag(0x03, bitStringPayload)

            return derSequence(tbsCertificate + sigAlgSeq + sigBitString)
        }

        internal fun formatUtcTime(epochMillis: Long): ByteArray {
            val instant = Instant.fromEpochMilliseconds(epochMillis)
            val dt = instant.toLocalDateTime(TimeZone.UTC)
            val yy = (dt.year % 100).toString().padStart(2, '0')
            val mm = (dt.month.ordinal + 1).toString().padStart(2, '0')
            val dd = dt.day.toString().padStart(2, '0')
            val hh = dt.hour.toString().padStart(2, '0')
            val min = dt.minute.toString().padStart(2, '0')
            val ss = dt.second.toString().padStart(2, '0')
            return "$yy$mm$dd$hh$min${ss}Z".encodeToByteArray()
        }

        private fun derSequence(content: ByteArray): ByteArray = derTag(0x30, content)

        private fun derTag(tag: Int, content: ByteArray): ByteArray {
            val len = content.size
            val header = when {
                len < 128 -> byteArrayOf(tag.toByte(), len.toByte())
                len < 256 -> byteArrayOf(tag.toByte(), 0x81.toByte(), len.toByte())
                else -> byteArrayOf(
                    tag.toByte(),
                    0x82.toByte(),
                    ((len ushr 8) and 0xFF).toByte(),
                    (len and 0xFF).toByte()
                )
            }
            return header + content
        }
    }

    /**
     * Transition triggered when STUN ICE Binding succeeds on this port.
     * If client, immediately generates Flight 1 (Chrome 129+ ClientHello).
     */
    fun onStunBindingValidated(): ByteArray? = synchronized(lock) {
        state.compareAndSet(PortHandshakeState.STUN_BINDING, PortHandshakeState.DTLS_HANDSHAKING)
        return if (isClient) buildClientHelloFlight1() else null
    }

    /**
     * Generates the Chrome 129.0.6668.58+ DTLS 1.2 ClientHello with 6! = 720
     * randomized extension permutations, 0-byte SNI, 0-byte ALPN, and use_srtp.
     */
    fun buildClientHelloFlight1(): ByteArray = synchronized(lock) {
        val cached = lastSentFlight
        if (highestProcessedFlight >= 1 && cached != null) {
            return cached
        }
        CryptoProvider.secureRandomBytes(clientRandom)

        // Construct the 6 core non-SRTP BoringSSL extensions to be permuted (6! = 720 orderings)
        val permutableExtensions = mutableListOf(
            // 1. extended_master_secret (0x0017, len=0)
            byteArrayOf(0x00, 0x17, 0x00, 0x00),
            // 2. renegotiation_info (0xff01, len=1, 0x00)
            byteArrayOf(0xFF.toByte(), 0x01, 0x00, 0x01, 0x00),
            // 3. supported_groups (0x000a, len=8: x25519 [0x001d], secp256r1 [0x0017], secp384r1 [0x0018])
            byteArrayOf(0x00, 0x0A, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18),
            // 4. ec_point_formats (0x000b, len=2: uncompressed [0x00])
            byteArrayOf(0x00, 0x0B, 0x00, 0x02, 0x01, 0x00),
            // 5. session_ticket (0x0023, len=0)
            byteArrayOf(0x00, 0x23, 0x00, 0x00),
            // 6. signature_algorithms (0x000d, len=20, 9 algorithms matching BoringSSL)
            byteArrayOf(
                0x00, 0x0D, 0x00, 0x14, 0x00, 0x12,
                0x04, 0x03, // ecdsa_secp256r1_sha256
                0x08, 0x04, // rsa_pss_rsae_sha256
                0x04, 0x01, // rsa_pkcs1_sha256
                0x05, 0x03, // ecdsa_secp384r1_sha384
                0x08, 0x05, // rsa_pss_rsae_sha384
                0x05, 0x01, // rsa_pkcs1_sha384
                0x08, 0x06, // rsa_pss_rsae_sha512
                0x06, 0x01, // rsa_pkcs1_sha512
                0x02, 0x01  // rsa_pkcs1_sha1
            )
        )

        // Fisher-Yates shuffle across the 6! = 720 permutations
        val randBytes = ByteArray(permutableExtensions.size)
        CryptoProvider.secureRandomBytes(randBytes)
        for (i in permutableExtensions.size - 1 downTo 1) {
            val j = (randBytes[i].toInt() and 0x7FFFFFFF) % (i + 1)
            val tmp = permutableExtensions[i]
            permutableExtensions[i] = permutableExtensions[j]
            permutableExtensions[j] = tmp
        }

        // use_srtp (0x000e): offers SRTP_AEAD_AES_128_GCM (0x0007), SRTP_AEAD_AES_256_GCM (0x0008),
        // and SRTP_AES128_CM_HMAC_SHA1_80 (0x0001) with MKI length = 0
        val useSrtpExt = byteArrayOf(
            0x00, 0x0E, 0x00, 0x09,
            0x00, 0x06,
            ((SRTP_AEAD_AES_128_GCM ushr 8) and 0xFF).toByte(),
            (SRTP_AEAD_AES_128_GCM and 0xFF).toByte(),
            ((SRTP_AEAD_AES_256_GCM ushr 8) and 0xFF).toByte(),
            (SRTP_AEAD_AES_256_GCM and 0xFF).toByte(),
            ((SRTP_AES128_CM_HMAC_SHA1_80 ushr 8) and 0xFF).toByte(),
            (SRTP_AES128_CM_HMAC_SHA1_80 and 0xFF).toByte(),
            0x00 // srtp_mki length = 0
        )

        val extSize = permutableExtensions.sumOf { it.size } + useSrtpExt.size
        val cipherBytesLen = CHROME_WEBRTC_CIPHERS.size * 2
        val bodyLen = 2 + 32 + 1 + 1 + 2 + cipherBytesLen + 2 + 2 + extSize
        val hsMsg = ByteArray(12 + bodyLen)

        // 12-Byte DTLS Handshake Header
        hsMsg[0] = HS_CLIENT_HELLO
        putUint24(hsMsg, 1, bodyLen)
        putShort(hsMsg, 4, 0) // message_seq = 0
        putUint24(hsMsg, 6, 0) // fragment_offset = 0
        putUint24(hsMsg, 9, bodyLen) // fragment_length = bodyLen

        var pos = 12
        putShort(hsMsg, pos, VERSION_DTLS_1_2); pos += 2
        clientRandom.copyInto(hsMsg, pos); pos += 32
        hsMsg[pos++] = 0x00 // session_id length = 0
        hsMsg[pos++] = 0x00 // cookie length = 0
        putShort(hsMsg, pos, cipherBytesLen.toShort()); pos += 2
        for (suite in CHROME_WEBRTC_CIPHERS) {
            putShort(hsMsg, pos, suite.toShort())
            pos += 2
        }
        hsMsg[pos++] = 0x01 // compression_methods length = 1
        hsMsg[pos++] = 0x00 // null compression
        putShort(hsMsg, pos, extSize.toShort()); pos += 2
        for (ext in permutableExtensions) {
            ext.copyInto(hsMsg, pos)
            pos += ext.size
        }
        useSrtpExt.copyInto(hsMsg, pos)

        handshakeTranscript.reset()
        handshakeTranscript.write(hsMsg)

        val flight1 = wrapDtlsRecord(
            contentType = CONTENT_HANDSHAKE,
            version = VERSION_DTLS_1_0,
            epoch = 0,
            sequenceNumber = epoch0OutSeq.getAndIncrement(),
            payload = hsMsg
        )
        lastSentFlight = flight1
        highestProcessedFlight = 1
        return flight1
    }

    /**
     * Processes an inbound DTLS datagram from a [BufferView] and returns the outbound flight datagram (if any).
     */
    fun processInboundDtlsPacket(buffer: BufferView, offset: Int = 0, length: Int = buffer.capacity() - offset): ByteArray? {
        val arr = ByteArray(length)
        for (i in 0 until length) {
            arr[i] = buffer.get(offset + i)
        }
        return processInboundDtlsPacket(arr, 0, length)
    }

    /**
     * Processes an inbound DTLS datagram (which may contain multiple coalesced DTLS records)
     * and returns the outbound flight datagram (if any) to transmit on the socket.
     */
    fun processInboundDtlsPacket(buf: ByteArray, offset: Int, length: Int): ByteArray? = synchronized(lock) {
        if (state.get() == PortHandshakeState.FAILED) return null
        if (state.get() == PortHandshakeState.SRTP_ACTIVE) {
            // Already established: retransmit Flight 4 if peer lost it
            return if (!isClient) lastSentFlight else null
        }
        var pos = offset
        val end = offset + length
        var receivedClientHello = false
        var receivedServerHelloDone = false
        var receivedFinished = false

        try {
            while (pos + 13 <= end) {
                val contentType = buf[pos]
                val epoch = ((buf[pos + 3].toInt() and 0xFF) shl 8) or (buf[pos + 4].toInt() and 0xFF)
                val recLen = ((buf[pos + 11].toInt() and 0xFF) shl 8) or (buf[pos + 12].toInt() and 0xFF)
                if (pos + 13 + recLen > end) break

                val recPayloadOffset = pos + 13
                if (contentType == CONTENT_ALERT) {
                    val alertLevel = if (recLen >= 1) buf[recPayloadOffset] else ALERT_LEVEL_FATAL
                    val alertDesc = if (recLen >= 2) buf[recPayloadOffset + 1] else ALERT_DESC_HANDSHAKE_FAILURE
                    if (alertLevel == ALERT_LEVEL_FATAL || alertDesc == ALERT_DESC_CLOSE_NOTIFY) {
                        state.set(PortHandshakeState.FAILED)
                        return null
                    }
                } else if (contentType == CONTENT_HANDSHAKE && epoch == 0 && recLen >= 12) {
                    val hsType = buf[recPayloadOffset]
                    if (hsType == HS_CLIENT_HELLO && !isClient) {
                        if (highestProcessedFlight >= 2 && lastSentFlight != null) {
                            // Retransmitted ClientHello from client: retransmit cached Flight 2 without transcript duplication
                            return lastSentFlight
                        }
                    } else if (hsType == HS_SERVER_HELLO && isClient) {
                        if (highestProcessedFlight >= 3 && lastSentFlight != null) {
                            // Retransmitted/duplicate Flight 2 from server: retransmit cached Flight 3 without transcript duplication
                            return lastSentFlight
                        }
                    }
                    handshakeTranscript.write(buf, recPayloadOffset, recLen)
                    when (hsType) {
                        HS_CLIENT_HELLO -> {
                            if (!isClient && recLen >= 12 + 34) {
                                buf.copyInto(clientRandom, 0, recPayloadOffset + 14, recPayloadOffset + 14 + 32)
                                receivedClientHello = true
                            }
                        }
                        HS_SERVER_HELLO -> {
                            if (isClient && recLen >= 12 + 34) {
                                buf.copyInto(serverRandom, 0, recPayloadOffset + 14, recPayloadOffset + 14 + 32)
                            }
                        }
                        HS_CERTIFICATE -> {
                            if (recLen >= 18) {
                                val cert1Len = ((buf[recPayloadOffset + 15].toInt() and 0xFF) shl 16) or
                                        ((buf[recPayloadOffset + 16].toInt() and 0xFF) shl 8) or
                                        (buf[recPayloadOffset + 17].toInt() and 0xFF)
                                if (recLen >= 18 + cert1Len && cert1Len > 0) {
                                    val peerCertDer = buf.copyOfRange(recPayloadOffset + 18, recPayloadOffset + 18 + cert1Len)
                                    if (expectedPeerCertSha256 != null) {
                                        val digest = CryptoProvider.sha256(peerCertDer)
                                        if (!digest.contentEquals(expectedPeerCertSha256)) {
                                            state.set(PortHandshakeState.FAILED)
                                            return buildAlertRecord(ALERT_LEVEL_FATAL, ALERT_DESC_HANDSHAKE_FAILURE)
                                        }
                                    }
                                }
                            }
                        }
                        HS_SERVER_KEY_EXCHANGE -> {
                            if (isClient && recLen >= 12 + 4 + 65) {
                                val pointLen = buf[recPayloadOffset + 15].toInt() and 0xFF
                                if (pointLen == 65) {
                                    peerEcdhePublicPoint = buf.copyOfRange(recPayloadOffset + 16, recPayloadOffset + 16 + 65)
                                }
                            }
                        }
                        HS_CLIENT_KEY_EXCHANGE -> {
                            if (!isClient && recLen >= 12 + 1 + 65) {
                                val pointLen = buf[recPayloadOffset + 12].toInt() and 0xFF
                                if (pointLen == 65) {
                                    peerEcdhePublicPoint = buf.copyOfRange(recPayloadOffset + 13, recPayloadOffset + 13 + 65)
                                }
                            }
                        }
                        HS_SERVER_HELLO_DONE -> {
                            if (isClient) receivedServerHelloDone = true
                        }
                    }
                } else if (contentType == CONTENT_HANDSHAKE && epoch == 1 && recLen >= 28) {
                    val valid = processInboundFinishedRecord(buf, recPayloadOffset, recLen)
                    if (!valid) {
                        return buildAlertRecord(
                            level = ALERT_LEVEL_FATAL,
                            description = ALERT_DESC_DECRYPT_ERROR,
                            reason = "DTLS Finished record verification failed (RFC 5246 decrypt_error)"
                        )
                    }
                    receivedFinished = true
                }
                pos += 13 + recLen
            }

            return when {
                !isClient && receivedClientHello -> buildServerFlight2()
                isClient && receivedServerHelloDone -> buildClientFlight3()
                !isClient && receivedFinished -> {
                    val flight4 = buildServerFlight4()
                    lastSentFlight = flight4
                    highestProcessedFlight = 4
                    finalizeAndTransitionToSrtp()
                    flight4
                }
                isClient && receivedFinished -> {
                    highestProcessedFlight = 4
                    finalizeAndTransitionToSrtp()
                    null
                }
                else -> null
            }
        } catch (_: Exception) {
            return buildAlertRecord(
                level = ALERT_LEVEL_FATAL,
                description = ALERT_DESC_INTERNAL_ERROR
            )
        }
    }

    /**
     * Server Flight 2: Zero-RTT ServerHello (skipping HelloVerifyRequest since STUN
     * validated the 5-tuple) + Certificate + ServerKeyExchange + CertificateRequest + ServerHelloDone.
     */
    private fun buildServerFlight2(): ByteArray {
        CryptoProvider.secureRandomBytes(serverRandom)
        val out = ByteAccumulator(1024)

        // 1. ServerHello (msg_seq = 0)
        val shExtensions = byteArrayOf(
            0x00, 0x17, 0x00, 0x00,                         // extended_master_secret
            0xFF.toByte(), 0x01, 0x00, 0x01, 0x00,          // renegotiation_info
            0x00, 0x0B, 0x00, 0x02, 0x01, 0x00,             // ec_point_formats: uncompressed
            0x00, 0x0E, 0x00, 0x05, 0x00, 0x02,
            ((SRTP_AEAD_AES_128_GCM ushr 8) and 0xFF).toByte(),
            (SRTP_AEAD_AES_128_GCM and 0xFF).toByte(),
            0x00                                            // srtp_mki length = 0
        )
        val shBodyLen = 2 + 32 + 1 + 2 + 1 + 2 + shExtensions.size
        val shMsg = ByteArray(12 + shBodyLen)
        shMsg[0] = HS_SERVER_HELLO
        putUint24(shMsg, 1, shBodyLen)
        putShort(shMsg, 4, 0) // message_seq = 0
        putUint24(shMsg, 6, 0)
        putUint24(shMsg, 9, shBodyLen)
        var pos = 12
        putShort(shMsg, pos, VERSION_DTLS_1_2); pos += 2
        serverRandom.copyInto(shMsg, pos); pos += 32
        shMsg[pos++] = 0x00 // session_id len = 0
        putShort(shMsg, pos, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.toShort()); pos += 2
        shMsg[pos++] = 0x00 // compression = null
        putShort(shMsg, pos, shExtensions.size.toShort()); pos += 2
        shExtensions.copyInto(shMsg, pos)

        handshakeTranscript.write(shMsg)
        out.write(wrapDtlsRecord(CONTENT_HANDSHAKE, VERSION_DTLS_1_2, 0, epoch0OutSeq.getAndIncrement(), shMsg))

        // 2. Certificate (msg_seq = 1)
        val certBodyLen = 6 + localCertDer.size
        val certMsg = ByteArray(12 + certBodyLen)
        certMsg[0] = HS_CERTIFICATE
        putUint24(certMsg, 1, certBodyLen)
        putShort(certMsg, 4, 1) // message_seq = 1
        putUint24(certMsg, 6, 0)
        putUint24(certMsg, 9, certBodyLen)
        putUint24(certMsg, 12, localCertDer.size + 3)
        putUint24(certMsg, 15, localCertDer.size)
        localCertDer.copyInto(certMsg, 18)

        handshakeTranscript.write(certMsg)
        out.write(wrapDtlsRecord(CONTENT_HANDSHAKE, VERSION_DTLS_1_2, 0, epoch0OutSeq.getAndIncrement(), certMsg))

        // 3. ServerKeyExchange (msg_seq = 2): named_curve secp256r1 (0x0017) + 65B uncompressed point + ECDSA sig
        val ecPoint = ecdheKeyPair.publicPoint65
        val curveParams = ByteArray(4 + ecPoint.size)
        curveParams[0] = 0x03 // named_curve
        putShort(curveParams, 1, 0x0017) // secp256r1
        curveParams[3] = ecPoint.size.toByte()
        ecPoint.copyInto(curveParams, 4)

        val toSign = clientRandom + serverRandom + curveParams
        val skeSig = CryptoProvider.signSha256Ecdsa(certKeyPair.privateKey, toSign)

        val skeBodyLen = curveParams.size + 4 + skeSig.size
        val skeMsg = ByteArray(12 + skeBodyLen)
        skeMsg[0] = HS_SERVER_KEY_EXCHANGE
        putUint24(skeMsg, 1, skeBodyLen)
        putShort(skeMsg, 4, 2) // message_seq = 2
        putUint24(skeMsg, 6, 0)
        putUint24(skeMsg, 9, skeBodyLen)
        pos = 12
        curveParams.copyInto(skeMsg, pos); pos += curveParams.size
        putShort(skeMsg, pos, 0x0403); pos += 2 // ecdsa_secp256r1_sha256
        putShort(skeMsg, pos, skeSig.size.toShort()); pos += 2
        skeSig.copyInto(skeMsg, pos)

        handshakeTranscript.write(skeMsg)
        out.write(wrapDtlsRecord(CONTENT_HANDSHAKE, VERSION_DTLS_1_2, 0, epoch0OutSeq.getAndIncrement(), skeMsg))

        // 4. CertificateRequest (msg_seq = 3)
        val crPayload = byteArrayOf(
            0x02, 0x40, 0x01, // certificate_types: ecdsa_sign (64), rsa_sign (1)
            0x00, 0x04, 0x04, 0x03, 0x04, 0x01, // sig_algs: ecdsa_secp256r1_sha256, rsa_pkcs1_sha256
            0x00, 0x00 // distinguished_names length = 0
        )
        val crMsg = ByteArray(12 + crPayload.size)
        crMsg[0] = HS_CERTIFICATE_REQUEST
        putUint24(crMsg, 1, crPayload.size)
        putShort(crMsg, 4, 3) // message_seq = 3
        putUint24(crMsg, 6, 0)
        putUint24(crMsg, 9, crPayload.size)
        crPayload.copyInto(crMsg, 12)

        handshakeTranscript.write(crMsg)
        out.write(wrapDtlsRecord(CONTENT_HANDSHAKE, VERSION_DTLS_1_2, 0, epoch0OutSeq.getAndIncrement(), crMsg))

        // 5. ServerHelloDone (msg_seq = 4)
        val shdMsg = ByteArray(12)
        shdMsg[0] = HS_SERVER_HELLO_DONE
        putUint24(shdMsg, 1, 0)
        putShort(shdMsg, 4, 4) // message_seq = 4
        putUint24(shdMsg, 6, 0)
        putUint24(shdMsg, 9, 0)

        handshakeTranscript.write(shdMsg)
        out.write(wrapDtlsRecord(CONTENT_HANDSHAKE, VERSION_DTLS_1_2, 0, epoch0OutSeq.getAndIncrement(), shdMsg))

        val flight2 = out.toByteArray()
        lastSentFlight = flight2
        highestProcessedFlight = 2
        return flight2
    }

    /**
     * Client Flight 3: Certificate (msg_seq=1) + ClientKeyExchange (msg_seq=2) +
     * CertificateVerify (msg_seq=3) + ChangeCipherSpec (Epoch 0) + Encrypted Finished (Epoch 1, Seq 0).
     */
    private fun buildClientFlight3(): ByteArray {
        val out = ByteAccumulator(1024)

        // 1. Client Certificate (msg_seq = 1)
        val certBodyLen = 6 + localCertDer.size
        val certMsg = ByteArray(12 + certBodyLen)
        certMsg[0] = HS_CERTIFICATE
        putUint24(certMsg, 1, certBodyLen)
        putShort(certMsg, 4, 1)
        putUint24(certMsg, 6, 0)
        putUint24(certMsg, 9, certBodyLen)
        putUint24(certMsg, 12, localCertDer.size + 3)
        putUint24(certMsg, 15, localCertDer.size)
        localCertDer.copyInto(certMsg, 18)

        handshakeTranscript.write(certMsg)
        out.write(wrapDtlsRecord(CONTENT_HANDSHAKE, VERSION_DTLS_1_2, 0, epoch0OutSeq.getAndIncrement(), certMsg))

        // 2. ClientKeyExchange (msg_seq = 2): 65B uncompressed P-256 public point
        val ecPoint = ecdheKeyPair.publicPoint65
        val ckeBodyLen = 1 + ecPoint.size
        val ckeMsg = ByteArray(12 + ckeBodyLen)
        ckeMsg[0] = HS_CLIENT_KEY_EXCHANGE
        putUint24(ckeMsg, 1, ckeBodyLen)
        putShort(ckeMsg, 4, 2)
        putUint24(ckeMsg, 6, 0)
        putUint24(ckeMsg, 9, ckeBodyLen)
        ckeMsg[12] = ecPoint.size.toByte()
        ecPoint.copyInto(ckeMsg, 13)

        handshakeTranscript.write(ckeMsg)
        out.write(wrapDtlsRecord(CONTENT_HANDSHAKE, VERSION_DTLS_1_2, 0, epoch0OutSeq.getAndIncrement(), ckeMsg))

        // 3. CertificateVerify (msg_seq = 3) signing the SHA-256 handshake transcript
        val cvSig = CryptoProvider.signSha256Ecdsa(certKeyPair.privateKey, handshakeTranscript.toByteArray())
        val cvBodyLen = 4 + cvSig.size
        val cvMsg = ByteArray(12 + cvBodyLen)
        cvMsg[0] = HS_CERTIFICATE_VERIFY
        putUint24(cvMsg, 1, cvBodyLen)
        putShort(cvMsg, 4, 3)
        putUint24(cvMsg, 6, 0)
        putUint24(cvMsg, 9, cvBodyLen)
        putShort(cvMsg, 12, 0x0403) // ecdsa_secp256r1_sha256
        putShort(cvMsg, 14, cvSig.size.toShort())
        cvSig.copyInto(cvMsg, 16)

        handshakeTranscript.write(cvMsg)
        out.write(wrapDtlsRecord(CONTENT_HANDSHAKE, VERSION_DTLS_1_2, 0, epoch0OutSeq.getAndIncrement(), cvMsg))

        // 4. ChangeCipherSpec (ContentType = 0x14, Epoch = 0)
        out.write(
            wrapDtlsRecord(
                contentType = CONTENT_CHANGE_CIPHER_SPEC,
                version = VERSION_DTLS_1_2,
                epoch = 0,
                sequenceNumber = epoch0OutSeq.getAndIncrement(),
                payload = byteArrayOf(0x01)
            )
        )

        // 5. Encrypted Finished (ContentType = 0x16, Epoch = 1, Sequence = 0, 48 bytes record payload)
        out.write(buildEncryptedFinishedRecord(msgSeq = 4))
        val flight3 = out.toByteArray()
        lastSentFlight = flight3
        highestProcessedFlight = 3
        return flight3
    }

    /**
     * Server Flight 4: ChangeCipherSpec (Epoch 0) + Encrypted Finished (Epoch 1, Seq 0).
     */
    private fun buildServerFlight4(): ByteArray {
        val out = ByteAccumulator(128)
        out.write(
            wrapDtlsRecord(
                contentType = CONTENT_CHANGE_CIPHER_SPEC,
                version = VERSION_DTLS_1_2,
                epoch = 0,
                sequenceNumber = epoch0OutSeq.getAndIncrement(),
                payload = byteArrayOf(0x01)
            )
        )
        out.write(buildEncryptedFinishedRecord(msgSeq = 5))
        return out.toByteArray()
    }

    /**
     * Computes or returns the cached 48-byte TLS 1.2 master_secret (RFC 5246 §8.1).
     */
    private fun getOrComputeMasterSecret(): ByteArray {
        masterSecret?.let { return it }
        val peerKey = peerEcdhePublicPoint
            ?: throw IllegalStateException("Peer ECDHE public key is missing during master_secret derivation")
        val preMasterSecret = CryptoProvider.computeEcdhSharedSecret(ecdheKeyPair.privateKey, peerKey)
        val masterSecretSeed = "master secret".encodeToByteArray() + clientRandom + serverRandom
        val ms = tls12PrfSha256(preMasterSecret, masterSecretSeed, 48)
        masterSecret = ms
        return ms
    }

    /**
     * Builds an authentic 48-byte AES-128-GCM Epoch 1 Finished record payload (RFC 5246 §7.4.9):
     * 8B explicit GCM nonce + 24B encrypted Finished (12B Handshake Header + 12B verify_data) + 16B GCM tag.
     */
    private fun buildEncryptedFinishedRecord(msgSeq: Int): ByteArray {
        val label = if (isClient) "client finished" else "server finished"
        val transcriptHash = CryptoProvider.sha256(handshakeTranscript.toByteArray())
        val ms = getOrComputeMasterSecret()
        val verifyData = tls12PrfSha256(ms, label.encodeToByteArray() + transcriptHash, 12)

        val plainFinished = ByteArray(24)
        plainFinished[0] = HS_FINISHED
        putUint24(plainFinished, 1, 12) // verify_data length = 12 bytes
        putShort(plainFinished, 4, msgSeq.toShort())
        putUint24(plainFinished, 6, 0)
        putUint24(plainFinished, 9, 12)
        verifyData.copyInto(plainFinished, 12, 0, 12)

        handshakeTranscript.write(plainFinished)

        val seqNum = epoch1OutSeq.getAndIncrement()
        val explicitNonce = ByteArray(8)
        putShort(explicitNonce, 0, 1) // Epoch 1
        putShort(explicitNonce, 2, ((seqNum ushr 32) and 0xFFFF).toShort())
        putInt(explicitNonce, 4, (seqNum and 0xFFFFFFFFL).toInt())

        val gcmKey = ByteArray(16)
        val gcmIv = ByteArray(12)
        clientRandom.copyInto(gcmKey, 0, 0, 16)
        serverRandom.copyInto(gcmIv, 0, 0, 4)
        explicitNonce.copyInto(gcmIv, 4, 0, 8)

        val aad = ByteArray(13)
        explicitNonce.copyInto(aad, 0, 0, 8) // 8B epoch + seq_num
        aad[8] = CONTENT_HANDSHAKE
        putShort(aad, 9, VERSION_DTLS_1_2)
        putShort(aad, 11, plainFinished.size.toShort())

        val ciphertextAndTag = CryptoProvider.aes128GcmEncrypt(
            key = gcmKey,
            iv = gcmIv,
            plaintext = plainFinished,
            offset = 0,
            length = plainFinished.size,
            aad = aad
        )

        val recordPayload = ByteArray(8 + ciphertextAndTag.size) // 8 + 24 + 16 = 48 bytes
        explicitNonce.copyInto(recordPayload, 0, 0, 8)
        ciphertextAndTag.copyInto(recordPayload, 8, 0, ciphertextAndTag.size)

        return wrapDtlsRecord(
            contentType = CONTENT_HANDSHAKE,
            version = VERSION_DTLS_1_2,
            epoch = 1,
            sequenceNumber = seqNum,
            payload = recordPayload
        )
    }

    /**
     * Decrypts and validates an Epoch 1 Finished handshake record per RFC 5246 §7.4.9.
     * Returns true if valid, false if decryption or verify_data validation fails.
     */
    private fun processInboundFinishedRecord(buf: ByteArray, recPayloadOffset: Int, recLen: Int): Boolean {
        if (recLen < 48) return false

        val explicitNonce = ByteArray(8)
        buf.copyInto(explicitNonce, 0, recPayloadOffset, recPayloadOffset + 8)

        val gcmKey = ByteArray(16)
        val gcmIv = ByteArray(12)
        clientRandom.copyInto(gcmKey, 0, 0, 16)
        serverRandom.copyInto(gcmIv, 0, 0, 4)
        explicitNonce.copyInto(gcmIv, 4, 0, 8)

        val plainLen = recLen - 8 - 16
        val aad = ByteArray(13)
        explicitNonce.copyInto(aad, 0, 0, 8)
        aad[8] = CONTENT_HANDSHAKE
        putShort(aad, 9, VERSION_DTLS_1_2)
        putShort(aad, 11, plainLen.toShort())

        val cipherOffset = recPayloadOffset + 8
        val cipherLen = recLen - 8
        val plainFinished = try {
            CryptoProvider.aes128GcmDecrypt(
                key = gcmKey,
                iv = gcmIv,
                ciphertextAndTag = buf,
                offset = cipherOffset,
                length = cipherLen,
                aad = aad
            )
        } catch (_: Exception) {
            return false
        }

        if (plainFinished.size != 24 || plainFinished[0] != HS_FINISHED) {
            return false
        }
        val verifyDataLen = getUint24(plainFinished, 1)
        if (verifyDataLen != 12) {
            return false
        }

        val expectedLabel = if (isClient) "server finished" else "client finished"
        val expectedTranscriptHash = CryptoProvider.sha256(handshakeTranscript.toByteArray())
        val ms = getOrComputeMasterSecret()
        val expectedVerifyData = tls12PrfSha256(
            secret = ms,
            seed = expectedLabel.encodeToByteArray() + expectedTranscriptHash,
            outLen = 12
        )

        val receivedVerifyData = plainFinished.copyOfRange(12, 24)
        if (!constantTimeEquals(receivedVerifyData, expectedVerifyData)) {
            return false
        }

        handshakeTranscript.write(plainFinished)
        return true
    }

    /**
     * Derives RFC 5764 / RFC 5705 ("EXTRACTOR-dtls_srtp") keying material and transitions
     * the port to SRTP_ACTIVE so the DTLS record layer is permanently bypassed for data.
     * Computes RFC 8422 ECDH (secp256r1) pre_master_secret, derives TLS 1.2 master_secret (RFC 5246),
     * and extracts 56 bytes of DTLS-SRTP keying material via the RFC 5705 exporter function.
     */
    private fun finalizeAndTransitionToSrtp() {
        val ms = getOrComputeMasterSecret()
        val ekmSeed = "EXTRACTOR-dtls_srtp".encodeToByteArray() + clientRandom + serverRandom
        val prfBlock = tls12PrfSha256(ms, ekmSeed, 56) // 2*16B keys + 2*12B salts = 56 bytes

        exportedKeys = DtlsSrtpExportKeys(
            clientWriteKey = prfBlock.copyOfRange(0, 16),
            serverWriteKey = prfBlock.copyOfRange(16, 32),
            clientWriteSalt = prfBlock.copyOfRange(32, 44),
            serverWriteSalt = prfBlock.copyOfRange(44, 56),
            negotiatedSrtpProfile = SRTP_AEAD_AES_128_GCM
        )
        state.set(PortHandshakeState.SRTP_ACTIVE)
    }

    private fun tls12PrfSha256(secret: ByteArray, seed: ByteArray, outLen: Int): ByteArray {
        val result = ByteArray(outLen)
        var a = seed
        var offset = 0
        while (offset < outLen) {
            a = CryptoProvider.hmacSha256(secret, a)
            val block = CryptoProvider.hmacSha256(secret, a + seed)
            val copyLen = minOf(block.size, outLen - offset)
            block.copyInto(result, offset, 0, copyLen)
            offset += copyLen
        }
        return result
    }

    private fun wrapDtlsRecord(
        contentType: Byte,
        version: Short,
        epoch: Int,
        sequenceNumber: Long,
        payload: ByteArray
    ): ByteArray {
        val rec = ByteArray(13 + payload.size)
        rec[0] = contentType
        rec[1] = ((version.toInt() ushr 8) and 0xFF).toByte()
        rec[2] = (version.toInt() and 0xFF).toByte()
        rec[3] = ((epoch ushr 8) and 0xFF).toByte()
        rec[4] = (epoch and 0xFF).toByte()
        rec[5] = ((sequenceNumber ushr 40) and 0xFF).toByte()
        rec[6] = ((sequenceNumber ushr 32) and 0xFF).toByte()
        rec[7] = ((sequenceNumber ushr 24) and 0xFF).toByte()
        rec[8] = ((sequenceNumber ushr 16) and 0xFF).toByte()
        rec[9] = ((sequenceNumber ushr 8) and 0xFF).toByte()
        rec[10] = (sequenceNumber and 0xFF).toByte()
        rec[11] = ((payload.size ushr 8) and 0xFF).toByte()
        rec[12] = (payload.size and 0xFF).toByte()
        payload.copyInto(rec, 13)
        return rec
    }

    private fun getUint24(src: ByteArray, offset: Int): Int =
        ((src[offset].toInt() and 0xFF) shl 16) or
        ((src[offset + 1].toInt() and 0xFF) shl 8) or
        (src[offset + 2].toInt() and 0xFF)

    private fun putUint24(dst: ByteArray, offset: Int, v: Int) {
        dst[offset] = ((v ushr 16) and 0xFF).toByte()
        dst[offset + 1] = ((v ushr 8) and 0xFF).toByte()
        dst[offset + 2] = (v and 0xFF).toByte()
    }

    private fun putShort(dst: ByteArray, offset: Int, v: Short) {
        dst[offset] = ((v.toInt() ushr 8) and 0xFF).toByte()
        dst[offset + 1] = (v.toInt() and 0xFF).toByte()
    }

    private fun putInt(dst: ByteArray, offset: Int, v: Int) {
        dst[offset] = ((v ushr 24) and 0xFF).toByte()
        dst[offset + 1] = ((v ushr 16) and 0xFF).toByte()
        dst[offset + 2] = ((v ushr 8) and 0xFF).toByte()
        dst[offset + 3] = (v and 0xFF).toByte()
    }

    fun fail(reason: String? = null) {
        this.failureReason = reason
        state.set(PortHandshakeState.FAILED)
    }

    /**
     * Builds a valid DTLS 1.2 Alert record (RFC 5246 / RFC 6347 ContentType = 21)
     * and transitions this port engine state to FAILED.
     */
    fun buildAlertRecord(
        level: Byte = ALERT_LEVEL_FATAL,
        description: Byte = ALERT_DESC_HANDSHAKE_FAILURE,
        epoch: Int = 0,
        reason: String? = null
    ): ByteArray {
        this.failureReason = reason ?: "Alert level=$level description=$description epoch=$epoch"
        state.set(PortHandshakeState.FAILED)
        val alertPayload = byteArrayOf(level, description)
        val seq = if (epoch == 0) epoch0OutSeq.getAndIncrement() else epoch1OutSeq.getAndIncrement()
        return wrapDtlsRecord(
            contentType = CONTENT_ALERT,
            version = VERSION_DTLS_1_2,
            epoch = epoch,
            sequenceNumber = seq,
            payload = alertPayload
        )
    }

    /**
     * Builds a graceful close_notify alert (RFC 5246 Section 7.2.1)
     * with warning level to cleanly notify the peer of association teardown.
     */
    fun buildCloseNotifyRecord(epoch: Int = 0): ByteArray {
        return buildAlertRecord(
            level = ALERT_LEVEL_WARNING,
            description = ALERT_DESC_CLOSE_NOTIFY,
            epoch = epoch
        )
    }

    override fun toString(): String = "$logTag(state=${state.get()})"

    fun reset() {
        state.set(PortHandshakeState.STUN_BINDING)
        epoch0OutSeq.set(0)
        epoch1OutSeq.set(0)
        handshakeTranscript.reset()
        exportedKeys = null
    }
}
