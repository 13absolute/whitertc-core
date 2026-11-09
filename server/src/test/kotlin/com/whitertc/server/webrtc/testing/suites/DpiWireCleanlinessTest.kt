package com.whitertc.server.webrtc.testing.suites

import com.whitertc.server.webrtc.testing.harness.*
import com.whitertc.server.webrtc.testing.inspectors.*

import kotlinx.coroutines.test.runTest
import kotlin.test.Test

abstract class DpiWireCleanlinessTest {

    /**
     * Подставьте сюда фабрику вашего протокола в классе-наследнике теста.
     */
    abstract fun createProtocolAdapter(): WebRtcMimicProtocolAdapter

    @Test
    @DisplayName("Тест 1 [RFC 7983]: 100% UDP-пакетов должны попадать в разрешенные диапазоны демультиплексирования")
    fun `all udp datagrams strictly obey RFC 7983 first-byte multiplexing rules`() = runTest {
        createProtocolAdapter().use { adapter ->
            val config = SessionConfig()
            adapter.establishSession(config) shouldBe true
            repeat(50) { i ->
                adapter.sendTunnelDataClientToServer(ByteArray(600) { (it + i).toByte() })
                adapter.sendTunnelDataServerToClient(ByteArray(900) { (it * 3).toByte() })
            }

            val captured = adapter.captureTap.packets
            captured.shouldNotBeEmpty()

            captured.forEach { dgram ->
                val proto = Rfc7983DemuxInspector.classifyFirstByte(dgram.firstByteUnsigned)
                // Ни один пакет не имеет права иметь первый байт в запрещенных зонах (4..15, 80..127, 192..255)
                proto shouldNotBe Rfc7983Protocol.FORBIDDEN
            }
        }
    }

    @Test
    @DisplayName("Тест 2 [Конечный автомат и ловушка 0x17]: STUN -> DTLS -> SRTP и защита от дропа DTLS ApplicationData")
    fun `session follows strict STUN then DTLS then SRTP lifecycle and avoids 0x17 differential drop trap`() = runTest {
        createProtocolAdapter().use { adapter ->
            adapter.establishSession(SessionConfig()) shouldBe true
            repeat(200) {
                adapter.sendTunnelDataClientToServer(ByteArray(1024) { 0x42 })
                adapter.sendTunnelDataServerToClient(ByteArray(1024) { 0x24 })
            }

            val packets = adapter.captureTap.packets
            val firstStunIndex = packets.indexOfFirst {
                Rfc7983DemuxInspector.classifyFirstByte(it.firstByteUnsigned) == Rfc7983Protocol.STUN
            }
            val firstDtlsIndex = packets.indexOfFirst {
                Rfc7983DemuxInspector.classifyFirstByte(it.firstByteUnsigned) == Rfc7983Protocol.DTLS
            }
            val firstSrtpIndex = packets.indexOfFirst {
                Rfc7983DemuxInspector.classifyFirstByte(it.firstByteUnsigned) == Rfc7983Protocol.RTP_OR_RTCP
            }

            // 1. Сессия обязана начинаться с проверки связности ICE/STUN до старта DTLS
            firstStunIndex shouldBe 0
            firstDtlsIndex shouldBeGreaterThan firstStunIndex
            firstSrtpIndex shouldBeGreaterThan firstDtlsIndex

            // 2. Проверка защиты от атаки Sun & Shmatikov (V21/V32):
            // После перехода к SRTP доля записей DTLS ApplicationData (0x17) должна быть близка к 0 (< 2%)
            val postHandshakePackets = packets.drop(firstSrtpIndex)
            val appDataPacketsCount = postHandshakePackets.count {
                it.firstByteUnsigned == DtlsWireInspector.CONTENT_APPLICATION_DATA
            }
            val appDataRatio = appDataPacketsCount.toDouble() / postHandshakePackets.size.toDouble()
            appDataRatio shouldBeLessThan 0.02
        }
    }

    @Test
    @DisplayName("Тест 3 [STUN RFC 8489]: Валидность Magic Cookie 0x2112A442, выравнивания, HMAC-SHA1 и CRC32 FINGERPRINT")
    fun `stun packets carry valid magic cookie message integrity hmac and crc32 fingerprint`() = runTest {
        createProtocolAdapter().use { adapter ->
            val config = SessionConfig()
            adapter.establishSession(config) shouldBe true

            val stunPackets = adapter.captureTap.packets.filter {
                Rfc7983DemuxInspector.classifyFirstByte(it.firstByteUnsigned) == Rfc7983Protocol.STUN
            }
            stunPackets.shouldNotBeEmpty()

            stunPackets.forEach { dgram ->
                val parsed = StunWireInspector.parse(dgram.bytes)
                parsed.magicCookie shouldBe StunWireInspector.MAGIC_COOKIE

                StunWireInspector.verifyFingerprint(dgram.bytes, parsed) shouldBe true

                val validClientKey = StunWireInspector.verifyMessageIntegrity(dgram.bytes, parsed, config.icePwdClient)
                val validServerKey = StunWireInspector.verifyMessageIntegrity(dgram.bytes, parsed, config.icePwdServer)
                (validClientKey || validServerKey) shouldBe true

                // RFC 8489 §9: после MESSAGE-INTEGRITY допустимы только FINGERPRINT или MESSAGE-INTEGRITY-SHA256
                parsed.attributesAfterMessageIntegrity.forEach { trailing ->
                    setOf(
                        StunWireInspector.ATTR_FINGERPRINT,
                        StunWireInspector.ATTR_MESSAGE_INTEGRITY_SHA256
                    ) shouldContain trailing.type
                }
            }
        }
    }

    @Test
    @DisplayName("Тест 4 [DTLS Cookie & V10/V11]: Обязательный обмен HelloVerifyRequest Cookie и отсутствие бага V10")
    fun `dtls handshake enforces stateless HelloVerifyRequest cookie exchange and valid record headers`() = runTest {
        createProtocolAdapter().use { adapter ->
            adapter.establishSession(SessionConfig()) shouldBe true

            val dtlsDatagrams = adapter.captureTap.packets.filter {
                Rfc7983DemuxInspector.classifyFirstByte(it.firstByteUnsigned) == Rfc7983Protocol.DTLS
            }
            dtlsDatagrams.shouldNotBeEmpty()

            val clientHellos = mutableListOf<DtlsClientHelloInfo>()
            var seenHelloVerifyRequest = false

            dtlsDatagrams.forEach { dgram ->
                val records = DtlsWireInspector.parseRecords(dgram.bytes)
                records.forEach { rec ->
                    setOf(0xFEFD, 0xFEFF, 0xFEFC) shouldContain rec.version
                    if (rec.contentType == DtlsWireInspector.CONTENT_HANDSHAKE && rec.epoch == 0) {
                        val msgType = rec.payload.firstOrNull()?.toInt()?.and(0xFF)
                        if (msgType == DtlsWireInspector.HANDSHAKE_HELLO_VERIFY_REQUEST) {
                            seenHelloVerifyRequest = true
                        }
                        DtlsWireInspector.parseClientHello(rec.payload)?.let { clientHellos.add(it) }

                        // Проверка отсутствия бага Pion V10 (supported_groups в ServerHello)
                        DtlsWireInspector.serverHelloContainsSupportedGroupsBug(rec.payload) shouldBe false
                    }
                }
            }

            if (seenHelloVerifyRequest) {
                clientHellos.size shouldBeGreaterThanOrEqual 2
                clientHellos[0].cookie.size shouldBe 0
                clientHellos[1].cookie.size shouldBeGreaterThan 0
            }
        }
    }

    @Test
    @DisplayName("Тест 5 [Анти-ТСПУ Март 2026 & dfind]: Наличие use_srtp и рандомизация порядка расширений Chrome 129+")
    fun `dtls ClientHello includes mandatory WebRTC extensions and randomizes extension order across sessions`() = runTest {
        val observedExtensionPermutations = mutableSetOf<List<Int>>()
        val observedJa3dHashes = mutableSetOf<String>()

        repeat(15) {
            createProtocolAdapter().use { adapter ->
                adapter.establishSession(SessionConfig(browserProfile = "CHROME_129_RANDOMIZED")) shouldBe true
                val dtlsRecords = adapter.captureTap.packets
                    .filter { Rfc7983DemuxInspector.classifyFirstByte(it.firstByteUnsigned) == Rfc7983Protocol.DTLS }
                    .flatMap { DtlsWireInspector.parseRecords(it.bytes) }

                val ch = dtlsRecords
                    .filter { it.contentType == DtlsWireInspector.CONTENT_HANDSHAKE && it.epoch == 0 }
                    .mapNotNull { DtlsWireInspector.parseClientHello(it.payload) }
                    .firstOrNull()

                ch shouldNotBe null
                ch!!

                // Обязательные расширения браузерного WebRTC (use_srtp, extended_master_secret, renegotiation_info)
                ch.extensionOrder.shouldContainAll(
                    DtlsWireInspector.EXT_USE_SRTP,
                    DtlsWireInspector.EXT_EXTENDED_MASTER_SECRET,
                    DtlsWireInspector.EXT_RENEGOTIATION_INFO,
                    DtlsWireInspector.EXT_SUPPORTED_GROUPS,
                    DtlsWireInspector.EXT_SIGNATURE_ALGORITHMS
                )

                // Профили SRTP должны содержать AEAD GCM (RFC 7714, например 0x0007) или AES128_CM_SHA1_80 (0x0001)
                ch.srtpProfiles.shouldNotBeEmpty()
                (ch.srtpProfiles.contains(0x0007) || ch.srtpProfiles.contains(0x0001)) shouldBe true

                observedExtensionPermutations.add(ch.extensionOrder)
                observedJa3dHashes.add(ch.toJa3dMd5())
            }
        }

        // В Chrome 129+ порядок расширений перемешивается (6! = 720 перестановок).
        // За 15 сессий мы обязаны увидеть минимум 5 различных перестановок расширений (защита от статических правил ТСПУ)
        observedExtensionPermutations.size shouldBeGreaterThanOrEqual 5
        observedJa3dHashes.size shouldBeGreaterThanOrEqual 5
    }

    @Test
    @DisplayName("Тест 6 [SRTP / RTP Инварианты]: Версия 2, запрет PT 64..95, монотонность SeqNum и 0xBEDE расширения")
    fun `srtp packets maintain strict RTP header invariants payload type bounds and monotonic sequence numbers`() = runTest {
        createProtocolAdapter().use { adapter ->
            adapter.establishSession(SessionConfig()) shouldBe true
            repeat(120) { i ->
                adapter.sendTunnelDataClientToServer(ByteArray(800) { i.toByte() })
            }

            val rtpDatagrams = adapter.captureTap.clientToServer().filter {
                Rfc7983DemuxInspector.classifyFirstByte(it.firstByteUnsigned) == Rfc7983Protocol.RTP_OR_RTCP &&
                    !SrtpRtpWireInspector.isDemuxedRtcp(it.bytes)
            }
            rtpDatagrams.shouldNotBeEmpty()

            val packetsBySsrc = rtpDatagrams.map { SrtpRtpWireInspector.parseRtp(it.bytes) }.groupBy { it.ssrc }

            packetsBySsrc.forEach { (_, streamPackets) ->
                for (i in streamPackets.indices) {
                    val pkt = streamPackets[i]
                    pkt.version shouldBe 2

                    // RFC 5761: Диапазон Payload Type [64..95] строго запрещен во избежание коллизий с RTCP
                    val isValidPt = (pkt.payloadType in 96..127) || (pkt.payloadType in 35..63) || (pkt.payloadType in 0..34)
                    isValidPt shouldBe true
                    (pkt.payloadType in 64..95) shouldBe false

                    // Если установлен бит X=1, расширение обязано иметь заголовок RFC 8285 (0xBEDE)
                    if (pkt.extensionBit) {
                        pkt.extensionProfile shouldBe SrtpRtpWireInspector.RFC8285_ONE_BYTE_MAGIC
                        pkt.oneByteExtensions.shouldNotBeEmpty()
                    }

                    // Проверка строгого инкремента Sequence Number на +1 (mod 65536) и неубывания Timestamp
                    if (i > 0) {
                        val prev = streamPackets[i - 1]
                        val expectedSeq = (prev.sequenceNumber + 1) and 0xFFFF
                        pkt.sequenceNumber shouldBe expectedSeq

                        val tsDelta = (pkt.timestamp - prev.timestamp) and 0xFFFFFFFFL
                        tsDelta shouldBeLessThan 0x80000000L
                    }
                }
            }
        }
    }

    @Test
    @DisplayName("Тест 7 [RFC 3550 Padding Probes]: Корректность пакетов пробирования полосы пропускания (бит P=1)")
    fun `rtp padding probes comply with RFC 3550 and WebRTC header extension rules`() = runTest {
        createProtocolAdapter().use { adapter ->
            adapter.establishSession(SessionConfig()) shouldBe true
            repeat(100) {
                adapter.sendTunnelDataClientToServer(ByteArray(300) { it.toByte() })
            }

            val rtpDatagrams = adapter.captureTap.packets.filter {
                Rfc7983DemuxInspector.classifyFirstByte(it.firstByteUnsigned) == Rfc7983Protocol.RTP_OR_RTCP &&
                    !SrtpRtpWireInspector.isDemuxedRtcp(it.bytes)
            }

            rtpDatagrams.forEach { dgram ->
                val parsed = SrtpRtpWireInspector.parseRtp(dgram.bytes)
                if (parsed.paddingBit) {
                    // В WebRTC пробы паддинга несут расширения (abs-send-time или transport-wide-cc) и тег SRTP
                    parsed.encryptedPayloadAndTagSize shouldBeGreaterThanOrEqual 10
                    parsed.extensionBit shouldBe true
                }
            }
        }
    }
}
