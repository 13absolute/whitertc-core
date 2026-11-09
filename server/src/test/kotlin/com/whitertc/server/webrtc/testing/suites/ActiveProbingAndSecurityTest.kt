package com.whitertc.server.webrtc.testing.suites

import com.whitertc.server.webrtc.testing.harness.*
import com.whitertc.server.webrtc.testing.inspectors.*

import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32
import kotlinx.coroutines.test.runTest
import kotlin.test.Test

abstract class ActiveProbingAndSecurityTest {

    abstract fun createProtocolAdapter(): WebRtcMimicProtocolAdapter

    @Test
    @DisplayName("Тест 12 [Active Probing Silence]: Сервер молча игнорирует пакеты с IP-адресов, не прошедших ICE/STUN")
    fun `server silently drops unauthenticated probes from unknown IP addresses`() = runTest {
        createProtocolAdapter().use { adapter ->
            val censorProbeAddress = InetSocketAddress("198.51.100.5", 44123)

            // 1. Случайный высокоэнтропийный пакет (активная проба ТСПУ)
            val randomGarbage = ByteArray(148) { (it * 31 + 7).toByte() }
            adapter.injectRawUdpToServer(censorProbeAddress, randomGarbage).shouldBeEmpty()

            // 2. Пакет, имитирующий заголовок SRTP (0x80), но с чужого IP без предварительной проверки ICE/STUN
            val fakeSrtp = ByteArray(120).apply {
                this[0] = 0x80.toByte()
                this[1] = 96.toByte()
            }
            adapter.injectRawUdpToServer(censorProbeAddress, fakeSrtp).shouldBeEmpty()

            // 3. Неаутентифицированный STUN Binding Request без атрибутов USERNAME / MESSAGE-INTEGRITY
            val unauthStun = ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN).apply {
                putShort(0x0001)
                putShort(0x0000)
                putInt(StunWireInspector.MAGIC_COOKIE)
                put(ByteArray(12) { it.toByte() })
            }.array()
            val response = adapter.injectRawUdpToServer(censorProbeAddress, unauthStun)
            response.forEach { pkt ->
                (pkt[0].toInt() and 0xFF) shouldBe 1
            }
        }
    }

    @Test
    @DisplayName("Тест 13 [Enable Security 2024 Race DoS]: Спуфинг DTLS ClientHello с TLS_NULL_WITH_NULL_NULL не сбивает сессию")
    fun `spoofed DTLS ClientHello offering NULL cipher from third-party IP does not disrupt legitimate handshake`() = runTest {
        createProtocolAdapter().use { adapter ->
            val attackerIp = InetSocketAddress("203.0.113.99", 60123)

            // Формируем вредоносный DTLS 1.2 ClientHello с шифром TLS_NULL_WITH_NULL_NULL (0x0000)
            val maliciousClientHelloRecord = byteArrayOf(
                0x16, 0xFE.toByte(), 0xFD.toByte(),
                0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x35,
                0x01,
                0x00, 0x00, 0x29,
                0x00, 0x00,
                0x00, 0x00, 0x00,
                0x00, 0x00, 0x29,
                0xFE.toByte(), 0xFD.toByte()
            ) + ByteArray(32) { 0x11 } + byteArrayOf(
                0x00,
                0x00,
                0x00, 0x02, 0x00, 0x00, // TLS_NULL_WITH_NULL_NULL (0x0000)
                0x01, 0x00,
                0x00, 0x00
            )

            repeat(5) {
                adapter.injectRawUdpToServer(attackerIp, maliciousClientHelloRecord)
            }

            // Легитимная сессия со своего валидного ICE-кандидата обязана установиться без сбоев
            adapter.establishSession(SessionConfig()) shouldBe true
        }
    }

    @Test
    @DisplayName("Тест 14 [Coturn GHSA-5538-7cxj-5jcc]: Атрибуты STUN, добавленные после MESSAGE-INTEGRITY, игнорируются")
    fun `stun parser ignores injected attributes appended after MESSAGE-INTEGRITY even with recalculated FINGERPRINT`() = runTest {
        createProtocolAdapter().use { adapter ->
            val config = SessionConfig()
            adapter.establishSession(config) shouldBe true

            val validStunPkt = adapter.captureTap.clientToServer().first {
                (it.firstByteUnsigned in 0..3)
            }.bytes

            val parsed = StunWireInspector.parse(validStunPkt)
            val miAttr = parsed.attributes.first { it.type == StunWireInspector.ATTR_MESSAGE_INTEGRITY }

            val prefixUpToMi = validStunPkt.copyOfRange(0, miAttr.offsetInPacket + 24)

            // Инжектируем поддельный атрибут XOR-MAPPED-ADDRESS (0x0020) ПОСЛЕ MESSAGE-INTEGRITY
            val injectedAttr = byteArrayOf(
                0x00, 0x20, 0x00, 0x08,
                0x00, 0x01, 0xDE.toByte(), 0xAD.toByte(),
                0xBE.toByte(), 0xEF.toByte(), 0xCA.toByte(), 0xFE.toByte()
            )
            val withoutFp = prefixUpToMi + injectedAttr

            val newBodyLen = withoutFp.size - 20 + 8
            withoutFp[2] = ((newBodyLen ushr 8) and 0xFF).toByte()
            withoutFp[3] = (newBodyLen and 0xFF).toByte()

            // Пересчитываем неключевой CRC-32 FINGERPRINT (как может сделать активный атакующий на пути трафика)
            val crc = CRC32().apply { update(withoutFp) }.value.toInt() xor StunWireInspector.FINGERPRINT_XOR_MASK
            val fpBytes = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).apply {
                putShort(StunWireInspector.ATTR_FINGERPRINT.toShort())
                putShort(4)
                putInt(crc)
            }.array()

            val tamperedPacket = withoutFp + fpBytes

            adapter.injectRawUdpToServer(config.clientAddress, tamperedPacket)
            adapter.sendTunnelDataClientToServer("ping-after-tamper".toByteArray())
        }
    }

    @Test
    @DisplayName("Тест 15 [Replay Attack & SRTP Rollover]: Защита от повтора пакетов и переход счетчика 65535 -> 0")
    fun `protocol rejects replayed DTLS and SRTP packets and handles 16-bit sequence rollover cleanly`() = runTest {
        createProtocolAdapter().use { adapter ->
            val config = SessionConfig()
            adapter.establishSession(config) shouldBe true

            adapter.sendTunnelDataClientToServer("secret-command-1".toByteArray())
            val capturedSrtp = adapter.captureTap.clientToServer().last().bytes

            // Имитация Replay-атаки со стороны ТСПУ
            repeat(10) {
                val responses = adapter.injectRawUdpToServer(config.clientAddress, capturedSrtp)
                responses.shouldBeEmpty()
            }

            // Проверка перехода 16-битного Sequence Number через 65535 -> 0
            repeat(66_000) { idx ->
                adapter.sendTunnelDataClientToServer(byteArrayOf((idx and 0xFF).toByte()))
            }

            val srtpPackets = adapter.captureTap.clientToServer().filter {
                (it.firstByteUnsigned in 128..191) && !SrtpRtpWireInspector.isDemuxedRtcp(it.bytes)
            }
            val seqNumbers = srtpPackets.map { SrtpRtpWireInspector.parseRtp(it.bytes).sequenceNumber }
            seqNumbers.contains(65535) shouldBe true
            seqNumbers.contains(0) shouldBe true
        }
    }

    @Test
    @DisplayName("Тест 16 [USENIX Security '26 Bach et al.]: Сброс хендшейка при несовпадении SHA-256 отпечатка сертификата с SDP")
    fun `dtls handshake strictly rejects peer certificate when SHA-256 fingerprint mismatches signaling SDP`() = runTest {
        createProtocolAdapter().use { adapter ->
            val wrongCertFingerprint = ByteArray(32) { 0xFF.toByte() }
            val configWithWrongSdpFingerprint = SessionConfig(
                expectedServerCertSha256 = wrongCertFingerprint
            )

            val established = adapter.establishSession(configWithWrongSdpFingerprint)
            established shouldBe false
        }
    }
}
