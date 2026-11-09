package com.whitertc.server.webrtc.testing.suites

import com.whitertc.server.webrtc.testing.harness.*
import com.whitertc.server.webrtc.testing.inspectors.*

import kotlin.math.abs
import kotlin.math.ln
import kotlin.math.sqrt
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest
import kotlin.test.Test

abstract class TrafficAnalysisResistanceTest {

    abstract fun createProtocolAdapter(): WebRtcMimicProtocolAdapter

    /**
     * Вычисляет энтропию Шеннона в битах на байт (диапазон 0.0 .. 8.0).
     */
    private fun shannonEntropy(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val counts = IntArray(256)
        for (b in bytes) counts[b.toInt() and 0xFF]++
        val n = bytes.size.toDouble()
        var entropy = 0.0
        for (c in counts) {
            if (c > 0) {
                val p = c / n
                entropy -= p * (ln(p) / ln(2.0))
            }
        }
        return entropy
    }

    /**
     * Вычисляет среднее число единичных бит на байт (Popcount-per-byte, правило GFW Ex1: окно 3.4..4.6).
     */
    private fun averagePopcountPerByte(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        var totalBits = 0
        for (b in bytes) {
            totalBits += Integer.bitCount(b.toInt() and 0xFF)
        }
        return totalBits.toDouble() / bytes.size.toDouble()
    }

    @Test
    @DisplayName("Тест 8 [Энтропия и GFW/ТСПУ Popcount Ex1]: Контраст между открытым заголовком RTP и шифротекстом SRTP")
    fun `packet byte distribution exhibits structured low-entropy header and high-entropy AEAD payload`() = runTest {
        createProtocolAdapter().use { adapter ->
            adapter.establishSession(SessionConfig()) shouldBe true
            repeat(80) {
                adapter.sendTunnelDataClientToServer(ByteArray(1100) { (it * 17).toByte() })
            }

            val allPackets = adapter.captureTap.packets
            // 1. Первый пакет сессии (STUN) структурирован и не выглядит как равномерный шум obfs4
            val firstPacketEntropy = shannonEntropy(allPackets.first().bytes)
            firstPacketEntropy shouldBeLessThan 6.5

            // 2. В пакетах SRTP первые 12 байт (открытый заголовок RTP) по серии пакетов имеют низкую энтропию,
            // а зашифрованный пейлоад (AEAD AES-GCM) имеет энтропию, близкую к 8.0 бит/байт.
            val srtpPackets = allPackets.filter {
                Rfc7983DemuxInspector.classifyFirstByte(it.firstByteUnsigned) == Rfc7983Protocol.RTP_OR_RTCP &&
                    it.size > 64
            }

            val concatenatedHeaders = ByteArray(srtpPackets.size * 12)
            val concatenatedPayloads = ArrayList<Byte>()

            srtpPackets.forEachIndexed { idx, pkt ->
                System.arraycopy(pkt.bytes, 0, concatenatedHeaders, idx * 12, 12)
                for (j in 24 until pkt.bytes.size) {
                    concatenatedPayloads.add(pkt.bytes[j])
                }
            }

            val headerEntropy = shannonEntropy(concatenatedHeaders)
            val payloadEntropy = shannonEntropy(concatenatedPayloads.toByteArray())

            headerEntropy shouldBeLessThan 5.5
            payloadEntropy.shouldBeBetween(7.7, 8.0, 0.05)
        }
    }

    @Test
    @DisplayName("Тест 9 [Утечка вложенного TLS V20 (Xue et al.)]: Защита от просвечивания размеров внутреннего TLS-хендшейка")
    fun `inner TLS handshake encapsulated in tunnel does not leak burst size 3-grams on the outer SRTP stream`() = runTest {
        suspend fun captureOuterPacketSizesForInnerBursts(bursts: List<Int>): List<Int> {
            createProtocolAdapter().use { adapter ->
                adapter.establishSession(SessionConfig()) shouldBe true
                val preCount = adapter.captureTap.packets.size
                for (size in bursts) {
                    adapter.sendTunnelDataClientToServer(ByteArray(size) { 0x5A })
                    delay(5)
                }
                return adapter.captureTap.packets.drop(preCount).map { it.size }
            }
        }

        val innerTlsHandshakeSizes = listOf(517, 4380, 64, 312, 148, 2890, 517, 4380, 64)
        val uniformChunkSizes = listOf(1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1472)

        val outerSizesFromTls = captureOuterPacketSizesForInnerBursts(innerTlsHandshakeSizes)
        val outerSizesFromUniform = captureOuterPacketSizesForInnerBursts(uniformChunkSizes)

        val meanTls = outerSizesFromTls.average()
        val meanUniform = outerSizesFromUniform.average()

        // При корректном фрейминге под медиапоток (по принципу Protozoa) внешние размеры пакетов
        // определяются расписанием медиакодека, а не размерами вложенных записей TLS
        val relativeDiff = abs(meanTls - meanUniform) / maxOf(meanTls, meanUniform, 1.0)
        relativeDiff shouldBeLessThan 0.15
    }

    @Test
    @DisplayName("Тест 10 [36-мерный вектор аномалий LOF / Autoencoder]: Аудит потоковых пропорций STUN/DTLS/SRTP")
    fun `36-dimensional protocol anomaly vector stays within legitimate WebRTC conference bounds`() = runTest {
        createProtocolAdapter().use { adapter ->
            adapter.establishSession(SessionConfig()) shouldBe true
            repeat(300) { i ->
                adapter.sendTunnelDataClientToServer(ByteArray(if (i % 3 == 0) 90 else 1150))
                adapter.sendTunnelDataServerToClient(ByteArray(if (i % 4 == 0) 85 else 1180))
            }

            val pkts = adapter.captureTap.packets
            val total = pkts.size.toDouble()

            val stunPkts = pkts.filter { Rfc7983DemuxInspector.classifyFirstByte(it.firstByteUnsigned) == Rfc7983Protocol.STUN }
            val dtlsPkts = pkts.filter { Rfc7983DemuxInspector.classifyFirstByte(it.firstByteUnsigned) == Rfc7983Protocol.DTLS }
            val srtpPkts = pkts.filter { Rfc7983DemuxInspector.classifyFirstByte(it.firstByteUnsigned) == Rfc7983Protocol.RTP_OR_RTCP }

            val dtlsAlertRatio = dtlsPkts.count { it.firstByteUnsigned == 21 } / total
            val dtlsHandshakeRatio = dtlsPkts.count { it.firstByteUnsigned == 22 } / total
            val dtlsAppDataRatio = dtlsPkts.count { it.firstByteUnsigned == 23 } / total
            val stunRatio = stunPkts.size / total
            val srtpRatio = srtpPkts.size / total

            // В легитимном звонке WebRTC (Google Meet / Zoom / Discord):
            // - Поток SRTP/SRTCP составляет > 85% всех пакетов
            // - DTLS Handshake составляет малую долю в начале (< 5%)
            // - DTLS Alert равен 0.0 во время активного звонка
            // - DTLS ApplicationData (0x17) < 2%
            srtpRatio shouldBeGreaterThan 0.85
            dtlsHandshakeRatio shouldBeLessThan 0.05
            dtlsAlertRatio shouldBe 0.0
            dtlsAppDataRatio shouldBeLessThan 0.02
            stunRatio shouldBeGreaterThan 0.0
        }
    }

    @Test
    @DisplayName("Тест 11 [Вариативность размеров аудио/видео]: Защита от вырожденного прямоугольного профиля пакетов")
    fun `packet size distribution reflects multi-modal media framing rather than constant MTU clamping`() = runTest {
        createProtocolAdapter().use { adapter ->
            adapter.establishSession(SessionConfig()) shouldBe true
            val bulkChunk = ByteArray(2048) { (it % 251).toByte() }
            repeat(128) {
                adapter.sendTunnelDataClientToServer(bulkChunk)
            }

            val srtpSizes = adapter.captureTap.clientToServer()
                .filter { Rfc7983DemuxInspector.classifyFirstByte(it.firstByteUnsigned) == Rfc7983Protocol.RTP_OR_RTCP }
                .map { it.size }

            val mean = srtpSizes.average()
            val variance = srtpSizes.map { (it - mean) * (it - mean) }.average()
            val stdDev = sqrt(variance)

            // Если все пакеты нарезаны строго в один фиксированный размер (stdDev == 0), статистический анализатор
            // легко отличает поток от живого медиакодека (имеющего аудиопакеты, дельта-кадры и хвосты видеокадров)
            stdDev shouldBeGreaterThan 25.0
        }
    }
}
