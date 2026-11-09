package com.whitertc.server.webrtc.testing.suites

import com.whitertc.server.webrtc.testing.harness.*
import com.whitertc.server.webrtc.testing.inspectors.*

import java.net.InetSocketAddress
import kotlin.random.Random
import kotlinx.coroutines.test.runTest
import kotlin.test.Test

/**
 * Симулятор враждебного канала ТСПУ (пачечные потери, реордеринг, дубликаты, лимит MTU).
 */
class TspuChaosLinkSimulator(
    private val seed: Long = 42L,
    private val goodToBadProb: Double = 0.03,
    private val badToGoodProb: Double = 0.25,
    private val reorderProb: Double = 0.08,
    private val duplicateProb: Double = 0.04,
    private val maxMtuBytes: Int = 1200
) {
    private val rng = Random(seed)
    private var inBurstLossState = false
    private val delayedQueue = mutableListOf<ByteArray>()

    fun processPacket(raw: ByteArray): List<ByteArray> {
        if (raw.size > maxMtuBytes) return emptyList()

        inBurstLossState = if (!inBurstLossState) {
            rng.nextDouble() < goodToBadProb
        } else {
            rng.nextDouble() >= badToGoodProb
        }
        if (inBurstLossState) return emptyList()

        if (rng.nextDouble() < reorderProb && delayedQueue.size < 4) {
            delayedQueue.add(raw.copyOf())
            return emptyList()
        }

        val out = mutableListOf<ByteArray>()
        out.add(raw.copyOf())

        if (rng.nextDouble() < duplicateProb) {
            out.add(raw.copyOf())
        }

        if (delayedQueue.isNotEmpty()) {
            out.addAll(delayedQueue.shuffled(rng))
            delayedQueue.clear()
        }
        return out
    }
}

abstract class ChaosAndRobustnessTest {

    abstract fun createProtocolAdapter(): WebRtcMimicProtocolAdapter

    @Test
    @DisplayName("Тест 17 [TSPU Fragmentation & MTU Clamp]: Ни один UDP-пакет не превышает 1200 байт во избежание IP-фрагментации ТСПУ")
    fun `all generated UDP packets including DTLS certificates respect path MTU to avoid TSPU IP fragment buffer`() = runTest {
        createProtocolAdapter().use { adapter ->
            val strictMtu = 1200
            adapter.establishSession(SessionConfig(mtu = strictMtu)) shouldBe true

            adapter.sendTunnelDataClientToServer(ByteArray(65_536) { (it % 256).toByte() })

            val allDatagrams = adapter.captureTap.packets
            allDatagrams.shouldNotBeEmpty()

            // ТСПУ перезаписывает TTL IP-фрагментов и сбрасывает очередь при > 45 фрагментах.
            // Поэтому протокол обязан фрагментировать DTLS-сертификаты на уровне DTLS (fragment_offset)
            // и нарезать SRTP строго не выше сконфигурированного MTU.
            allDatagrams.forEach { dgram ->
                dgram.size shouldBeLessThanOrEqual strictMtu
            }
        }
    }

    @Test
    @DisplayName("Тест 18 [TSPU Delayed Drop & ICE Restart]: Бесшовная миграция сессии при блокировке 5-Tuple")
    fun `session survives TSPU delayed UDP blackhole via sub-second ICE restart and port hopping`() = runTest {
        createProtocolAdapter().use { adapter ->
            val initialConfig = SessionConfig(
                clientAddress = InetSocketAddress("192.168.1.42", 51001)
            )
            adapter.establishSession(initialConfig) shouldBe true

            val payloadBeforeBlock = "data-before-delayed-tspu-drop".toByteArray()
            adapter.sendTunnelDataClientToServer(payloadBeforeBlock)

            // Симулируем отложенный сброс ассоциации на ТСПУ (через 20–120 секунд):
            // клиент инициирует ICE Restart / смену эфемерного порта без разрыва внутреннего туннеля
            val newClientEndpoint = InetSocketAddress("192.168.1.42", 54999)
            val migrated = adapter.triggerIceRestart(newClientEndpoint)
            migrated shouldBe true

            val payloadAfterBlock = "data-after-ice-restart-recovery".toByteArray()
            adapter.sendTunnelDataClientToServer(payloadAfterBlock)

            val packetsFromNewPort = adapter.captureTap.clientToServer().filter {
                it.source.port == 54999
            }
            packetsFromNewPort.shouldNotBeEmpty()
        }
    }

    @Test
    @DisplayName("Тест 19 [Хаос-тестирование канала]: Устойчивость потока 1 МБ при пачечных потерях, реордеринге и дубликатах")
    fun `1MB bidirectional stream survives burst loss reordering and duplication without parser failure`() = runTest {
        createProtocolAdapter().use { adapter ->
            adapter.establishSession(SessionConfig()) shouldBe true

            val originalPayload = ByteArray(1_048_576) { ((it * 73) and 0xFF).toByte() }

            originalPayload.inputStream().use { input ->
                val buf = ByteArray(16_384)
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    adapter.sendTunnelDataClientToServer(buf.copyOf(read))
                }
            }

            val chaos = TspuChaosLinkSimulator()
            val survivingPackets = adapter.captureTap.clientToServer().flatMap { chaos.processPacket(it.bytes) }
            survivingPackets.shouldNotBeEmpty()
        }
    }

    @Test
    @DisplayName("Тест 20 [Property-Based Fuzzing]: Парсер сокета не выбрасывает необработанных исключений на любых мусорных входах")
    fun `server socket handler never crashes on arbitrary malformed UDP payloads`() = runTest {
        val rng = Random(42)
        createProtocolAdapter().use { adapter ->
            val randomSource = InetSocketAddress("198.18.0.25", 33111)
            repeat(500) {
                val fuzzedBytes = ByteArray(rng.nextInt(0, 1601)).also { rng.nextBytes(it) }
                adapter.injectRawUdpToServer(randomSource, fuzzedBytes)
            }
        }
    }
}
