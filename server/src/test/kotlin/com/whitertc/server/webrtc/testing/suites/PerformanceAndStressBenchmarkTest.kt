package com.whitertc.server.webrtc.testing.suites

import com.whitertc.server.webrtc.testing.harness.*
import com.whitertc.server.webrtc.testing.inspectors.*

import java.lang.management.ManagementFactory
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.system.measureNanoTime
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.test.runTest
import kotlin.test.Test

abstract class PerformanceAndStressBenchmarkTest {

    abstract fun createProtocolAdapter(): WebRtcMimicProtocolAdapter

    @Test
    @DisplayName("Тест 21 [Пропускная способность и Оверхед]: Скорость прокачки 100 МБ и доля служебных заголовков SRTP")
    fun `sustained 100MB throughput benchmark and wire overhead calculation`() = runTest {
        createProtocolAdapter().use { adapter ->
            adapter.establishSession(SessionConfig()) shouldBe true
            adapter.captureTap.clear()

            val chunkSize = 1024
            val totalChunks = 100_000
            val payload = ByteArray(chunkSize) { (it and 0xFF).toByte() }

            repeat(10_000) {
                adapter.sendTunnelDataClientToServer(payload)
            }
            adapter.captureTap.clear()

            val elapsedNanos = measureNanoTime {
                repeat(totalChunks) {
                    adapter.sendTunnelDataClientToServer(payload)
                }
            }

            val totalPlaintextBytes = totalChunks.toLong() * chunkSize.toLong()
            val totalWireBytes = adapter.captureTap.clientToServer().sumOf { it.size.toLong() }

            val seconds = elapsedNanos / 1_000_000_000.0
            val goodputMbps = (totalPlaintextBytes * 8.0) / (seconds * 1_000_000.0)
            val wireThroughputMbps = (totalWireBytes * 8.0) / (seconds * 1_000_000.0)
            val pps = totalChunks / seconds
            val overheadPercent = ((totalWireBytes - totalPlaintextBytes).toDouble() / totalPlaintextBytes.toDouble()) * 100.0

            println(
                """
                === РЕЗУЛЬТАТЫ БЕНЧМАРКА СКОРОСТИ ===
                Полезный Goodput:       ${"%.2f".format(goodputMbps)} Мбит/с
                Скорость на проводе:    ${"%.2f".format(wireThroughputMbps)} Мбит/с
                Пакетная скорость:      ${"%.0f".format(pps)} пакетов/с
                Оверхед заголовков:     ${"%.2f".format(overheadPercent)}%
                ======================================
                """.trimIndent()
            )

            overheadPercent shouldBeLessThan 8.0
            goodputMbps shouldBeGreaterThan 100.0
        }
    }

    @Test
    @DisplayName("Тест 22 [Хвостовые задержки P50 / P95 / P99 / P99.9]: Отсутствие фризов при кодировании и шифровании")
    fun `per-packet encode and encrypt tail latency p99 stays within real-time WebRTC budget`() = runTest {
        createProtocolAdapter().use { adapter ->
            adapter.establishSession(SessionConfig()) shouldBe true
            val payload = ByteArray(1100) { 0x3C }

            repeat(5_000) { adapter.sendTunnelDataClientToServer(payload) }
            adapter.captureTap.clear()

            val samples = 50_000
            val latenciesMicros = DoubleArray(samples)

            for (i in 0 until samples) {
                val ns = measureNanoTime {
                    adapter.sendTunnelDataClientToServer(payload)
                }
                latenciesMicros[i] = ns / 1_000.0
            }

            latenciesMicros.sort()
            val p50 = latenciesMicros[(samples * 0.50).toInt()]
            val p95 = latenciesMicros[(samples * 0.95).toInt()]
            val p99 = latenciesMicros[(samples * 0.99).toInt()]
            val p999 = latenciesMicros[(samples * 0.999).toInt()]

            println(
                "Задержка упаковки пакета (мкс): p50=${"%.2f".format(p50)}, p95=${"%.2f".format(p95)}, " +
                    "p99=${"%.2f".format(p99)}, p99.9=${"%.2f".format(p999)}"
            )

            p99 shouldBeLessThan 250.0
        }
    }

    @Test
    @DisplayName("Тест 23 [Конкурентный стресс-тест]: 200 одновременных сессий в корутинах без взаимных блокировок")
    fun `200 concurrent client sessions establish handshakes and stream media without race conditions`() = runTest(timeout = 180.seconds) {
        val concurrentSessions = 200
        val errors = ConcurrentLinkedQueue<Throwable>()

        coroutineScope {
            val jobs = (1..concurrentSessions).map { sessionIdx ->
                async(Dispatchers.Default) {
                    try {
                        createProtocolAdapter().use { adapter ->
                            val cfg = SessionConfig(
                                clientAddress = InetSocketAddress("10.0.${sessionIdx / 250}.${sessionIdx % 250 + 1}", 40000 + sessionIdx)
                            )
                            val ok = adapter.establishSession(cfg)
                            if (!ok) error("Не удалось установить сессию #$sessionIdx")
                            repeat(25) { pktIdx ->
                                adapter.sendTunnelDataClientToServer(ByteArray(512) { (sessionIdx + pktIdx).toByte() })
                            }
                        }
                    } catch (t: Throwable) {
                        errors.add(t)
                    }
                }
            }
            jobs.awaitAll()
        }

        if (errors.isNotEmpty()) {
            println("=== TEST 23 ERRORS (${errors.size}) ===")
            errors.take(3).forEach {
                println("Error: ${it.message}")
                it.printStackTrace()
            }
        }
        errors.isEmpty() shouldBe true
    }

    @Test
    @DisplayName("Тест 24 [Детектор утечек памяти]: Стабильность кучи после 200 000 циклов шифрования")
    fun `sustained packet processing does not leak JVM heap or off-heap buffers`() = runTest {
        createProtocolAdapter().use { adapter ->
            adapter.establishSession(SessionConfig()) shouldBe true
            val payload = ByteArray(1024) { 0x7F }

            val memoryBean = ManagementFactory.getMemoryMXBean()
            System.gc()
            val baselineHeapBytes = memoryBean.heapMemoryUsage.used

            repeat(200) {
                repeat(1_000) {
                    adapter.sendTunnelDataClientToServer(payload)
                }
                adapter.captureTap.clear()
            }

            System.gc()
            val finalHeapBytes = memoryBean.heapMemoryUsage.used
            val heapGrowthMb = (finalHeapBytes - baselineHeapBytes).toDouble() / (1024.0 * 1024.0)

            println("Прирост используемой памяти кучи после 200 000 пакетов: ${"%.2f".format(heapGrowthMb)} МБ")
            heapGrowthMb shouldBeLessThan 25.0
        }
    }
}
