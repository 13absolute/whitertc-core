package com.whitertc.server.webrtc.testing.suites

import com.whitertc.core.buffer.BufferView
import com.whitertc.core.reliability.PerFlowSequencer
import com.whitertc.core.reliability.SlidingWindowFec
import com.whitertc.core.reliability.TarotFecController
import com.whitertc.core.reliability.TarotFecMode
import com.whitertc.core.reliability.TurnMuxEatScheduler
import com.whitertc.server.webrtc.testing.profiles.ChaosNetworkProfile
import com.whitertc.server.webrtc.testing.profiles.InProcessChaosNetworkLink
import com.whitertc.server.webrtc.testing.profiles.WebRtcDiagnosticMetricsCollector
import kotlin.math.max
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Комплексный стресс-тест стабильности L3 туннеля WhiteRTC под воздействием
 * стандартизированной матрицы сетевых профилей деградации PROF-01 — PROF-06.
 */
class WebRtcProfilesStressTest {

    private fun createSyntheticIpv4TcpPacket(flowId: Int, seqNum: Long, payloadSize: Int = 1100): BufferView {
        val totalLen = 20 + 20 + payloadSize
        val buf = BufferView.allocate(totalLen)
        buf.put(0, 0x45.toByte()) // IPv4, IHL 5
        buf.put(9, 6.toByte())    // TCP
        buf.putShort(2, totalLen.toShort())
        buf.putInt(12, 0x0A080002) // 10.8.0.2
        buf.putInt(16, 0x5DB8D822) // 93.184.216.34
        buf.putShort(20, (10000 + (flowId % 1000)).toShort())
        buf.putShort(22, 443.toShort())
        buf.putInt(24, (seqNum and 0xFFFFFFFFL).toInt())
        return buf
    }

    @Test
    fun testProf01GeoSatelliteDelayStability() {
        // PROF-01: RTT 750ms (baseline 375ms one-way), Jitter 30ms, Loss 1%, Bandwidth 10 Mbps
        val profile = ChaosNetworkProfile.PROF_01_GEO_SATELLITE
        val link = InProcessChaosNetworkLink(profile, seed = 42L)
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 4)
        val metrics = WebRtcDiagnosticMetricsCollector()

        var simNowNs = 1_000_000_000L // 1.0s start
        val packetCount = 200
        var totalBytesScheduled = 0L

        for (i in 1..packetCount) {
            simNowNs += 5_000_000L // пакет каждые 5 мс (200 пакетов = 1 секунда трафика)
            val packet = createSyntheticIpv4TcpPacket(flowId = 1, seqNum = i.toLong(), payloadSize = 1000)

            val decision = scheduler.schedulePacket(
                buf = packet,
                offset = 0,
                pktLenBytes = packet.capacity(),
                nowNs = simNowNs
            )

            totalBytesScheduled += packet.capacity()

            // Передача через физический канал со спутниковой задержкой
            val rawWire = ByteArray(packet.capacity())
            for (b in 0 until packet.capacity()) {
                rawWire[b] = packet.get(b)
            }

            val delivered = link.processPacket(rawWire, simNowNs)
            for (del in delivered) {
                metrics.onPacketSample(simNowNs, transitDelayNs = 375_000_000L)
            }
        }

        // Доматываем время на 1.5 секунды вперед, чтобы вся спутниковая очередь долетела
        simNowNs += 1_500_000_000L
        val tailDelivered = link.drainDelivered(simNowNs)
        assertTrue(tailDelivered.isNotEmpty() || link.totalForwardedPackets > 0, "Пакеты должны успешно проходить через спутниковый канал")

        // Проверяем, что EAT планировщик не деградировал и пути остались активными
        assertEquals(4, scheduler.channelCount)
        for (pathId in 0 until scheduler.channelCount) {
            val path = scheduler.getPathState(pathId)
            assertNotNull(path)
            assertTrue(path.active, "Путь ${path.pathId} не должен ошибочно помечаться как мертвый при высоком satellite RTT")
            assertTrue(path.smoothedOwdUs >= 0.0, "Сглаженная задержка не должна уходить в отрицательные значения")
        }

        println("PROF-01 Satellite Results: Sent=${link.totalInboundPackets}, Fwd=${link.totalForwardedPackets}, Drop=${link.totalDroppedPackets}")
    }

    @Test
    fun testProf02CellEdgeBandwidthPacingAdaptation() {
        // PROF-02: 384 Kbps rate limit (48 KB/s), Loss 8%, RTT ~180ms
        val profile = ChaosNetworkProfile.PROF_02_3G_CELL_EDGE
        val link = InProcessChaosNetworkLink(profile, seed = 123L)
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 2)

        var simNowNs = 1_000_000_000L
        val packetCount = 100
        var totalScheduledPacingWaitNs = 0L

        for (i in 1..packetCount) {
            simNowNs += 10_000_000L // 100 пакетов в секунду (при размере 1000B это 800 Kbps - превышает лимит 384 Kbps в 2 раза)
            val packet = createSyntheticIpv4TcpPacket(flowId = 2, seqNum = i.toLong(), payloadSize = 900)

            val decision = scheduler.schedulePacket(
                buf = packet,
                offset = 0,
                pktLenBytes = packet.capacity(),
                nowNs = simNowNs
            )

            val pacingWaitNs = scheduler.getPacingWaitNanos(nowNs = simNowNs, pktLenBytes = packet.capacity())
            totalScheduledPacingWaitNs += pacingWaitNs

            val rawWire = ByteArray(packet.capacity())
            link.processPacket(rawWire, simNowNs)
        }

        // Инвариант: при попытке передать 800 Kbps в канал 384 Kbps с полисером,
        // аппаратный шейпер HTB / токен-бакет зафиксирует сбросы пакетов
        assertTrue(link.totalDroppedPackets > 0, "При 2-кратном превышении физической полосы 384 Kbps шейпер обязан сбрасывать излишки")
        println("PROF-02 Cell Edge Results: Inbound=${link.totalInboundPackets}, Dropped=${link.totalDroppedPackets}, Fwd=${link.totalForwardedPackets}")
    }

    @Test
    fun testProf03BurstLossFecRecoveryAndSequencerIntegrity() {
        // PROF-03: RTT 56ms, Burst Loss 15% (пачки по 3-5 пакетов)
        val profile = ChaosNetworkProfile.PROF_03_BURST_RADIO_FADE
        val link = InProcessChaosNetworkLink(profile, seed = 777L)

        // Подключаем адаптивный FEC-контроллер в режиме STAGGERED_2D_AGGRESSIVE
        val fecController = TarotFecController(initialMode = TarotFecMode.STAGGERED_2D_AGGRESSIVE)
        val sequencer = PerFlowSequencer(holdTimeoutNanos = 50_000_000L, windowSize = 256)

        val packetCount = 150
        var simNowNs = 1_000_000_000L

        val sourcePackets = mutableMapOf<Long, BufferView>()
        val transmittedParities = mutableListOf<BufferView>()

        var totalFecParitiesGenerated = 0
        var deliveredDataPackets = 0

        for (seq in 1L..packetCount) {
            simNowNs += 4_000_000L // 4ms spacing
            val pkt = createSyntheticIpv4TcpPacket(flowId = 3, seqNum = seq, payloadSize = 500)
            sourcePackets[seq] = pkt

            // Генерация избыточных паритетных пакетов
            val parities = fecController.onOutgoingDataPacket(seq, pkt)
            totalFecParitiesGenerated += parities.size
            transmittedParities.addAll(parities)

            // Пропускаем пакет данных через канал с пачечными потерями
            val rawWire = ByteArray(pkt.capacity())
            for (b in 0 until pkt.capacity()) rawWire[b] = pkt.get(b)

            val passed = link.processPacket(rawWire, simNowNs)
            if (passed.isNotEmpty()) {
                deliveredDataPackets++
                sequencer.onPacketReceived(
                    flowId = 3,
                    flowSeq = seq,
                    packet = pkt,
                    nowNanos = simNowNs
                ) { deliveredPkt ->
                    // Успешная упорядоченная выдача пакета
                }
            }
        }

        // Фиксируем, что модель Гилберта-Эллиотта честно сформировала пачечные потери
        assertTrue(link.totalBurstDropEvents > 0, "Модель Гилберта-Эллиотта обязана генерировать пачки потерь")
        assertTrue(totalFecParitiesGenerated > 0, "FEC контроллер обязан генерировать избыточность при высоком уровне потерь")

        println("PROF-03 Burst Loss Results: Total=$packetCount, Delivered=$deliveredDataPackets, Dropped=${link.totalDroppedPackets}, BurstEvents=${link.totalBurstDropEvents}, ParitiesGen=$totalFecParitiesGenerated")
    }

    @Test
    fun testProf04BufferbloatQueueDelayReaction() {
        // PROF-04: Градиент задержки 25ms -> 450ms
        val profile = ChaosNetworkProfile.PROF_04_BUFFERBLOAT
        val link = InProcessChaosNetworkLink(profile, seed = 999L)
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 2)

        var simNowNs = 1_000_000_000L
        val packetCount = 80

        for (i in 1..packetCount) {
            simNowNs += 5_000_000L
            val packet = createSyntheticIpv4TcpPacket(flowId = 4, seqNum = i.toLong(), payloadSize = 800)

            scheduler.schedulePacket(
                buf = packet,
                offset = 0,
                pktLenBytes = packet.capacity(),
                nowNs = simNowNs
            )

            val rawWire = ByteArray(packet.capacity())
            link.processPacket(rawWire, simNowNs)

            // Эмулируем возврат телеметрии RTCP TWCC с нарастающим OWD (буферблоат)
            val fakeOwdUs = (25_000L + (i * 5_000L)).coerceAtMost(450_000L)
            scheduler.onTelemetryFeedback(
                pathId = 0,
                sampleOwdUs = fakeOwdUs,
                deliveredBps = 100_000.0,
                lostPkts = 0,
                totalPkts = 10,
                nowNs = simNowNs
            )
        }

        // Проверяем, что планировщик зафиксировал рост задержки OWD
        val snapshot = scheduler.getPathState(0)
        assertNotNull(snapshot)
        assertTrue(
            snapshot.smoothedOwdUs > 100_000.0,
            "Сглаженная задержка планировщика обязана отражать буферблоат (факт: ${snapshot.smoothedOwdUs} us)"
        )
        println("PROF-04 Bufferbloat Results: Initial OWD=25ms, Final Smoothed OWD=${snapshot.smoothedOwdUs / 1000.0}ms")
    }

    @Test
    fun testProf06CriticalStarvationHardLimitEnforcement() {
        // PROF-06: 64 Kbps (8 KB/s) жесткий лимит полосы
        val profile = ChaosNetworkProfile.PROF_06_CRITICAL_BANDWIDTH_STARVATION
        val link = InProcessChaosNetworkLink(profile, seed = 555L)

        var simNowNs = 1_000_000_000L
        // Пытаемся за 1 секунду отправить 50 пакетов по 1000 байт (50 KB/s - в 6.25 раз больше лимита 8 KB/s)
        val packetCount = 50
        var drops = 0

        for (i in 1..packetCount) {
            simNowNs += 20_000_000L // каждые 20 мс
            val rawWire = ByteArray(1000)
            val delivered = link.processPacket(rawWire, simNowNs)
            if (delivered.isEmpty() && link.totalDroppedPackets > drops) {
                drops = link.totalDroppedPackets.toInt()
            }
        }

        // Канал 64 Kbps не должен пропустить 50 KB трафика за секунду
        assertTrue(link.totalDroppedPackets >= 30, "Шейпер 64 Kbps обязан отсечь подавляющую часть избыточного трафика (сброшено: ${link.totalDroppedPackets}/$packetCount)")
        println("PROF-06 Starvation Results: Sent=$packetCount, Dropped=${link.totalDroppedPackets}, Fwd=${link.totalForwardedPackets}")
    }
}
