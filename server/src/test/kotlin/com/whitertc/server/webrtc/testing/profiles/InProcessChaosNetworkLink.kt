package com.whitertc.server.webrtc.testing.profiles

import java.util.PriorityQueue
import kotlin.math.max
import kotlin.math.min
import kotlin.random.Random

/**
 * Высокоточный программный симулятор физического канала связи с дискретным наносекундным таймингом.
 *
 * Воспроизводит:
 * - Базовую задержку + Гауссово нормальное распределение стохастического джиттера.
 * - Двухсостоятельную модель Гилберта-Эллиотта для коррелированных пачечных потерь (burst loss).
 * - Очередь реордеринга дейтаграмм (нарушение порядка прибытия) и дубликаты.
 * - Аппаратный токен-бакет (эмуляция Linux HTB qdisc) с ограничением скорости и лимитом всплеска.
 * - Динамическое переключение профилей деградации сети (PROF-01 — PROF-07).
 */
class InProcessChaosNetworkLink(
    initialProfile: ChaosNetworkProfile = ChaosNetworkProfile.PROF_07_SOAK_TEST,
    private val seed: Long = 1337L
) {
    private val rng = Random(seed)

    @Volatile
    var currentProfile: ChaosNetworkProfile = initialProfile
        private set

    @Volatile
    var isBlackhole: Boolean = false // 100% обрыв для эмуляции хэндовера / аварии сокета

    // Состояние токен-бакета (HTB)
    private var tokenBucketBytes: Double = 65_536.0
    private var lastBucketRefillNs: Long = 0L

    // Состояние модели Гилберта-Эллиотта для пачечных потерь
    private var inBadState: Boolean = false
    private var remainingBurstDrop: Int = 0

    // Буферблоат: виртуальная очередь промежуточного маршрутизатора
    private var queueDelayBufferNs: Long = 0L

    // Приоритетная очередь доставки пакетов по времени
    data class ScheduledPacket(
        val deliverAtNs: Long,
        val packetId: Long,
        val payload: ByteArray
    ) : Comparable<ScheduledPacket> {
        override fun compareTo(other: ScheduledPacket): Int {
            val cmp = deliverAtNs.compareTo(other.deliverAtNs)
            return if (cmp != 0) cmp else packetId.compareTo(other.packetId)
        }
    }

    private val deliveryQueue = PriorityQueue<ScheduledPacket>()
    private var packetIdGen: Long = 0L

    // Счетчики телеметрии канала
    var totalInboundPackets: Long = 0L
        private set
    var totalForwardedPackets: Long = 0L
        private set
    var totalDroppedPackets: Long = 0L
        private set
    var totalBurstDropEvents: Long = 0L
        private set
    var totalReorderedPackets: Long = 0L
        private set
    var totalDuplicatePackets: Long = 0L
        private set

    fun switchProfile(profile: ChaosNetworkProfile) {
        currentProfile = profile
        isBlackhole = false
        inBadState = false
        remainingBurstDrop = 0
        // Реинициализация токен-бакета под новый профиль
        val rateBps = (profile.rateLimitKbps ?: 10_000) * 1000 / 8.0
        tokenBucketBytes = min(tokenBucketBytes, rateBps * 0.1) // 100ms burst cap
    }

    fun applyBlackhole(enabled: Boolean) {
        isBlackhole = enabled
    }

    /**
     * Обрабатывает исходящий пакет в виртуальный канал в момент времени [nowNs].
     * Возвращает список пакетов, готовых к немедленной выдаче из очереди доставки на момент [nowNs].
     */
    @Synchronized
    fun processPacket(
        payload: ByteArray,
        nowNs: Long
    ): List<ByteArray> {
        totalInboundPackets++

        if (isBlackhole) {
            totalDroppedPackets++
            return drainDelivered(nowNs)
        }

        val prof = currentProfile

        // 1. Проверка токен-бакета (шейпинг полосы)
        if (prof.rateLimitKbps != null) {
            val rateBytesPerSec = prof.rateLimitKbps * 1000.0 / 8.0
            val maxBurst = max(10_500.0, rateBytesPerSec * 0.05) // минимум 10.5 KB burst

            if (lastBucketRefillNs == 0L) {
                lastBucketRefillNs = nowNs
                tokenBucketBytes = maxBurst
            } else {
                val elapsedSec = max(0L, nowNs - lastBucketRefillNs) / 1_000_000_000.0
                lastBucketRefillNs = nowNs
                tokenBucketBytes = min(maxBurst, tokenBucketBytes + elapsedSec * rateBytesPerSec)
            }

            if (tokenBucketBytes < payload.size) {
                // Дроп по переполнению очереди (tail-drop полисера)
                totalDroppedPackets++
                return drainDelivered(nowNs)
            }
            tokenBucketBytes -= payload.size
        }

        // 2. Модель пачечных потерь (Гилберт-Эллиотт)
        val shouldDrop = evaluateLoss(prof)
        if (shouldDrop) {
            totalDroppedPackets++
            return drainDelivered(nowNs)
        }

        // 3. Расчет задержки и стохастического джиттера (аппроксимация нормального распределения Бокса-Мюллера)
        val jitterMs = if (prof.jitterMs > 0) {
            // Box-Muller transform
            val u1 = max(0.00001, rng.nextDouble())
            val u2 = rng.nextDouble()
            val z = kotlin.math.sqrt(-2.0 * kotlin.math.ln(u1)) * kotlin.math.cos(2.0 * Math.PI * u2)
            (z * (prof.jitterMs / 2.0)).toLong()
        } else {
            0L
        }

        var delayNs = (prof.baselineLatencyMs + jitterMs).coerceAtLeast(1L) * 1_000_000L

        // Моделирование градиента буферблоата для PROF-04
        if (prof == ChaosNetworkProfile.PROF_04_BUFFERBLOAT) {
            queueDelayBufferNs = min(queueDelayBufferNs + 2_500_000L, 400_000_000L) // +2.5ms per packet up to 400ms
            delayNs += queueDelayBufferNs
        }

        val deliverTimeNs = nowNs + delayNs
        val pktId = ++packetIdGen

        // 4. Очередь реордеринга (с вероятностью 8% задерживаем пакет)
        val isReordered = rng.nextDouble() < 0.08
        val effectiveDeliverAt = if (isReordered) {
            totalReorderedPackets++
            deliverTimeNs + (rng.nextLong(10, 45) * 1_000_000L)
        } else {
            deliverTimeNs
        }

        deliveryQueue.add(
            ScheduledPacket(
                deliverAtNs = effectiveDeliverAt,
                packetId = pktId,
                payload = payload.copyOf()
            )
        )
        totalForwardedPackets++

        // 5. Очередь дубликатов (с вероятностью 4% создаем копию пакета)
        if (rng.nextDouble() < 0.04) {
            totalDuplicatePackets++
            deliveryQueue.add(
                ScheduledPacket(
                    deliverAtNs = effectiveDeliverAt + (rng.nextLong(2, 12) * 1_000_000L),
                    packetId = ++packetIdGen,
                    payload = payload.copyOf()
                )
            )
        }

        return drainDelivered(nowNs)
    }

    /**
     * Извлекает все пакеты, время доставки которых наступило относительно [nowNs].
     */
    @Synchronized
    fun drainDelivered(nowNs: Long): List<ByteArray> {
        val ready = mutableListOf<ByteArray>()
        while (deliveryQueue.isNotEmpty() && deliveryQueue.peek().deliverAtNs <= nowNs) {
            ready.add(deliveryQueue.poll().payload)
        }
        return ready
    }

    @Synchronized
    fun hasPendingPackets(): Boolean = deliveryQueue.isNotEmpty()

    @Synchronized
    fun nextPendingDeliveryTimeNs(): Long? = deliveryQueue.peek()?.deliverAtNs

    @Synchronized
    fun clearQueue() {
        deliveryQueue.clear()
        queueDelayBufferNs = 0L
    }

    private fun evaluateLoss(prof: ChaosNetworkProfile): Boolean {
        if (remainingBurstDrop > 0) {
            remainingBurstDrop--
            return true
        }

        if (prof.packetLossPercent <= 0.0) return false

        val lossProb = prof.packetLossPercent / 100.0

        if (prof.correlationLossPercent > 0.0) {
            // Модель Гилберта-Эллиотта
            if (!inBadState) {
                if (rng.nextDouble() < lossProb) {
                    inBadState = true
                    totalBurstDropEvents++
                    val burstLen = rng.nextInt(prof.burstPacketsMin, prof.burstPacketsMax + 1)
                    remainingBurstDrop = (burstLen - 1).coerceAtLeast(0)
                    return true
                }
            } else {
                val recoverProb = (1.0 - prof.correlationLossPercent / 100.0).coerceIn(0.05, 0.95)
                if (rng.nextDouble() < recoverProb) {
                    inBadState = false
                } else {
                    return true
                }
            }
        } else {
            // Одиночные независимые Бернуллиевские потери
            if (rng.nextDouble() < lossProb) {
                return true
            }
        }

        return false
    }
}
