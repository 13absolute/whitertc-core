package com.whitertc.server.webrtc.testing.profiles

/**
 * Стандартизированная матрица профилей деградации сети (PROF-01 — PROF-07)
 * согласно спецификации «Комплексное стресс-тестирование и верификация стабильности WebRTC-соединений в нестабильных сетевых средах на Kotlin».
 */
enum class ChaosNetworkProfile(
    val code: String,
    val profileName: String,
    val baselineLatencyMs: Int,
    val jitterMs: Int,
    val packetLossPercent: Double,
    val correlationLossPercent: Double,
    val burstPacketsMin: Int,
    val burstPacketsMax: Int,
    val rateLimitKbps: Int?,
    val targetMechanism: String,
    // Нормативные SLA и критические пороги отсечки
    val maxAllowedRttSeconds: Double = 0.350,
    val maxAllowedJitterSeconds: Double = 0.030,
    val maxJitterBufferDelayMs: Double = 1200.0,
    val handoverSlaMs: Long = 2500L,
    val stunConsentTimeoutMs: Long = 7000L
) {
    /**
     * PROF-01: Геостационарный спутник (GEO Satellite).
     * RTT 600–900ms, Jitter 30ms, Loss 1%, 10 Mbps.
     * Верифицирует: Стабильность BWE / OWD при экстремальном baseline RTT без ложного коллапса полосы.
     */
    PROF_01_GEO_SATELLITE(
        code = "PROF-01",
        profileName = "Геостационарный спутник (GEO Satellite)",
        baselineLatencyMs = 375, // RTT = 2 * 375 = 750ms (в диапазоне 600..900ms)
        jitterMs = 30,
        packetLossPercent = 1.0,
        correlationLossPercent = 0.0,
        burstPacketsMin = 1,
        burstPacketsMax = 1,
        rateLimitKbps = 10_000,
        targetMechanism = "Стабильность GCC BWE / EAT планировщика при высоком RTT без коллапса",
        maxAllowedRttSeconds = 1.200 // С учетом спутникового канала до 1200ms
    ),

    /**
     * PROF-02: Нестабильный 3G (HSPA Cell Edge).
     * RTT 120–250ms, Jitter 40ms, Loss 8%, 384 Kbps.
     * Верифицирует: Ступенчатая адаптация полосы, шейпинг, отсутствие раздувания очередей.
     */
    PROF_02_3G_CELL_EDGE(
        code = "PROF-02",
        profileName = "Нестабильный 3G (HSPA Cell Edge)",
        baselineLatencyMs = 90, // RTT ~180ms
        jitterMs = 40,
        packetLossPercent = 8.0,
        correlationLossPercent = 25.0,
        burstPacketsMin = 1,
        burstPacketsMax = 2,
        rateLimitKbps = 384,
        targetMechanism = "Адаптация к узкому каналу и умеренным потерям без задержек",
        maxAllowedRttSeconds = 0.400
    ),

    /**
     * PROF-03: Радиопомехи и замирания (Burst Loss).
     * RTT 40–70ms, Jitter 15ms, Loss 15% (пачки по 3–5 дейтаграмм).
     * Верифицирует: Эффективность Tarot FEC (1D / 2D), работа PerFlowSequencer при дырах.
     */
    PROF_03_BURST_RADIO_FADE(
        code = "PROF-03",
        profileName = "Радиопомехи и замирания (Burst Loss)",
        baselineLatencyMs = 28, // RTT ~56ms
        jitterMs = 15,
        packetLossPercent = 15.0,
        correlationLossPercent = 65.0, // Высокая корреляция для генерации пачек
        burstPacketsMin = 3,
        burstPacketsMax = 5,
        rateLimitKbps = 5_000,
        targetMechanism = "Восстановление пачечных потерь через Tarot FEC и сглаживание очередями",
        maxAllowedRttSeconds = 0.200
    ),

    /**
     * PROF-04: Буферблоат последней мили.
     * Градиент RTT от 25ms до 450ms, полоса 5 Mbps.
     * Верифицирует: Реакция delay-based BWE на градиент задержки очередей.
     */
    PROF_04_BUFFERBLOAT(
        code = "PROF-04",
        profileName = "Буферблоат последней мили",
        baselineLatencyMs = 15, // Старт с RTT 30ms, под нагрузкой растет до 450ms
        jitterMs = 20,
        packetLossPercent = 0.5,
        correlationLossPercent = 0.0,
        burstPacketsMin = 1,
        burstPacketsMax = 1,
        rateLimitKbps = 5_000,
        targetMechanism = "Своевременное обнаружение роста очереди радиомодема / роутера",
        maxAllowedRttSeconds = 0.600
    ),

    /**
     * PROF-05: Мобильный хэндовер (Wi-Fi ↔ LTE).
     * Полный обрыв на 1.5–3.0s, смена IP, переход на параметры LTE (RTT 50ms, Jitter 15ms, Loss 1%).
     * Верифицирует: STUN Consent Freshness (RFC 7675), ICE Restart, SLA <= 2500ms.
     */
    PROF_05_MOBILE_HANDOVER(
        code = "PROF-05",
        profileName = "Мобильный хэндовер (Wi-Fi ↔ LTE)",
        baselineLatencyMs = 25, // LTE RTT 50ms
        jitterMs = 15,
        packetLossPercent = 1.0,
        correlationLossPercent = 0.0,
        burstPacketsMin = 1,
        burstPacketsMax = 1,
        rateLimitKbps = 20_000,
        targetMechanism = "Детекция обрыва RFC 7675 за <7s, подъем нового сокета по SLA <2500ms",
        handoverSlaMs = 2500L,
        stunConsentTimeoutMs = 7000L
    ),

    /**
     * PROF-06: Критическое истощение полосы.
     * Симметричный жесткий лимит 64–96 Kbps.
     * Верифицирует: Сохранение управляющего и базового L3 трафика при жестком сбросе.
     */
    PROF_06_CRITICAL_BANDWIDTH_STARVATION(
        code = "PROF-06",
        profileName = "Критическое истощение полосы",
        baselineLatencyMs = 35,
        jitterMs = 25,
        packetLossPercent = 3.0,
        correlationLossPercent = 0.0,
        burstPacketsMin = 1,
        burstPacketsMax = 1,
        rateLimitKbps = 64, // 64 Kbps = 8 KB/s
        targetMechanism = "Шейпинг, принудительный пейсинг, сохранение ключевых L3 пакетов",
        maxAllowedRttSeconds = 0.500
    ),

    /**
     * PROF-07: Испытание на выносливость (Endurance / Soak Test).
     * Длительное чередование профилей, непрерывный трафик.
     * Верифицирует: Отсутствие утечек памяти, сброс очередей, корректный wrap-around счетчиков.
     */
    PROF_07_SOAK_TEST(
        code = "PROF-07",
        profileName = "Испытание на выносливость (Soak Test)",
        baselineLatencyMs = 20,
        jitterMs = 10,
        packetLossPercent = 2.0,
        correlationLossPercent = 10.0,
        burstPacketsMin = 1,
        burstPacketsMax = 2,
        rateLimitKbps = 15_000,
        targetMechanism = "Целостность очередей сборки, отсутствие утечек структур данных"
    );
}
