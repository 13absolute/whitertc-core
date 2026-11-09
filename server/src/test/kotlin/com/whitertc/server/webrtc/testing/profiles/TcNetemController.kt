package com.whitertc.server.webrtc.testing.profiles

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Контроллер сетевых аномалий ядра Linux на базе подсистемы Traffic Control (tc).
 *
 * Инкапсулирует вызовы команд `tc qdisc` для динамического наложения аппаратных
 * ограничений (задержка, нормальный джиттер, потери с корреляцией, шейпер полосы HTB)
 * непосредственно на сетевой интерфейс ядра Linux (lo, veth).
 */
class TcNetemController(
    private val networkInterface: String = "lo"
) {
    suspend fun resetInterface(): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            executeCommand("tc qdisc del dev $networkInterface root")
        }.recover {
            // Ошибка игнорируется, если на интерфейсе не было сконфигурированных дисциплин очередей
        }
    }

    suspend fun applyImpairment(
        latencyMs: Int,
        jitterMs: Int = 0,
        packetLossPercent: Double = 0.0,
        correlationLossPercent: Double = 0.0,
        rateLimitKbps: Int? = null
    ): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            resetInterface()
            val parameters = buildNetemParameters(
                latencyMs = latencyMs,
                jitterMs = jitterMs,
                lossPercent = packetLossPercent,
                correlationLoss = correlationLossPercent
            )

            if (rateLimitKbps != null) {
                // Создание иерархического шейпера HTB в комбинации с эмулятором NetEm
                executeCommand("tc qdisc add dev $networkInterface root handle 1: htb default 10")
                executeCommand("tc class add dev $networkInterface parent 1: classid 1:10 htb rate ${rateLimitKbps}kbit ceil ${rateLimitKbps}kbit")
                executeCommand("tc qdisc add dev $networkInterface parent 1:10 handle 10: netem $parameters")
            } else {
                executeCommand("tc qdisc add dev $networkInterface root netem $parameters")
            }
        }
    }

    suspend fun applyProfile(profile: ChaosNetworkProfile): Result<Unit> =
        applyImpairment(
            latencyMs = profile.baselineLatencyMs,
            jitterMs = profile.jitterMs,
            packetLossPercent = profile.packetLossPercent,
            correlationLossPercent = profile.correlationLossPercent,
            rateLimitKbps = profile.rateLimitKbps
        )

    private fun buildNetemParameters(
        latencyMs: Int,
        jitterMs: Int,
        lossPercent: Double,
        correlationLoss: Double
    ): String {
        val builder = StringBuilder()
        if (latencyMs > 0) {
            builder.append("delay ${latencyMs}ms ")
            if (jitterMs > 0) {
                builder.append("${jitterMs}ms distribution normal ")
            }
        }
        if (lossPercent > 0.0) {
            builder.append("loss ${lossPercent}% ")
            if (correlationLoss > 0.0) {
                builder.append("${correlationLoss}% ")
            }
        }
        return builder.toString().trim()
    }

    private fun executeCommand(command: String) {
        val process = ProcessBuilder("sh", "-c", command)
            .redirectErrorStream(true)
            .start()
        val exitCode = process.waitFor()
        if (exitCode != 0) {
            val errorOutput = process.inputStream.bufferedReader().readText()
            throw IllegalStateException("Execution failed ($exitCode) for: $command. Details: $errorOutput")
        }
    }
}
