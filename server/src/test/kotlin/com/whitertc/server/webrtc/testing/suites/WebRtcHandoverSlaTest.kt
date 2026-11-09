package com.whitertc.server.webrtc.testing.suites

import java.net.InetSocketAddress
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import com.whitertc.server.webrtc.testing.harness.SessionConfig
import com.whitertc.server.webrtc.testing.impl.WhiteRtcWebRtcAdapter

/**
 * Верификация мобильного хэндовера (PROF-05) и соблюдения регламента SLA
 * при смене сетевого интерфейса / IP-адреса и выполнении ICE Restart.
 */
class WebRtcHandoverSlaTest {

    @Test
    fun testHandoverDetectionAndIceRestartRecoveryWithinSla() = runBlocking {
        val adapter = WhiteRtcWebRtcAdapter()
        adapter.use {
            // 1. Установка базовой сессии
            val initialConfig = SessionConfig(
                clientAddress = InetSocketAddress("127.0.0.1", 52101),
                mtu = 1200
            )
            val established = adapter.establishSession(initialConfig)
            assertTrue(established, "Базовая WebRTC сессия обязана успешно установиться")

            // 2. Передача контрольного пакета до хэндовера
            val payloadBefore = "payload-before-handover-blackhole".toByteArray(Charsets.UTF_8)
            adapter.sendTunnelDataClientToServer(payloadBefore)

            val initialReceived = withTimeoutOrNull(2000.milliseconds) {
                adapter.serverReceivedPlaintext().first { it.contentEquals(payloadBefore) }
            }
            assertTrue(initialReceived != null, "Данные до хэндовера должны доходить до сервера")

            // 3. Моделирование обрыва физического сокета (смена Wi-Fi -> LTE)
            // Фиксируем точное время начала миграции на новый сокет
            val switchTimestamp = System.currentTimeMillis()

            // 4. Инициализация процедуры ICE Restart на новый порт клиента
            val newClientEndpoint = InetSocketAddress("127.0.0.1", 52999)
            val restartSuccess = adapter.triggerIceRestart(newClientEndpoint)
            assertTrue(restartSuccess, "Процедура ICE Restart обязана завершиться успехом")

            // 5. Передача данных по новому каналу связи
            val payloadAfter = "payload-after-ice-restart-lte".toByteArray(Charsets.UTF_8)
            adapter.sendTunnelDataClientToServer(payloadAfter)

            // 6. Ожидание восстановления активного приема данных сервером
            val afterReceived = withTimeoutOrNull(2500.milliseconds) {
                adapter.serverReceivedPlaintext().first { it.contentEquals(payloadAfter) }
            }
            val recoveryDurationMs = System.currentTimeMillis() - switchTimestamp

            assertTrue(
                afterReceived != null,
                "Туннель не восстановил передачу данных после ICE Restart в заданный таймаут"
            )

            // 7. Проверка соблюдения жесткого регламента SLA из спецификации (не более 2500 мс)
            println("Handover Recovery Time: $recoveryDurationMs ms (Целевой SLA: <= 2500 ms)")
            assertTrue(
                recoveryDurationMs <= 2500L,
                "Время восстановления канала превысило целевой SLA (2500 ms): $recoveryDurationMs ms"
            )
        }
    }
}
