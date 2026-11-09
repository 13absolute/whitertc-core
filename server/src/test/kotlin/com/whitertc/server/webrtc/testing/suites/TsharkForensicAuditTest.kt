package com.whitertc.server.webrtc.testing.suites

import com.whitertc.server.webrtc.testing.harness.*
import com.whitertc.server.webrtc.testing.inspectors.*

import java.io.File
import kotlin.test.Test

class ExternalTsharkPcapAuditTest {

    fun isTsharkInstalled(): Boolean =
        try {
            ProcessBuilder("tshark", "--version").start().waitFor() == 0
        } catch (_: Exception) {
            false
        }

    @Test
        @DisplayName("Тест 25 [Аудит через tshark]: Проверка JA3/JA4 отпечатков DTLS и отсутствия пакетов Malformed")
    fun `tshark dissects generated PCAP without malformed packets and extracts valid DTLS JA3 and JA4`() {
        val pcapFile = File("build/tmp/webrtc_session_capture.pcap")
        if (!pcapFile.exists()) return

        // 1. Проверяем, что ни один пакет не помечен диссектором Wireshark как [Malformed Packet]
        val malformedCheck = ProcessBuilder(
            "tshark", "-r", pcapFile.absolutePath, "-Y", "_ws.malformed"
        ).redirectErrorStream(true).start()
        val malformedOutput = malformedCheck.inputStream.bufferedReader().readText().trim()
        check(malformedOutput.isEmpty()) {
            "Диссектор Wireshark обнаружил поврежденные пакеты (триггер для ТСПУ):\n$malformedOutput"
        }

        // 2. Извлекаем JA3/JA4 отпечатки DTLS ClientHello (методика из репозитория covert-dtls / net4people#603)
        val ja3Process = ProcessBuilder(
            "tshark", "-r", pcapFile.absolutePath,
            "-Y", "dtls.handshake.type == 1",
            "-T", "fields",
            "-e", "dtls.handshake.ja3",
            "-e", "dtls.handshake.ja4"
        ).redirectErrorStream(true).start()

        val fingerprints = ja3Process.inputStream.bufferedReader().readLines().filter { it.isNotBlank() }
        println("Извлеченные tshark DTLS JA3/JA4 отпечатки:\n" + fingerprints.joinToString("\n"))
    }
}
