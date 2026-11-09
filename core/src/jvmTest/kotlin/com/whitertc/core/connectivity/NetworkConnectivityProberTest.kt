package com.whitertc.core.connectivity

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import com.whitertc.core.provider.ProbeTarget

class NetworkConnectivityProberTest {

    private class MockConnectivityProber(
        var googleResult: Boolean = false,
        var yandexResult: Boolean = false,
        var vkResult: Boolean = false
    ) : NetworkConnectivityProber {
        var googleCalls = 0
        var yandexCalls = 0
        var vkCalls = 0
        var domesticCalls = 0

        override suspend fun probeGoogle(timeoutMs: Long): Boolean {
            googleCalls++
            return googleResult
        }

        override suspend fun probeYandex(timeoutMs: Long): Boolean {
            yandexCalls++
            return yandexResult
        }

        override suspend fun probeDomestic(customProbes: List<ProbeTarget>, timeoutMs: Long): Boolean {
            domesticCalls++
            return yandexResult || vkResult
        }

        override suspend fun probeVk(timeoutMs: Long): Boolean {
            vkCalls++
            return vkResult
        }

        override suspend fun evaluateConnectivity(timeoutMs: Long): ConnectivityAssessment {
            val googleOk = probeGoogle(timeoutMs)
            if (googleOk) {
                return ConnectivityAssessment.GLOBAL_NET_SERVER_DOWN
            }
            val yandexOk = probeYandex(timeoutMs)
            val vkOk = probeVk(timeoutMs)
            return if (yandexOk || vkOk) {
                ConnectivityAssessment.WHITELIST_MODE_ACTIVE
            } else {
                ConnectivityAssessment.NO_INTERNET
            }
        }
    }

    @Test
    fun testGoogleReachableClassifiedAsGlobalNetServerDown() = runTest {
        val prober = MockConnectivityProber(
            googleResult = true,
            yandexResult = true,
            vkResult = true
        )

        val assessment = prober.evaluateConnectivity(1000L)
        assertEquals(ConnectivityAssessment.GLOBAL_NET_SERVER_DOWN, assessment)
        assertEquals(1, prober.googleCalls)
        // Yandex and VK should not be called when Google is already reachable
        assertEquals(0, prober.yandexCalls)
        assertEquals(0, prober.vkCalls)
    }

    @Test
    fun testGoogleDownAndYandexUpClassifiedAsWhitelistMode() = runTest {
        val prober = MockConnectivityProber(
            googleResult = false,
            yandexResult = true,
            vkResult = false
        )

        val assessment = prober.evaluateConnectivity(1000L)
        assertEquals(ConnectivityAssessment.WHITELIST_MODE_ACTIVE, assessment)
        assertEquals(1, prober.googleCalls)
        assertEquals(1, prober.yandexCalls)
    }

    @Test
    fun testGoogleDownAndVkUpClassifiedAsWhitelistMode() = runTest {
        val prober = MockConnectivityProber(
            googleResult = false,
            yandexResult = false,
            vkResult = true
        )

        val assessment = prober.evaluateConnectivity(1000L)
        assertEquals(ConnectivityAssessment.WHITELIST_MODE_ACTIVE, assessment)
        assertEquals(1, prober.googleCalls)
        assertEquals(1, prober.vkCalls)
    }

    @Test
    fun testAllServicesDownClassifiedAsNoInternet() = runTest {
        val prober = MockConnectivityProber(
            googleResult = false,
            yandexResult = false,
            vkResult = false
        )

        val assessment = prober.evaluateConnectivity(1000L)
        assertEquals(ConnectivityAssessment.NO_INTERNET, assessment)
        assertEquals(1, prober.googleCalls)
        assertEquals(1, prober.yandexCalls)
        assertEquals(1, prober.vkCalls)
    }

    @Test
    fun testDefaultProberParallelAssessmentWhitelistMode() = runTest {
        val prober = DefaultNetworkConnectivityProber(
            customHttpRequester = { url ->
                if (url.contains("gstatic")) {
                    throw IllegalStateException("Blocked by TSPU")
                } else if (url.contains("ya.ru") || url.contains("yandex") || url.contains("vk")) {
                    "{\"response\":{\"time\":1700000000}}"
                } else {
                    throw IllegalStateException("Unknown url")
                }
            }
        )

        val assessment = prober.evaluateConnectivity(timeoutMs = 500L)
        assertEquals(ConnectivityAssessment.WHITELIST_MODE_ACTIVE, assessment)
    }

    @Test
    fun testDefaultProberParallelAssessmentGlobalNetServerDown() = runTest {
        val prober = DefaultNetworkConnectivityProber(
            customHttpRequester = { url ->
                if (url.contains("gstatic")) {
                    "ok"
                } else {
                    "ok"
                }
            }
        )

        val assessment = prober.evaluateConnectivity(timeoutMs = 500L)
        assertEquals(ConnectivityAssessment.GLOBAL_NET_SERVER_DOWN, assessment)
    }

    @Test
    fun testEvaluateTemplateTriggersWhenUnreachableBlockedAndReachableOk() = runTest {
        val prober = DefaultNetworkConnectivityProber(
            customHttpRequester = { url ->
                if (url.contains("google") || url.contains("cloudflare") || url.contains("1.1.1.1")) {
                    throw IllegalStateException("Blocked by TSPU/DPI")
                } else if (url.contains("vk.com") || url.contains("yandex.ru")) {
                    "OK"
                } else {
                    throw IllegalStateException("Timeout")
                }
            }
        )

        val triggered = prober.evaluateTemplate(
            unreachableHosts = listOf("google.com", "cloudflare.com"),
            reachableHosts = listOf("vk.com", "yandex.ru"),
            timeoutMs = 500L
        )
        assertTrue(triggered, "Template must trigger fallback when blocked sites fail but domestic sites succeed")
    }

    @Test
    fun testEvaluateTemplateDoesNotTriggerWhenUnreachableAreHealthy() = runTest {
        val prober = DefaultNetworkConnectivityProber(
            customHttpRequester = { url ->
                "OK" // All hosts are accessible
            }
        )

        val triggered = prober.evaluateTemplate(
            unreachableHosts = listOf("google.com", "cloudflare.com"),
            reachableHosts = listOf("vk.com", "yandex.ru"),
            timeoutMs = 500L
        )
        assertFalse(triggered, "Template must NOT trigger fallback when global internet is available")
    }

    @Test
    fun testEvaluateTemplateDoesNotTriggerWhenCompletelyOffline() = runTest {
        val prober = DefaultNetworkConnectivityProber(
            customHttpRequester = { _ ->
                throw IllegalStateException("Network unreachable")
            }
        )

        val triggered = prober.evaluateTemplate(
            unreachableHosts = listOf("google.com", "cloudflare.com"),
            reachableHosts = listOf("vk.com", "yandex.ru"),
            timeoutMs = 500L
        )
        assertFalse(triggered, "Template must NOT trigger fallback when completely offline")
    }

    @Test
    fun testEvaluateTemplateEndpointsMapping() = runTest {
        val checkedUrls = mutableListOf<String>()
        val prober = DefaultNetworkConnectivityProber(
            customHttpRequester = { url ->
                checkedUrls.add(url)
                "OK"
            }
        )

        val triggered = prober.evaluateTemplate(
            unreachableHosts = listOf("connectivitycheck.gstatic.com", "captive.apple.com"),
            reachableHosts = listOf("vk.com"),
            timeoutMs = 500L
        )
        assertFalse(triggered)
        assertTrue(
            checkedUrls.any { it == "https://connectivitycheck.gstatic.com/generate_204" || it == "https://captive.apple.com/hotspot-detect.html" },
            "Expected mapped captive portal URL, but got: $checkedUrls"
        )
    }
}
