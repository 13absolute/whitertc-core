package com.whitertc.core.engine

import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import com.whitertc.core.config.WhiteProxyConfig
import com.whitertc.core.connectivity.ConnectivityAssessment
import com.whitertc.core.connectivity.NetworkConnectivityProber
import com.whitertc.core.turn.ResolvedTurnSession
import com.whitertc.core.turn.SignalingResolver

class FallbackDecisionTest {

    private class MockProber(val assessmentToReturn: ConnectivityAssessment) : NetworkConnectivityProber {
        var evaluated = false

        override suspend fun probeGoogle(timeoutMs: Long): Boolean = false
        override suspend fun probeYandex(timeoutMs: Long): Boolean = false
        override suspend fun probeVk(timeoutMs: Long): Boolean = false

        override suspend fun evaluateConnectivity(timeoutMs: Long): ConnectivityAssessment {
            evaluated = true
            return assessmentToReturn
        }
    }

    private class MockSignalingResolver : SignalingResolver {
        val resolveCalls = AtomicInteger(0)

        override suspend fun resolve(
            providerType: String,
            source: String,
            count: Int,
            onProgress: (resolvedCount: Int, total: Int, stage: String) -> Unit
        ): List<ResolvedTurnSession> {
            resolveCalls.incrementAndGet()
            return listOf(
                ResolvedTurnSession(
                    callId = "mock-call",
                    username = "mock-user",
                    password = "mock-password",
                    turnUrls = emptyList(),
                    stunUrls = emptyList(),
                    primaryTurnAddress = "127.0.0.1" to 3478
                )
            )
        }
    }

    @Test
    fun testServerDownSkipsVkFallback() = runTest {
        val mockProber = MockProber(ConnectivityAssessment.GLOBAL_NET_SERVER_DOWN)
        val mockResolver = MockSignalingResolver()

        val config = WhiteProxyConfig(
            serverHost = "127.0.0.1",
            serverPorts = listOf(59991), // dead port
            sharedSecret = "32-bytes-long-super-secret-key!",
            providerType = WhiteProxyConfig.PROVIDER_VK_CALLS,
            signalingSource = "https://vk.com/call/join/test",
            connectionMode = WhiteProxyConfig.MODE_AUTO
        )

        val engine = WhiteTunnelEngine(
            tunDevice = null,
            config = config,
            signalingResolver = mockResolver,
            connectivityProber = mockProber
        )

        val connected = engine.reconnect()
        assertFalse(connected, "Must not connect when server is down")
        assertTrue(mockProber.evaluated, "Prober must evaluate connectivity when direct server is unreachable")
        assertEquals(0, mockResolver.resolveCalls.get(), "SignalingResolver must NOT be called when server is down (Google OK)")

        val status = engine.status.value
        assertIs<TunnelStatus.Error>(status)
        assertTrue(status.message.contains("server is down", ignoreCase = true))
    }

    @Test
    fun testNoInternetSkipsVkFallback() = runTest {
        val mockProber = MockProber(ConnectivityAssessment.NO_INTERNET)
        val mockResolver = MockSignalingResolver()

        val config = WhiteProxyConfig(
            serverHost = "127.0.0.1",
            serverPorts = listOf(59992), // dead port
            sharedSecret = "32-bytes-long-super-secret-key!",
            providerType = WhiteProxyConfig.PROVIDER_VK_CALLS,
            signalingSource = "https://vk.com/call/join/test",
            connectionMode = WhiteProxyConfig.MODE_AUTO
        )

        val engine = WhiteTunnelEngine(
            tunDevice = null,
            config = config,
            signalingResolver = mockResolver,
            connectivityProber = mockProber
        )

        val connected = engine.reconnect()
        assertFalse(connected, "Must not connect when completely offline")
        assertTrue(mockProber.evaluated, "Prober must evaluate connectivity")
        assertEquals(0, mockResolver.resolveCalls.get(), "SignalingResolver must NOT be called when device is offline")

        val status = engine.status.value
        assertIs<TunnelStatus.Connecting>(status)
        assertTrue(status.stage.contains("No Internet connection", ignoreCase = true))
    }

    @Test
    fun testWhitelistModeTriggersVkFallbackAndResolvesSessions() = runTest {
        val mockProber = MockProber(ConnectivityAssessment.WHITELIST_MODE_ACTIVE)
        val mockResolver = MockSignalingResolver()

        val config = WhiteProxyConfig(
            serverHost = "127.0.0.1",
            serverPorts = listOf(59993), // dead port
            sharedSecret = "32-bytes-long-super-secret-key!",
            providerType = WhiteProxyConfig.PROVIDER_VK_CALLS,
            signalingSource = "https://vk.com/call/join/test",
            connectionMode = WhiteProxyConfig.MODE_AUTO
        )

        val engine = WhiteTunnelEngine(
            tunDevice = null,
            config = config,
            signalingResolver = mockResolver,
            connectivityProber = mockProber
        )

        // Attempt reconnect. Direct is dead, prober returns WHITELIST_MODE_ACTIVE.
        // It should resolve signaling sessions on demand.
        engine.reconnect()

        assertTrue(mockProber.evaluated, "Prober must evaluate connectivity")
        assertEquals(1, mockResolver.resolveCalls.get(), "SignalingResolver MUST be triggered on WHITELIST_MODE_ACTIVE")
    }
}
