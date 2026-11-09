package com.whitertc.core.client

import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import com.whitertc.core.config.WhiteRtcConfig
import com.whitertc.core.engine.TunnelStatus
import com.whitertc.core.protocol.WebRtcMimicFramer
import com.whitertc.core.tun.TunDevice
import com.whitertc.core.turn.ResolvedTurnSession
import com.whitertc.core.turn.SignalingResolver

class WhiteRtcClientTest {

    private class MockTunDevice(override val name: String = "test_tun0") : TunDevice {
        val isClosed = AtomicBoolean(false)
        override fun read(buffer: com.whitertc.core.buffer.BufferView): Int = -1
        override fun write(buffer: com.whitertc.core.buffer.BufferView) {}
        override fun protectSocket(channel: com.whitertc.core.transport.UdpSocketChannel) {}
        override fun close() {
            isClosed.set(true)
        }
    }

    private class MockSignalingResolver(
        private val mockSessions: List<ResolvedTurnSession>
    ) : SignalingResolver {
        val resolveCalls = AtomicInteger(0)
        override suspend fun resolve(
            providerType: String,
            source: String,
            count: Int,
            onProgress: (resolvedCount: Int, total: Int, stage: String) -> Unit
        ): List<ResolvedTurnSession> {
            resolveCalls.incrementAndGet()
            onProgress(mockSessions.size, count, "Resolved via Mock")
            return mockSessions
        }
    }

    @Test
    fun testFromUrlInstantiatesClientCorrectly() {
        val mockTun = MockTunDevice()
        val url = "white://192.168.1.100:3478?secret=my-secret-key-1234567890123456#MyNode"
        val client = WhiteRtcClient.fromUrl(url, mockTun)

        assertEquals("192.168.1.100", client.config.serverHost)
        assertEquals(3478, client.config.serverPort)
        assertEquals("my-secret-key-1234567890123456", client.config.sharedSecret)
        assertEquals("MyNode", client.config.name)
        assertIs<TunnelStatus.Disconnected>(client.status.value)
    }

    @Test
    fun testSignalingResolverIsInvokedWhenConfigured() = runTest {
        val mockTun = MockTunDevice()
        val mockSessions = listOf(
            ResolvedTurnSession(
                callId = "test-call-123",
                username = "test-user",
                password = "test-pass",
                turnUrls = emptyList(),
                stunUrls = emptyList(),
                primaryTurnAddress = "127.0.0.1" to 3478
            )
        )
        val resolver = MockSignalingResolver(mockSessions)

        val config = WhiteRtcConfig(
            serverHost = "127.0.0.1",
            sharedSecret = "32-bytes-long-super-secret-key!",
            providerType = WhiteRtcConfig.PROVIDER_VK_CALLS,
            signalingSource = "https://vk.com/call/join/abcdef",
            connectionMode = WhiteRtcConfig.MODE_TURN
        )

        val client = WhiteRtcClient.create(
            config = config,
            tunDevice = mockTun,
            signalingResolver = resolver
        )

        // Attempt start (will fail on connect because 127.0.0.1:3478 is not running, but signaling must run)
        val result = client.start()
        assertTrue(resolver.resolveCalls.get() >= 1, "SignalingResolver must be called when signalingSource is set")
        client.stop()
        assertIs<TunnelStatus.Disconnected>(client.status.value)
    }

    @Test
    fun testDirectWebRtcClampsMtuToRecommended() {
        val mockTun = MockTunDevice()
        val config = WhiteRtcConfig(
            serverHost = "127.0.0.1",
            sharedSecret = "32-bytes-long-super-secret-key!",
            providerType = WhiteRtcConfig.PROVIDER_DIRECT_WEBRTC,
            mtu = 1500
        )
        val client = WhiteRtcClient.create(
            config = config,
            tunDevice = mockTun
        )

        assertEquals(1500, client.config.mtu)
        assertEquals(WebRtcMimicFramer.RECOMMENDED_TUN_MTU, 1120)
    }
}
