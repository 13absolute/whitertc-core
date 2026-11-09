package com.whitertc.core.engine

import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.config.WhiteProxyConfig
import com.whitertc.core.protocol.CovertDtlsEngine
import com.whitertc.core.protocol.PortHandshakeState
import com.whitertc.core.protocol.StunCodec

class WhiteTunnelEngineConsentExpiryTest {

    @Test
    fun testRfc7675StunConsentExpiryTriggersChannelTeardownAndReconnect() = runTest {
        val serverChannel = withContext(Dispatchers.IO) {
            DatagramChannel.open().apply {
                configureBlocking(false)
                bind(InetSocketAddress("127.0.0.1", 0))
            }
        }
        val serverPort = (serverChannel.localAddress as InetSocketAddress).port
        val sharedSecret = "0123456789abcdef0123456789abcdef"
        val secretBytes = sharedSecret.encodeToByteArray().copyOf(32)

        val serverDtls = CovertDtlsEngine(isClient = false, portIndex = 0)
        val allowConsentResponses = AtomicBoolean(false) // Drop consent pings after initial handshake

        val serverJob = launch(Dispatchers.IO) {
            val buf = ByteBuffer.allocate(2048)
            val deadline = System.currentTimeMillis() + 6000L

            while (System.currentTimeMillis() < deadline && serverChannel.isOpen) {
                buf.clear()
                val sender = serverChannel.receive(buf) as? InetSocketAddress
                if (sender != null) {
                    buf.flip()
                    val len = buf.remaining()
                    val b0 = buf.get(0).toInt() and 0xFF

                    if (b0 in 0..3) {
                        // STUN
                        val bufView = BufferView.allocate(len)
                        for (i in 0 until len) bufView.put(i, buf.get(i))
                        val decoded = StunCodec.decodeMessage(bufView, 0, len)
                        if (decoded != null && decoded.messageType == StunCodec.BINDING_REQUEST) {
                            val hasUseCandidate = decoded.attributes.any { 
                                it is StunCodec.StunAttribute.Empty && it.attrType == StunCodec.ATTR_USE_CANDIDATE 
                            }
                            if (hasUseCandidate || allowConsentResponses.get()) {
                                val xorAddr = StunCodec.StunAttribute.XorSocketAddress(
                                    attrType = StunCodec.ATTR_XOR_MAPPED_ADDRESS,
                                    host = sender.address.hostAddress,
                                    port = sender.port,
                                    rawIp = sender.address.address
                                )
                                val resp = StunCodec.createIceBindingSuccess(
                                    transactionId = decoded.transactionId,
                                    clientAddress = xorAddr,
                                    serverIcePwd = secretBytes
                                )
                                serverDtls.onStunBindingValidated()
                                serverChannel.send(ByteBuffer.wrap(resp), sender)
                            }
                            // Otherwise silently drop consent keepalive checks to trigger RFC 7675 expiry
                        }
                    } else if (b0 in 20..25) {
                        // DTLS
                        val arr = ByteArray(len)
                        buf.get(arr)
                        val outFlight = serverDtls.processInboundDtlsPacket(arr, 0, len)
                        if (outFlight != null) {
                            serverChannel.send(ByteBuffer.wrap(outFlight), sender)
                        }
                    }
                }
                delay(5)
            }
        }

        val config = WhiteProxyConfig(
            serverHost = "127.0.0.1",
            serverPorts = listOf(serverPort),
            sharedSecret = sharedSecret,
            providerType = WhiteProxyConfig.PROVIDER_DIRECT_WEBRTC,
            parallelChannels = 1,
            consentTimeoutMs = 300L // 300ms consent expiry for testing
        )

        val engine = WhiteTunnelEngine(
            tunDevice = null,
            config = config,
            sessions = emptyList()
        )

        try {
            engine.start()
            assertIs<TunnelStatus.Connected>(engine.status.value, "WhiteTunnelEngine must connect initially")
            assertEquals(PortHandshakeState.SRTP_ACTIVE, serverDtls.state.get())

            // Wait without server acknowledging STUN consent checks (exceeds 300ms consentTimeoutMs)
            var consentExpired = false
            val statusCollector = backgroundScope.launch {
                engine.status.collect { currentStatus ->
                    if (currentStatus is TunnelStatus.Connecting || currentStatus is TunnelStatus.Error) {
                        consentExpired = true
                    }
                }
            }

            val deadline = System.currentTimeMillis() + 800L
            while (System.currentTimeMillis() < deadline && !consentExpired) {
                withContext(Dispatchers.IO) { Thread.sleep(25) }
            }
            statusCollector.cancel()

            assertTrue(
                consentExpired,
                "Engine must tear down candidate pair and trigger reconnect when STUN consent expires after 300ms"
            )
        } finally {
            engine.stop()
            serverJob.cancel()
            withContext(Dispatchers.IO) {
                serverChannel.close()
            }
        }
    }
}
