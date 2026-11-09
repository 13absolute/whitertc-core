package com.whitertc.core.engine

import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.config.WhiteProxyConfig
import com.whitertc.core.connectivity.ConnectivityAssessment
import com.whitertc.core.connectivity.NetworkConnectivityProber
import com.whitertc.core.protocol.CovertDtlsEngine
import com.whitertc.core.protocol.PortHandshakeState
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.transport.TurnRelayedSocketChannel

class DirectAndTurnFailoverTest {

    @Test
    fun testDirectModeSuccessWhenDirectReachable() = runTest {
        val serverChannel = withContext(Dispatchers.IO) {
            DatagramChannel.open().apply {
                configureBlocking(false)
                bind(InetSocketAddress("127.0.0.1", 0))
            }
        }
        val serverPort = (serverChannel.localAddress as InetSocketAddress).port
        val sharedSecret = "0123456789abcdef0123456789abcdef"

        val serverDtls = CovertDtlsEngine(isClient = false, portIndex = 0)

        val serverJob = launch(Dispatchers.IO) {
            val buf = ByteBuffer.allocate(2048)
            val deadline = System.currentTimeMillis() + 4000L

            while (System.currentTimeMillis() < deadline && serverChannel.isOpen) {
                buf.clear()
                val sender = try {
                    serverChannel.receive(buf) as? InetSocketAddress
                } catch (_: Exception) {
                    break
                }
                if (sender != null) {
                    buf.flip()
                    val len = buf.remaining()
                    val b0 = buf.get(0).toInt() and 0xFF

                    if (b0 in 0..3) {
                        val bufView = BufferView.allocate(len)
                        for (i in 0 until len) bufView.put(i, buf.get(i))
                        val decoded = StunCodec.decodeMessage(bufView, 0, len)
                        if (decoded != null && decoded.messageType == StunCodec.BINDING_REQUEST) {
                            val xorAddr = StunCodec.StunAttribute.XorSocketAddress(
                                attrType = StunCodec.ATTR_XOR_MAPPED_ADDRESS,
                                host = sender.address.hostAddress,
                                port = sender.port,
                                rawIp = sender.address.address
                            )
                            val resp = StunCodec.createIceBindingSuccess(
                                transactionId = decoded.transactionId,
                                clientAddress = xorAddr,
                                serverIcePwd = sharedSecret.encodeToByteArray()
                            )
                            serverDtls.onStunBindingValidated()
                            serverChannel.send(ByteBuffer.wrap(resp), sender)
                        }
                    } else if (b0 in 20..25) {
                        val arr = ByteArray(len)
                        buf.get(arr)
                        val outFlight = serverDtls.processInboundDtlsPacket(arr, 0, len)
                        if (outFlight != null) {
                            serverChannel.send(ByteBuffer.wrap(outFlight), sender)
                        }
                        if (serverDtls.state.get() == PortHandshakeState.SRTP_ACTIVE) {
                            break
                        }
                    }
                }
            }
        }

        val config = WhiteProxyConfig(
            serverHost = "127.0.0.1",
            serverPorts = listOf(serverPort),
            sharedSecret = sharedSecret,
            parallelChannels = 1,
            connectionMode = WhiteProxyConfig.MODE_AUTO
        )

        val engine = WhiteTunnelEngine(
            tunDevice = null,
            config = config
        )

        try {
            val connected = engine.reconnect()
            assertTrue(connected, "Direct connection must succeed")
            assertEquals(1, engine.activeChannels.size)
            assertFalse(engine.activeChannels.first() is TurnRelayedSocketChannel, "Must use Direct socket channel, not TURN relay")
            assertEquals(PortHandshakeState.SRTP_ACTIVE, engine.activeDtlsEngines.first().state.get())
        } finally {
            engine.stop()
            serverJob.cancel()
            runCatching { serverChannel.close() }
        }
    }

    @Test
    fun testAutoModeFallsBackToTurnRelayWhenDirectBlocked() = runTest {
        // 1. Mock VPS server on local port
        val vpsChannel = withContext(Dispatchers.IO) {
            DatagramChannel.open().apply {
                configureBlocking(false)
                bind(InetSocketAddress("127.0.0.1", 0))
            }
        }
        val vpsPort = (vpsChannel.localAddress as InetSocketAddress).port
        val sharedSecret = "0123456789abcdef0123456789abcdef"
        val vpsDtls = CovertDtlsEngine(isClient = false, portIndex = 0)

        // 2. Mock TURN server on another local port
        val turnChannel = withContext(Dispatchers.IO) {
            DatagramChannel.open().apply {
                configureBlocking(false)
                bind(InetSocketAddress("127.0.0.1", 0))
            }
        }
        val turnPort = (turnChannel.localAddress as InetSocketAddress).port

        var clientTurnAddr: InetSocketAddress? = null

        // VPS responder loop
        val vpsJob = launch(Dispatchers.IO) {
            val buf = ByteBuffer.allocate(2048)
            val deadline = System.currentTimeMillis() + 6000L

            while (System.currentTimeMillis() < deadline && vpsChannel.isOpen) {
                buf.clear()
                val sender = try {
                    vpsChannel.receive(buf) as? InetSocketAddress
                } catch (_: Exception) {
                    break
                }
                if (sender != null) {
                    buf.flip()
                    val len = buf.remaining()
                    val b0 = buf.get(0).toInt() and 0xFF

                    if (b0 in 0..3) {
                        val bufView = BufferView.allocate(len)
                        for (i in 0 until len) bufView.put(i, buf.get(i))
                        val decoded = StunCodec.decodeMessage(bufView, 0, len)
                        if (decoded != null && decoded.messageType == StunCodec.BINDING_REQUEST) {
                            val xorAddr = StunCodec.StunAttribute.XorSocketAddress(
                                attrType = StunCodec.ATTR_XOR_MAPPED_ADDRESS,
                                host = sender.address.hostAddress,
                                port = sender.port,
                                rawIp = sender.address.address
                            )
                            val resp = StunCodec.createIceBindingSuccess(
                                transactionId = decoded.transactionId,
                                clientAddress = xorAddr,
                                serverIcePwd = sharedSecret.encodeToByteArray()
                            )
                            vpsDtls.onStunBindingValidated()
                            vpsChannel.send(ByteBuffer.wrap(resp), sender)
                        }
                    } else if (b0 in 20..25) {
                        val arr = ByteArray(len)
                        buf.get(arr)
                        val outFlight = vpsDtls.processInboundDtlsPacket(arr, 0, len)
                        if (outFlight != null) {
                            vpsChannel.send(ByteBuffer.wrap(outFlight), sender)
                        }
                        if (vpsDtls.state.get() == PortHandshakeState.SRTP_ACTIVE) {
                            break
                        }
                    }
                }
            }
        }

        // Mock TURN server loop
        val turnJob = launch(Dispatchers.IO) {
            val buf = ByteBuffer.allocate(2048)
            val deadline = System.currentTimeMillis() + 6000L

            while (System.currentTimeMillis() < deadline && turnChannel.isOpen) {
                buf.clear()
                val sender = try {
                    turnChannel.receive(buf) as? InetSocketAddress
                } catch (_: Exception) {
                    break
                }
                if (sender != null) {
                    buf.flip()
                    val len = buf.remaining()
                    val b0 = buf.get(0).toInt() and 0xFF

                    // A. Traffic from client
                    if (sender.port != vpsPort) {
                        clientTurnAddr = sender
                        if (b0 in 0..3) {
                            // STUN Control packet
                            val bufView = BufferView.allocate(len)
                            for (i in 0 until len) bufView.put(i, buf.get(i))
                            val req = StunCodec.decodeMessage(bufView, 0, len)
                            if (req != null) {
                                when (req.messageType) {
                                    StunCodec.ALLOCATE_REQUEST -> {
                                        val mi = req.getAttribute(StunCodec.ATTR_MESSAGE_INTEGRITY)
                                        if (mi == null) {
                                            val respBuf = BufferView.allocate(512)
                                            val attrs = listOf(
                                                StunCodec.StunAttribute.ErrorCode(401, "Unauthorized"),
                                                StunCodec.StunAttribute.Text(StunCodec.ATTR_REALM, "test-realm"),
                                                StunCodec.StunAttribute.Text(StunCodec.ATTR_NONCE, "nonce-999")
                                            )
                                            val written = StunCodec.encodeMessage(StunCodec.ALLOCATE_ERROR, req.transactionId, attrs, respBuf)
                                            val respArr = ByteArray(written) { respBuf.get(it) }
                                            turnChannel.send(ByteBuffer.wrap(respArr), sender)
                                        } else {
                                            val respBuf = BufferView.allocate(512)
                                            val attrs = listOf(
                                                StunCodec.StunAttribute.Lifetime(600),
                                                StunCodec.StunAttribute.XorSocketAddress(
                                                    attrType = StunCodec.ATTR_XOR_RELAYED_ADDRESS,
                                                    host = "127.0.0.1",
                                                    port = turnPort
                                                )
                                            )
                                            val key = StunCodec.computeKey("user", "test-realm", "pass")
                                            val written = StunCodec.encodeMessage(StunCodec.ALLOCATE_SUCCESS, req.transactionId, attrs, respBuf, integrityKey = key)
                                            val respArr = ByteArray(written) { respBuf.get(it) }
                                            turnChannel.send(ByteBuffer.wrap(respArr), sender)
                                        }
                                    }
                                    StunCodec.CREATE_PERMISSION_REQUEST -> {
                                        val respBuf = BufferView.allocate(512)
                                        val key = StunCodec.computeKey("user", "test-realm", "pass")
                                        val written = StunCodec.encodeMessage(StunCodec.CREATE_PERMISSION_SUCCESS, req.transactionId, emptyList(), respBuf, integrityKey = key)
                                        val respArr = ByteArray(written) { respBuf.get(it) }
                                        turnChannel.send(ByteBuffer.wrap(respArr), sender)
                                    }
                                    StunCodec.CHANNEL_BIND_REQUEST -> {
                                        val respBuf = BufferView.allocate(512)
                                        val key = StunCodec.computeKey("user", "test-realm", "pass")
                                        val written = StunCodec.encodeMessage(StunCodec.CHANNEL_BIND_SUCCESS, req.transactionId, emptyList(), respBuf, integrityKey = key)
                                        val respArr = ByteArray(written) { respBuf.get(it) }
                                        turnChannel.send(ByteBuffer.wrap(respArr), sender)
                                    }
                                }
                            }
                        } else if (b0 in 0x40..0x7F) {
                            // ChannelData: strip 4-byte header and forward to VPS server!
                            val payloadLen = (buf.getShort(2).toInt() and 0xFFFF).coerceAtMost(len - 4)
                            val fwd = ByteArray(payloadLen)
                            for (i in 0 until payloadLen) {
                                fwd[i] = buf.get(4 + i)
                            }
                            turnChannel.send(ByteBuffer.wrap(fwd), InetSocketAddress("127.0.0.1", vpsPort))
                        }
                    } else {
                        // B. Response from VPS server to TURN relay -> wrap in ChannelData 0x4001 and forward to client!
                        val clientAddr = clientTurnAddr
                        if (clientAddr != null) {
                            val wirePkt = ByteArray(4 + len)
                            wirePkt[0] = 0x40
                            wirePkt[1] = 0x01
                            wirePkt[2] = ((len shr 8) and 0xFF).toByte()
                            wirePkt[3] = (len and 0xFF).toByte()
                            for (i in 0 until len) {
                                wirePkt[4 + i] = buf.get(i)
                            }
                            turnChannel.send(ByteBuffer.wrap(wirePkt), clientAddr)
                        }
                    }
                }
            }
        }

        // Configure engine pointing directly to an unreachable direct port (e.g. 59999)
        // but with valid fallback turnHost and credentials pointing to our mock TURN server!
        val config = WhiteProxyConfig(
            serverHost = "127.0.0.1",
            serverPorts = listOf(59999), // unreachable directly -> triggers probe failure
            sharedSecret = sharedSecret,
            parallelChannels = 1,
            connectionMode = WhiteProxyConfig.MODE_AUTO,
            turnHost = "127.0.0.1",
            turnPort = turnPort,
            turnUsername = "user",
            turnPassword = "pass"
        )

        val engine = WhiteTunnelEngine(
            tunDevice = null,
            config = config,
            connectivityProber = object : NetworkConnectivityProber {
                override suspend fun probeGoogle(timeoutMs: Long): Boolean = false
                override suspend fun probeYandex(timeoutMs: Long): Boolean = true
                override suspend fun probeVk(timeoutMs: Long): Boolean = true
                override suspend fun evaluateConnectivity(timeoutMs: Long): ConnectivityAssessment =
                    ConnectivityAssessment.WHITELIST_MODE_ACTIVE
            }
        )

        try {
            val connected = engine.reconnect()
            assertTrue(connected, "Must successfully connect via TURN fallback")
            assertEquals(1, engine.activeChannels.size)
            assertTrue(engine.activeChannels.first() is TurnRelayedSocketChannel, "Channel must be TurnRelayedSocketChannel")
            assertEquals(PortHandshakeState.SRTP_ACTIVE, engine.activeDtlsEngines.first().state.get())
        } finally {
            engine.stop()
            vpsJob.cancel()
            turnJob.cancel()
            runCatching { vpsChannel.close() }
            runCatching { turnChannel.close() }
        }
    }
}
