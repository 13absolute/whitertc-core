package com.whitertc.core.engine

import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.config.WhiteProxyConfig
import com.whitertc.core.connectivity.ConnectivityAssessment
import com.whitertc.core.connectivity.NetworkConnectivityProber
import com.whitertc.core.provider.ProbeTarget
import com.whitertc.core.protocol.CovertDtlsEngine
import com.whitertc.core.protocol.PortHandshakeState
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.transport.TurnRelayedSocketChannel
import com.whitertc.core.turn.ResolvedTurnSession
import com.whitertc.core.turn.SignalingResolver

class DynamicWhitelistMigrationIntegrationTest {

    private class ControllableConnectivityProber : NetworkConnectivityProber {
        val isGoogleOk = AtomicBoolean(true)
        val isDomesticOk = AtomicBoolean(true)

        override suspend fun probeGoogle(timeoutMs: Long): Boolean = isGoogleOk.get()
        override suspend fun probeYandex(timeoutMs: Long): Boolean = isDomesticOk.get()
        override suspend fun probeDomestic(customProbes: List<ProbeTarget>, timeoutMs: Long): Boolean = isDomesticOk.get()

        override suspend fun evaluateConnectivity(timeoutMs: Long): ConnectivityAssessment {
            return if (isGoogleOk.get()) {
                ConnectivityAssessment.GLOBAL_NET_SERVER_DOWN
            } else if (isDomesticOk.get()) {
                ConnectivityAssessment.WHITELIST_MODE_ACTIVE
            } else {
                ConnectivityAssessment.NO_INTERNET
            }
        }
    }

    private class MockSignalingResolver(private val turnPort: Int) : SignalingResolver {
        val resolveCalls = AtomicInteger(0)

        override suspend fun resolve(
            providerType: String,
            source: String,
            count: Int,
            onProgress: (resolvedCount: Int, total: Int, stage: String) -> Unit
        ): List<ResolvedTurnSession> {
            resolveCalls.incrementAndGet()
            return (0 until count).map { i ->
                ResolvedTurnSession(
                    callId = "vk-call-session-$i",
                    username = "user",
                    password = "pass",
                    turnUrls = listOf("turn:127.0.0.1:$turnPort"),
                    stunUrls = emptyList(),
                    primaryTurnAddress = "127.0.0.1" to turnPort
                )
            }
        }
    }

    private class MockTurnServer(
        val turnChannel: DatagramChannel,
        val turnPort: Int,
        val vpsAddress: InetSocketAddress
    ) {
        val clientRelays = ConcurrentHashMap<InetSocketAddress, DatagramChannel>()
        val clientChannels = ConcurrentHashMap<InetSocketAddress, Short>()
        val relayPorts = ConcurrentHashMap.newKeySet<Int>()
        val allocatedChannels = mutableListOf<DatagramChannel>()

        fun isTurnPort(port: Int): Boolean = relayPorts.contains(port)

        fun start(scope: CoroutineScope) = scope.launch(Dispatchers.IO) {
            val buf = ByteBuffer.allocate(4096)
            val key = StunCodec.computeKey("user", "vk-realm", "pass")

            while (isActive && turnChannel.isOpen) {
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

                    if (b0 in 0..3) {
                        // STUN Control packet (Allocate, Permission, ChannelBind)
                        val bufView = BufferView.allocate(len)
                        for (i in 0 until len) bufView.put(i, buf.get(i))
                        val req = StunCodec.decodeMessage(bufView, 0, len) ?: continue

                        when (req.messageType) {
                            StunCodec.ALLOCATE_REQUEST -> {
                                val mi = req.getAttribute(StunCodec.ATTR_MESSAGE_INTEGRITY)
                                if (mi == null) {
                                    val respBuf = BufferView.allocate(512)
                                    val attrs = listOf(
                                        StunCodec.StunAttribute.ErrorCode(401, "Unauthorized"),
                                        StunCodec.StunAttribute.Text(StunCodec.ATTR_REALM, "vk-realm"),
                                        StunCodec.StunAttribute.Text(StunCodec.ATTR_NONCE, "vk-nonce-999")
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
                                    val written = StunCodec.encodeMessage(StunCodec.ALLOCATE_SUCCESS, req.transactionId, attrs, respBuf, integrityKey = key)
                                    val respArr = ByteArray(written) { respBuf.get(it) }
                                    turnChannel.send(ByteBuffer.wrap(respArr), sender)
                                }
                            }
                            StunCodec.CREATE_PERMISSION_REQUEST -> {
                                val respBuf = BufferView.allocate(512)
                                val written = StunCodec.encodeMessage(StunCodec.CREATE_PERMISSION_SUCCESS, req.transactionId, emptyList(), respBuf, integrityKey = key)
                                val respArr = ByteArray(written) { respBuf.get(it) }
                                turnChannel.send(ByteBuffer.wrap(respArr), sender)
                            }
                            StunCodec.CHANNEL_BIND_REQUEST -> {
                                val chanAttr = req.getAttribute(StunCodec.ATTR_CHANNEL_NUMBER) as? StunCodec.StunAttribute.ChannelNumber
                                val chanNum = chanAttr?.channel ?: 0x4001.toShort()
                                clientChannels[sender] = chanNum

                                val relayCh = DatagramChannel.open().apply {
                                    configureBlocking(false)
                                    bind(InetSocketAddress("127.0.0.1", 0))
                                }
                                val rPort = (relayCh.localAddress as InetSocketAddress).port
                                relayPorts.add(rPort)
                                allocatedChannels.add(relayCh)
                                clientRelays[sender] = relayCh

                                // Forward VPS responses back to client wrapped in ChannelData header
                                scope.launch(Dispatchers.IO) {
                                    val rBuf = ByteBuffer.allocate(4096)
                                    while (isActive && relayCh.isOpen && turnChannel.isOpen) {
                                        rBuf.clear()
                                        val vpsSender = try {
                                            relayCh.receive(rBuf) as? InetSocketAddress
                                        } catch (_: Exception) {
                                            break
                                        }
                                        if (vpsSender != null) {
                                            rBuf.flip()
                                            val rLen = rBuf.remaining()
                                            val wire = ByteBuffer.allocate(4 + rLen)
                                            wire.put(((chanNum.toInt() shr 8) and 0xFF).toByte())
                                            wire.put((chanNum.toInt() and 0xFF).toByte())
                                            wire.put(((rLen shr 8) and 0xFF).toByte())
                                            wire.put((rLen and 0xFF).toByte())
                                            wire.put(rBuf)
                                            wire.flip()
                                            try {
                                                if (turnChannel.isOpen) {
                                                    turnChannel.send(wire, sender)
                                                }
                                            } catch (_: Exception) {
                                                break
                                            }
                                        }
                                    }
                                }

                                val respBuf = BufferView.allocate(512)
                                val written = StunCodec.encodeMessage(StunCodec.CHANNEL_BIND_SUCCESS, req.transactionId, emptyList(), respBuf, integrityKey = key)
                                val respArr = ByteArray(written) { respBuf.get(it) }
                                turnChannel.send(ByteBuffer.wrap(respArr), sender)
                            }
                        }
                    } else if (b0 in 0x40..0x7F) {
                        // ChannelData packet from client -> strip 4-byte header and relay to VPS
                        val relayCh = clientRelays[sender]
                        if (relayCh != null && len >= 4) {
                            buf.position(4)
                            relayCh.send(buf, vpsAddress)
                        }
                    }
                }
            }
        }

        fun closeAll() {
            runCatching { turnChannel.close() }
            allocatedChannels.forEach { runCatching { it.close() } }
        }
    }

    private class MockVpsServer(
        val channel: DatagramChannel,
        val port: Int,
        val sharedSecret: String
    ) {
        val directBlocked = AtomicBoolean(false)
        lateinit var turnServer: MockTurnServer
        val dtlsEngines = ConcurrentHashMap<InetSocketAddress, CovertDtlsEngine>()

        fun start(scope: CoroutineScope) = scope.launch(Dispatchers.IO) {
            val buf = ByteBuffer.allocate(4096)
            val secretBytes = sharedSecret.encodeToByteArray().copyOf(32)

            while (isActive && channel.isOpen) {
                buf.clear()
                val sender = try {
                    channel.receive(buf) as? InetSocketAddress
                } catch (_: Exception) {
                    break
                }
                if (sender != null) {
                    val isFromTurn = turnServer.isTurnPort(sender.port)
                    if (directBlocked.get() && !isFromTurn) {
                        // Direct client packet blocked by simulated ISP / DPI censorship
                        continue
                    }
                    buf.flip()
                    val len = buf.remaining()
                    val b0 = buf.get(0).toInt() and 0xFF

                    if (b0 in 0..3) {
                        // STUN Binding Request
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
                                serverIcePwd = secretBytes
                            )
                            val dtls = dtlsEngines.computeIfAbsent(sender) {
                                CovertDtlsEngine(isClient = false, portIndex = 0)
                            }
                            dtls.onStunBindingValidated()
                            channel.send(ByteBuffer.wrap(resp), sender)
                        }
                    } else if (b0 in 20..25) {
                        // DTLS handshake packets
                        val arr = ByteArray(len)
                        buf.get(arr)
                        val dtls = dtlsEngines.computeIfAbsent(sender) {
                            CovertDtlsEngine(isClient = false, portIndex = 0)
                        }
                        val outFlight = dtls.processInboundDtlsPacket(arr, 0, len)
                        if (outFlight != null) {
                            channel.send(ByteBuffer.wrap(outFlight), sender)
                        }
                    } else if (b0 in 128..191) {
                        // SRTP / RTP data: echo back to keep channel alive
                        val copy = ByteArray(len)
                        buf.get(copy)
                        channel.send(ByteBuffer.wrap(copy), sender)
                    }
                }
            }
        }
    }

    @Test
    fun testDirectToWhitelistFailoverTo24TurnChannelsAndSeamlessReturn() = runTest {
        val sharedSecret = "0123456789abcdef0123456789abcdef"

        // 1. VPS server setup
        val vpsChannel = withContext(Dispatchers.IO) {
            DatagramChannel.open().apply {
                configureBlocking(false)
                bind(InetSocketAddress("127.0.0.1", 0))
            }
        }
        val vpsPort = (vpsChannel.localAddress as InetSocketAddress).port
        val vpsServer = MockVpsServer(vpsChannel, vpsPort, sharedSecret)

        // 2. TURN relay setup
        val turnChannel = withContext(Dispatchers.IO) {
            DatagramChannel.open().apply {
                configureBlocking(false)
                bind(InetSocketAddress("127.0.0.1", 0))
            }
        }
        val turnPort = (turnChannel.localAddress as InetSocketAddress).port
        val turnServer = MockTurnServer(turnChannel, turnPort, InetSocketAddress("127.0.0.1", vpsPort))
        vpsServer.turnServer = turnServer

        val vpsJob = vpsServer.start(this)
        val turnJob = turnServer.start(this)

        val prober = ControllableConnectivityProber()
        val resolver = MockSignalingResolver(turnPort)

        val config = WhiteProxyConfig(
            serverHost = "127.0.0.1",
            serverPorts = listOf(vpsPort),
            sharedSecret = sharedSecret,
            providerType = WhiteProxyConfig.PROVIDER_VK_CALLS,
            signalingSource = "https://vk.com/call/join/integration-test",
            parallelChannels = 24,
            connectionMode = WhiteProxyConfig.MODE_AUTO,
            consentTimeoutMs = 300L,
            directProbeIntervalMs = 200L
        )

        val engine = WhiteTunnelEngine(
            tunDevice = null,
            config = config,
            signalingResolver = resolver,
            connectivityProber = prober
        )

        try {
            // STEP 1: Initial connection on Direct WebRTC (all 24 streams)
            engine.start()
            assertIs<TunnelStatus.Connected>(engine.status.value, "Engine must successfully connect directly initially")
            val deadlineDirectInit = System.currentTimeMillis() + 5000L
            while (System.currentTimeMillis() < deadlineDirectInit && engine.activeChannels.size < 24) {
                delay(20)
            }
            assertEquals(24, engine.activeChannels.size, "Must establish all 24 parallel streams")
            assertTrue(
                engine.activeChannels.none { it is TurnRelayedSocketChannel },
                "All 24 channels must be Direct WebRTC, not TURN relayed"
            )
            assertEquals(0, resolver.resolveCalls.get(), "Must not resolve TURN sessions when direct is operational")

            // STEP 2: Whitelist mode strikes! Direct VPS traffic blocked, Google blocked, Domestic (VK/Yandex) alive
            vpsServer.directBlocked.set(true)
            prober.isGoogleOk.set(false)
            prober.isDomesticOk.set(true)

            // Watchdog detects silence (consentTimeoutMs = 300ms) and triggers auto-reconnect via VK TURN
            val deadlineTurn = System.currentTimeMillis() + 4000L
            while (System.currentTimeMillis() < deadlineTurn) {
                if (engine.activeChannels.size == 24 && engine.activeChannels.all { it is TurnRelayedSocketChannel }) {
                    break
                }
                delay(50)
            }

            assertEquals(24, engine.activeChannels.size, "All 24 streams must be active on TURN fallback")
            assertTrue(
                engine.activeChannels.all { it is TurnRelayedSocketChannel },
                "All 24 channels must successfully failover to TurnRelayedSocketChannel"
            )
            assertTrue(resolver.resolveCalls.get() >= 1, "SignalingResolver must be called for VK TURN sessions")

            // STEP 3: Censorship lifted! Direct VPS unblocked, Google accessible again
            vpsServer.directBlocked.set(false)
            prober.isGoogleOk.set(true)

            // Underlay watchdog probes direct path every 200ms and triggers seamless migration back to Direct
            val deadlineDirect = System.currentTimeMillis() + 4000L
            while (System.currentTimeMillis() < deadlineDirect) {
                if (engine.activeChannels.size == 24 && engine.activeChannels.none { it is TurnRelayedSocketChannel }) {
                    break
                }
                delay(50)
            }

            assertEquals(24, engine.activeChannels.size, "Must maintain all 24 channels after migration to Direct")
            assertTrue(
                engine.activeChannels.none { it is TurnRelayedSocketChannel },
                "All 24 channels must seamlessly migrate back to Direct WebRTC once connectivity is restored"
            )
        } finally {
            engine.stop()
            vpsJob.cancel()
            turnJob.cancel()
            turnServer.closeAll()
            runCatching { vpsChannel.close() }
        }
    }

    @Test
    fun testColdStartInWhitelistModeWith24TurnChannelsAndSeamlessReturnToDirect() = runTest {
        val sharedSecret = "0123456789abcdef0123456789abcdef"

        // 1. VPS server setup (initially blocked)
        val vpsChannel = withContext(Dispatchers.IO) {
            DatagramChannel.open().apply {
                configureBlocking(false)
                bind(InetSocketAddress("127.0.0.1", 0))
            }
        }
        val vpsPort = (vpsChannel.localAddress as InetSocketAddress).port
        val vpsServer = MockVpsServer(vpsChannel, vpsPort, sharedSecret)
        vpsServer.directBlocked.set(true) // Direct is blocked from the very start

        // 2. TURN relay setup
        val turnChannel = withContext(Dispatchers.IO) {
            DatagramChannel.open().apply {
                configureBlocking(false)
                bind(InetSocketAddress("127.0.0.1", 0))
            }
        }
        val turnPort = (turnChannel.localAddress as InetSocketAddress).port
        val turnServer = MockTurnServer(turnChannel, turnPort, InetSocketAddress("127.0.0.1", vpsPort))
        vpsServer.turnServer = turnServer

        val vpsJob = vpsServer.start(this)
        val turnJob = turnServer.start(this)

        val prober = ControllableConnectivityProber().apply {
            isGoogleOk.set(false) // RuNet whitelist active
            isDomesticOk.set(true)
        }
        val resolver = MockSignalingResolver(turnPort)

        val config = WhiteProxyConfig(
            serverHost = "127.0.0.1",
            serverPorts = listOf(vpsPort),
            sharedSecret = sharedSecret,
            providerType = WhiteProxyConfig.PROVIDER_VK_CALLS,
            signalingSource = "https://vk.com/call/join/cold-start",
            parallelChannels = 24,
            connectionMode = WhiteProxyConfig.MODE_AUTO,
            consentTimeoutMs = 1200L,
            directProbeIntervalMs = 200L
        )

        val engine = WhiteTunnelEngine(
            tunDevice = null,
            config = config,
            signalingResolver = resolver,
            connectivityProber = prober
        )

        try {
            // STEP 1: Cold start in Whitelist mode -> must resolve and connect via VK TURN immediately
            engine.start()
            assertIs<TunnelStatus.Connected>(engine.status.value, "Engine must connect via TURN during whitelist mode")
            val deadlineTurn = System.currentTimeMillis() + 5000L
            while (System.currentTimeMillis() < deadlineTurn && engine.activeChannels.size < 24) {
                delay(20)
            }
            assertEquals(24, engine.activeChannels.size, "Must establish all 24 parallel streams over TURN")
            assertTrue(
                engine.activeChannels.all { it is TurnRelayedSocketChannel },
                "All 24 streams must be TurnRelayedSocketChannel"
            )
            assertTrue(resolver.resolveCalls.get() >= 1, "SignalingResolver must be invoked on cold start")

            // STEP 2: Whitelist mode lifted -> Direct path comes alive
            vpsServer.directBlocked.set(false)
            prober.isGoogleOk.set(true)

            // Watchdog detects direct server availability and triggers seamless migration
            val deadline = System.currentTimeMillis() + 4000L
            while (System.currentTimeMillis() < deadline) {
                if (engine.activeChannels.size == 24 && engine.activeChannels.none { it is TurnRelayedSocketChannel }) {
                    break
                }
                delay(50)
            }

            assertEquals(24, engine.activeChannels.size, "Must have 24 active channels after migration")
            assertTrue(
                engine.activeChannels.none { it is TurnRelayedSocketChannel },
                "Must seamlessly switch all 24 channels to Direct WebRTC when direct VPS becomes reachable"
            )
        } finally {
            engine.stop()
            vpsJob.cancel()
            turnJob.cancel()
            turnServer.closeAll()
            runCatching { vpsChannel.close() }
        }
    }

    @Test
    fun testServerDownWithoutWhitelistDoesNotSpamVkRelay() = runTest {
        val prober = ControllableConnectivityProber().apply {
            isGoogleOk.set(true) // Google is UP -> global internet functional
            isDomesticOk.set(true)
        }
        val resolver = MockSignalingResolver(turnPort = 3478)

        val config = WhiteProxyConfig(
            serverHost = "127.0.0.1",
            serverPorts = listOf(59998), // dead port
            sharedSecret = "32-bytes-long-super-secret-key!",
            providerType = WhiteProxyConfig.PROVIDER_VK_CALLS,
            signalingSource = "https://vk.com/call/join/server-down",
            parallelChannels = 24,
            connectionMode = WhiteProxyConfig.MODE_AUTO,
            directProbeIntervalMs = 200L
        )

        val engine = WhiteTunnelEngine(
            tunDevice = null,
            config = config,
            signalingResolver = resolver,
            connectivityProber = prober
        )

        val connected = engine.reconnect()
        assertFalse(connected, "Must not connect when direct server is down and global internet is up")
        assertEquals(0, resolver.resolveCalls.get(), "Must NEVER call SignalingResolver if server is down (anti-spam)")

        val status = engine.status.value
        assertIs<TunnelStatus.Error>(status)
        assertTrue(status.message.contains("server is down", ignoreCase = true))
    }
}
