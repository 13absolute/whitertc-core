package com.whitertc.server.webrtc.testing.impl

import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.ClosedChannelException
import java.nio.channels.DatagramChannel
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.launch
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.buffer.asBufferView
import com.whitertc.core.crypto.*
import com.whitertc.core.protocol.CovertDtlsEngine
import com.whitertc.core.protocol.MediaTrackProfile
import com.whitertc.core.protocol.PortHandshakeState
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.protocol.*
import com.whitertc.core.protocol.WebRtcMimicFramer
import com.whitertc.server.config.ServerConfig
import com.whitertc.server.net.TurnEpollServer
import com.whitertc.server.router.TurnDataplaneRouter
import com.whitertc.server.session.ClientSessionManager
import com.whitertc.server.tun.VirtualLoopbackTun
import com.whitertc.server.webrtc.testing.harness.Direction
import com.whitertc.server.webrtc.testing.harness.PacketCaptureTap
import com.whitertc.server.webrtc.testing.harness.SessionConfig
import com.whitertc.server.webrtc.testing.harness.WebRtcMimicProtocolAdapter

typealias WhiteProxyWebRtcAdapter = WhiteRtcWebRtcAdapter

class WhiteRtcWebRtcAdapter : WebRtcMimicProtocolAdapter {

    override val captureTap = PacketCaptureTap()

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val isRunning = AtomicBoolean(true)

    private var serverPort: Int = 0
    private var serverAddress: InetSocketAddress = InetSocketAddress("127.0.0.1", 0)
    private var clientAddress: InetSocketAddress = InetSocketAddress("127.0.0.1", 0)

    private var serverEpoll: TurnEpollServer? = null
    private var router: TurnDataplaneRouter? = null
    private var virtualTun: VirtualLoopbackTun? = null
    private var sessionManager: ClientSessionManager? = null

    private var clientChannel: DatagramChannel? = null
    private var clientDtls: CovertDtlsEngine? = null
    private var clientMimic: WebRtcMimicFramer? = null
    private var clientNoise: NoiseTunnelSession? = null

    private val serverReceived = MutableSharedFlow<ByteArray>(replay = 64, extraBufferCapacity = 2000)
    private val clientReceived = MutableSharedFlow<ByteArray>(replay = 64, extraBufferCapacity = 2000)

    private val clientSeqCounter = AtomicInteger(1)
    private var currentConfig: SessionConfig = SessionConfig()

    private fun ensureServerRunning(config: SessionConfig = currentConfig) {
        if (serverEpoll != null) return
        val serverSecret = config.icePwdServer.toByteArray(Charsets.UTF_8).copyOf(32)
        val tun = VirtualLoopbackTun()
        virtualTun = tun
        val sm = ClientSessionManager(serverSecret)
        sessionManager = sm

        val epoll = TurnEpollServer(listenPort = 0, workerThreads = 1)
        serverEpoll = epoll
        epoll.start { ctx, packet ->
            router?.processInboundPacket(ctx, packet)
        }

        serverPort = epoll.actualPort
        serverAddress = InetSocketAddress("127.0.0.1", serverPort)

        val srvConfig = ServerConfig(
            listenPort = serverPort,
            sharedSecret = config.icePwdServer,
            mtu = config.mtu
        )
        val r = TurnDataplaneRouter(srvConfig, tun, sm)
        router = r
        r.start()
    }

    override suspend fun establishSession(config: SessionConfig): Boolean {
        currentConfig = config
        ensureServerRunning(config)

        val serverSecret = config.icePwdServer.toByteArray(Charsets.UTF_8).copyOf(32)

        // 3. Setup Client Socket
        val clChannel = DatagramChannel.open()
        clChannel.configureBlocking(false)
        try {
            if (config.clientAddress.port > 0) {
                clChannel.bind(InetSocketAddress("127.0.0.1", config.clientAddress.port))
            }
        } catch (_: Exception) {}
        clChannel.connect(serverAddress)
        clientChannel = clChannel
        clientAddress = clChannel.localAddress as InetSocketAddress

        clientMimic = WebRtcMimicFramer(
            videoSsrc = 0x5A6B7C8D,
            audioSsrc = 0x1E2F3A4B,
            portIndex = 0,
            profile = MediaTrackProfile.VP8_SIMULCAST_MID,
            noiseAeadKey = serverSecret
        )

        clientNoise = NoiseTunnelSession(
            sendKeyBytes = serverSecret,
            recvKeyBytes = serverSecret,
            sessionIndex = TurnDataplaneRouter.DEFAULT_CLIENT_IP
        )

        // 4. Client sends authentic STUN ICE Binding Request
        val stunReqBytes = StunCodec.createIceBindingRequest(
            serverUfrag = config.iceUfragServer,
            clientUfrag = config.iceUfragClient,
            serverIcePwd = serverSecret
        )
        clChannel.write(ByteBuffer.wrap(stunReqBytes))
        captureTap.record(Direction.CLIENT_TO_SERVER, clientAddress, serverAddress, stunReqBytes)

        // Wait for STUN Binding Success
        val buf = ByteBuffer.allocate(2048)
        val stunDeadline = System.currentTimeMillis() + 15000L
        var lastStunSend = System.currentTimeMillis()
        var stunSuccess = false
        while (System.currentTimeMillis() < stunDeadline) {
            buf.clear()
            val n = clChannel.read(buf)
            if (n > 0) {
                buf.flip()
                val respBytes = ByteArray(n)
                buf.get(respBytes)
                captureTap.record(Direction.SERVER_TO_CLIENT, serverAddress, clientAddress, respBytes)
                if (respBytes.size >= 20 && (respBytes[0].toInt() and 0xFF) in 0..3) {
                    stunSuccess = true
                    break
                }
            } else if (System.currentTimeMillis() - lastStunSend >= 600L) {
                clChannel.write(ByteBuffer.wrap(stunReqBytes))
                lastStunSend = System.currentTimeMillis()
            }
            delay(5)
        }

        if (!stunSuccess) {
            return false
        }

        // 5. In-Band DTLS Handshake
        val dtls = CovertDtlsEngine(
            isClient = true,
            portIndex = 0,
            expectedPeerCertSha256 = config.expectedServerCertSha256
        )
        clientDtls = dtls

        val flight1 = dtls.onStunBindingValidated()
        if (flight1 == null) return false

        clChannel.write(ByteBuffer.wrap(flight1))
        captureTap.record(Direction.CLIENT_TO_SERVER, clientAddress, serverAddress, flight1)

        val dtlsDeadline = System.currentTimeMillis() + 20000L
        var lastFlight1Send = System.currentTimeMillis()
        var handshakeCompleted = false

        while (System.currentTimeMillis() < dtlsDeadline) {
            buf.clear()
            val n = clChannel.read(buf)
            if (n > 0) {
                buf.flip()
                val pkt = ByteArray(n)
                buf.get(pkt)
                captureTap.record(Direction.SERVER_TO_CLIENT, serverAddress, clientAddress, pkt)

                val nextFlight = dtls.processInboundDtlsPacket(pkt, 0, n)
                if (nextFlight != null) {
                    clChannel.write(ByteBuffer.wrap(nextFlight))
                    captureTap.record(Direction.CLIENT_TO_SERVER, clientAddress, serverAddress, nextFlight)
                }

                if (dtls.state.get() == PortHandshakeState.FAILED) {
                    return false
                }

                if (dtls.state.get() == PortHandshakeState.SRTP_ACTIVE) {
                    handshakeCompleted = true
                    break
                }
            } else if (dtls.state.get() == PortHandshakeState.DTLS_HANDSHAKING && System.currentTimeMillis() - lastFlight1Send >= 1000L) {
                clChannel.write(ByteBuffer.wrap(flight1))
                lastFlight1Send = System.currentTimeMillis()
            }
            delay(5)
        }

        if (!handshakeCompleted) return false

        startBackgroundWorkers()
        return true
    }

    private var tunReaderJob: Job? = null
    private var clientReaderJob: Job? = null

    private fun startBackgroundWorkers() {
        val tun = virtualTun ?: return
        val mimic = clientMimic ?: return

        if (tunReaderJob == null) {
            tunReaderJob = scope.launch {
                while (isRunning.get()) {
                    val pkt = tun.pollInboundPacket()
                    if (pkt != null) {
                        if (pkt.size >= 20 && (pkt[0].toInt() and 0xF0) == 0x40) {
                            val ihl = (pkt[0].toInt() and 0x0F) * 4
                            if (pkt.size > ihl) {
                                val innerPayload = pkt.copyOfRange(ihl, pkt.size)
                                serverReceived.emit(innerPayload)
                            }
                        }
                        serverReceived.emit(pkt)
                    } else {
                        delay(2)
                    }
                }
            }
        }

        clientReaderJob?.cancel()
        clientReaderJob = scope.launch {
            val rxBuf = ByteBuffer.allocateDirect(4096)
            while (isRunning.get()) {
                rxBuf.clear()
                try {
                    val ch = clientChannel ?: break
                    if (!ch.isOpen) {
                        delay(5)
                        continue
                    }
                    val n = ch.read(rxBuf)
                    if (n > 0) {
                        rxBuf.flip()
                        val wireBytes = ByteArray(n)
                        rxBuf.get(wireBytes)
                        captureTap.record(Direction.SERVER_TO_CLIENT, serverAddress, clientAddress, wireBytes)

                        val chunk = mimic.unframeSrtpPacket(wireBytes, 0, n)
                        if (chunk != null) {
                            val payload = chunk.slicePayload
                            if (payload.size >= 2) {
                                val pktLen = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
                                if (pktLen > 0 && 2 + pktLen <= payload.size) {
                                    clientReceived.emit(payload.copyOfRange(2, 2 + pktLen))
                                } else {
                                    clientReceived.emit(payload)
                                }
                            } else {
                                clientReceived.emit(payload)
                            }
                        }
                    } else {
                        delay(2)
                    }
                } catch (_: ClosedChannelException) {
                    delay(5)
                } catch (_: Exception) {
                    delay(5)
                }
            }
        }
    }

    override suspend fun sendTunnelDataClientToServer(plaintextData: ByteArray) {
        val clChannel = clientChannel ?: return
        val mimic = clientMimic ?: return

        // Frame & Encrypt via single-pass balanced video batch
        val chunks = mimic.frameAndSplitBalancedVideoBatch(listOf(plaintextData))
        for (chunk in chunks) {
            clChannel.write(ByteBuffer.wrap(chunk))
            captureTap.record(Direction.CLIENT_TO_SERVER, clientAddress, serverAddress, chunk)
        }
    }

    override suspend fun sendTunnelDataServerToClient(plaintextData: ByteArray) {
        val tun = virtualTun ?: return
        val ipDatagram = if (plaintextData.isNotEmpty() && (plaintextData[0].toInt() and 0xF0) == 0x40) {
            plaintextData
        } else {
            createSyntheticIpv4(
                srcIp = 0x08080808,
                dstIp = TurnDataplaneRouter.DEFAULT_CLIENT_IP,
                payload = plaintextData
            )
        }
        tun.injectOutboundPacket(ipDatagram)
        delay(10)
    }

    override fun serverReceivedPlaintext(): Flow<ByteArray> = serverReceived.asSharedFlow()

    override fun clientReceivedPlaintext(): Flow<ByteArray> = clientReceived.asSharedFlow()

    override suspend fun injectRawUdpToServer(
        source: InetSocketAddress,
        rawUdpPayload: ByteArray
    ): List<ByteArray> {
        ensureServerRunning()
        val injChannel = DatagramChannel.open()
        injChannel.configureBlocking(false)
        injChannel.connect(serverAddress)

        injChannel.write(ByteBuffer.wrap(rawUdpPayload))
        captureTap.record(Direction.CLIENT_TO_SERVER, source, serverAddress, rawUdpPayload)

        val responses = mutableListOf<ByteArray>()
        val buf = ByteBuffer.allocate(2048)
        val deadline = System.currentTimeMillis() + 80L

        while (System.currentTimeMillis() < deadline) {
            buf.clear()
            val n = injChannel.read(buf)
            if (n > 0) {
                buf.flip()
                val resp = ByteArray(n)
                buf.get(resp)
                responses.add(resp)
                captureTap.record(Direction.SERVER_TO_CLIENT, serverAddress, source, resp)
            }
            delay(5)
        }

        injChannel.close()
        return responses
    }

    override suspend fun injectRawUdpToClient(
        source: InetSocketAddress,
        rawUdpPayload: ByteArray
    ): List<ByteArray> {
        captureTap.record(Direction.SERVER_TO_CLIENT, source, clientAddress, rawUdpPayload)
        return emptyList()
    }

    override suspend fun triggerIceRestart(newClientAddress: InetSocketAddress): Boolean {
        ensureServerRunning()
        val oldChannel = clientChannel
        oldChannel?.close()

        val newChannel = DatagramChannel.open()
        newChannel.configureBlocking(false)
        try {
            if (newClientAddress.port > 0) {
                newChannel.bind(InetSocketAddress("127.0.0.1", newClientAddress.port))
            }
        } catch (_: Exception) {}
        newChannel.connect(serverAddress)
        clientChannel = newChannel
        clientAddress = newChannel.localAddress as InetSocketAddress

        val serverSecret = currentConfig.icePwdServer.toByteArray(Charsets.UTF_8).copyOf(32)

        val stunReqBytes = StunCodec.createIceBindingRequest(
            serverUfrag = currentConfig.iceUfragServer,
            clientUfrag = currentConfig.iceUfragClient,
            serverIcePwd = serverSecret
        )
        newChannel.write(ByteBuffer.wrap(stunReqBytes))
        captureTap.record(Direction.CLIENT_TO_SERVER, clientAddress, serverAddress, stunReqBytes)

        val buf = ByteBuffer.allocate(2048)
        val deadline = System.currentTimeMillis() + 1000L
        while (System.currentTimeMillis() < deadline) {
            buf.clear()
            val n = newChannel.read(buf)
            if (n > 0) {
                buf.flip()
                val respBytes = ByteArray(n)
                buf.get(respBytes)
                captureTap.record(Direction.SERVER_TO_CLIENT, serverAddress, clientAddress, respBytes)
                if (respBytes.size >= 20 && (respBytes[0].toInt() and 0xFF) in 0..3) {
                    break
                }
            }
            delay(5)
        }

        startBackgroundWorkers()
        delay(10)
        return true
    }

    private fun createSyntheticIpv4(srcIp: Int, dstIp: Int, payload: ByteArray): ByteArray {
        val totalLength = 20 + payload.size
        val packet = ByteArray(totalLength)
        packet[0] = 0x45.toByte() // IPv4, IHL 5
        packet[9] = 17.toByte()   // UDP
        val buf = ByteBuffer.wrap(packet)
        buf.putShort(2, totalLength.toShort())
        buf.putShort(4, clientSeqCounter.getAndIncrement().toShort())
        buf.put(8, 64.toByte()) // TTL
        buf.putInt(12, srcIp)
        buf.putInt(16, dstIp)
        System.arraycopy(payload, 0, packet, 20, payload.size)
        return packet
    }

    override fun close() {
        isRunning.set(false)
        scope.cancel()
        clientChannel?.close()
        serverEpoll?.close()
        router?.close()
        virtualTun?.close()
    }
}
