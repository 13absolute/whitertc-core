package com.whitertc.core.engine

import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.util.concurrent.CopyOnWriteArrayList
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
import com.whitertc.core.crypto.NoiseTunnelSession
import com.whitertc.core.protocol.CovertDtlsEngine
import com.whitertc.core.protocol.PortHandshakeState
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.protocol.TurnMuxFrame
import com.whitertc.core.protocol.WebRtcMimicFramer
import com.whitertc.core.transport.UdpSocketChannel
import com.whitertc.core.tun.TunDevice

class WhiteTunnelEngineChaffTest {

    private class MockTunDevice : TunDevice {
        override val name: String = "mocktun0"
        val writtenPackets = CopyOnWriteArrayList<ByteArray>()

        override fun read(buffer: BufferView): Int = 0 // Simulates idle TUN interface (0 L3 packets)

        override fun write(buffer: BufferView) {
            writtenPackets.add(buffer.toByteArray())
        }
    override fun writeBatch(buffers: Array<BufferView>, lengths: IntArray, count: Int): Int {
        var written = 0
        for (i in 0 until count) {
            val len = lengths[i]
            if (len > 0) {
                write(buffers[i].slice(0, len))
                written++
            }
        }
        return written
    }


        override fun protectSocket(channel: UdpSocketChannel) {}
        override fun close() {}
    }

    @Test
    fun testWhiteTunnelEngineEmitsComfortNoiseChaffDuringIdleIntervals() = runTest {
        val serverChannel = withContext(Dispatchers.IO) {
            DatagramChannel.open().apply {
                configureBlocking(false)
                bind(InetSocketAddress("127.0.0.1", 0))
            }
        }
        val serverPort = (serverChannel.localAddress as InetSocketAddress).port
        val sharedSecret = "0123456789abcdef0123456789abcdef" // 32 bytes
        val secretBytes = sharedSecret.encodeToByteArray().copyOf(32)

        val serverDtls = CovertDtlsEngine(isClient = false, portIndex = 0)
        val serverNoiseSession = NoiseTunnelSession(
            sendKeyBytes = secretBytes,
            recvKeyBytes = secretBytes,
            sessionIndex = 0x0A080002
        )
        val serverMimicFramer = WebRtcMimicFramer(
            videoSsrc = 0x11223344,
            audioSsrc = 0x55667788
        )

        val receivedChaffHeaders = CopyOnWriteArrayList<TurnMuxFrame.Header>()
        var clientSenderAddress: InetSocketAddress? = null

        val serverJob = launch(Dispatchers.IO) {
            val buf = ByteBuffer.allocate(2048)
            val deadline = System.currentTimeMillis() + 6000L

            while (System.currentTimeMillis() < deadline && serverChannel.isOpen) {
                buf.clear()
                val sender = serverChannel.receive(buf) as? InetSocketAddress
                if (sender != null) {
                    clientSenderAddress = sender
                    buf.flip()
                    val len = buf.remaining()
                    val b0 = buf.get(0).toInt() and 0xFF

                    if (b0 in 0..3) {
                        // STUN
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
                            serverDtls.onStunBindingValidated()
                            serverChannel.send(ByteBuffer.wrap(resp), sender)
                        }
                    } else if (b0 in 20..25) {
                        // DTLS
                        val arr = ByteArray(len)
                        buf.get(arr)
                        val outFlight = serverDtls.processInboundDtlsPacket(arr, 0, len)
                        if (outFlight != null) {
                            serverChannel.send(ByteBuffer.wrap(outFlight), sender)
                        }
                    } else if (b0 in 128..191) {
                        // SRTP (Opus/VP8) or SRTCP
                        val pt = buf.get(1).toInt() and 0x7F
                        if (pt < 192) {
                            val bufView = BufferView.allocate(len)
                            for (i in 0 until len) bufView.put(i, buf.get(i))
                            val deframed = serverMimicFramer.deframePacket(bufView, 0, len)
                            if (deframed != null) {
                                val cipherSlice = deframed.payload
                                val cipherLen = cipherSlice.capacity()
                                val aadLen = deframed.headerLen
                                val plainLen = serverNoiseSession.decryptInPlace(
                                    buffer = bufView,
                                    frameOffset = aadLen,
                                    frameLen = cipherLen,
                                    aadOffset = 0,
                                    aadLen = aadLen
                                )
                                if (plainLen >= TurnMuxFrame.HEADER_SIZE) {
                                    val header = TurnMuxFrame.readHeader(bufView, aadLen + NoiseTunnelSession.HEADER_SIZE)
                                    if (header.frameType == TurnMuxFrame.TYPE_CHAFF_HEARTBEAT) {
                                        receivedChaffHeaders.add(header)
                                    }
                                }
                            }
                        }
                    }
                }
                delay(5)
            }
        }

        val mockTun = MockTunDevice()
        val config = WhiteProxyConfig(
            serverHost = "127.0.0.1",
            serverPorts = listOf(serverPort),
            sharedSecret = sharedSecret,
            providerType = WhiteProxyConfig.PROVIDER_DIRECT_WEBRTC,
            parallelChannels = 1
        )

        val engine = WhiteTunnelEngine(
            tunDevice = mockTun,
            config = config,
            sessions = emptyList()
        )

        try {
            engine.start()
            assertIs<TunnelStatus.Connected>(engine.status.value, "WhiteTunnelEngine must connect successfully")
            assertEquals(PortHandshakeState.SRTP_ACTIVE, serverDtls.state.get())

            // Observe idle window where TUN produces 0 packets
            val deadline = System.currentTimeMillis() + 800L
            while (receivedChaffHeaders.isEmpty() && System.currentTimeMillis() < deadline) {
                withContext(Dispatchers.IO) { Thread.sleep(20) }
            }

            assertTrue(
                receivedChaffHeaders.isNotEmpty(),
                "Engine must emit at least 1 Comfort Noise / Chaff packet during idle period"
            )
            assertTrue(
                mockTun.writtenPackets.isEmpty(),
                "Chaff packets emitted by client must not write anything to local TUN device"
            )

            // Server-to-client chaff simulation
            val clientAddr = clientSenderAddress
            if (clientAddr != null) {
                val srvBuf = BufferView.allocateDirect(128)
                val aadLen = WebRtcMimicFramer.OPUS_HEADER_LEN
                val outerOffset = 0
                serverMimicFramer.writeOpusSrtpHeader(srvBuf, outerOffset)

                val payloadOffset = aadLen + NoiseTunnelSession.HEADER_SIZE
                TurnMuxFrame.writeHeader(
                    buffer = srvBuf,
                    offset = payloadOffset,
                    frameType = TurnMuxFrame.TYPE_CHAFF_HEARTBEAT,
                    pathId = 0,
                    timestamp100us = TurnMuxFrame.nowTimestamp100us(),
                    pathSeqNum = 999L,
                    streamOrFlowId = 0,
                    flagsOrReserved = 0,
                    seqOrOffset = 0L
                )

                val cipherLen = serverNoiseSession.encryptInPlace(
                    buffer = srvBuf,
                    payloadOffset = payloadOffset,
                    payloadLen = TurnMuxFrame.HEADER_SIZE,
                    aadOffset = outerOffset,
                    aadLen = aadLen
                )

                val wireLen = aadLen + cipherLen
                val nioPkt = ByteBuffer.allocate(wireLen)
                for (i in 0 until wireLen) nioPkt.put(srvBuf.get(i))
                nioPkt.flip()
                serverChannel.send(nioPkt, clientAddr)

                withContext(Dispatchers.IO) { Thread.sleep(100) }
                assertTrue(
                    mockTun.writtenPackets.isEmpty(),
                    "Inbound chaff packets from server must be consumed without forwarding to TUN"
                )
            }
        } finally {
            engine.stop()
            serverJob.cancel()
            withContext(Dispatchers.IO) {
                serverChannel.close()
            }
        }
    }
}
