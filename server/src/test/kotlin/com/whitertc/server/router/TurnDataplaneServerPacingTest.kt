package com.whitertc.server.router

import java.net.InetSocketAddress
import java.net.ServerSocket
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.asBufferView
import com.whitertc.core.protocol.CovertDtlsEngine
import com.whitertc.core.protocol.PortHandshakeState
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.protocol.WebRtcMimicFramer
import com.whitertc.server.config.ServerConfig
import com.whitertc.server.net.TurnEpollServer
import com.whitertc.server.session.ClientSessionManager
import com.whitertc.server.tun.VirtualLoopbackTun

class TurnDataplaneServerPacingTest {

    private fun createSyntheticIpv4Udp(srcIp: Int, dstIp: Int, payloadSize: Int): ByteArray {
        val totalLen = 20 + 8 + payloadSize
        val buf = ByteBuffer.allocate(totalLen)
        buf.put(0x45.toByte()) // IPv4, IHL = 5
        buf.put(0x00.toByte()) // DSCP/ECN
        buf.putShort(totalLen.toShort())
        buf.putShort(0x4321.toShort())
        buf.putShort(0x0000.toShort())
        buf.put(64.toByte()) // TTL
        buf.put(17.toByte()) // Protocol: UDP (17)
        buf.putShort(0x0000.toShort())
        buf.putInt(srcIp)
        buf.putInt(dstIp)

        // UDP Header
        buf.putShort(53.toShort()) // src port
        buf.putShort(12345.toShort()) // dst port
        buf.putShort((8 + payloadSize).toShort())
        buf.putShort(0x0000.toShort())
        for (i in 0 until payloadSize) {
            buf.put((i and 0xFF).toByte())
        }
        return buf.array()
    }

    private fun setupConnectedWebRtcSession(testPort: Int, secretStr: String): Triple<VirtualLoopbackTun, TurnDataplaneRouter, DatagramChannel> {
        val sharedSecret = secretStr.toByteArray(Charsets.UTF_8).copyOf(32)
        val virtualTun = VirtualLoopbackTun()
        val sessionManager = ClientSessionManager(defaultSharedSecret = sharedSecret)
        val serverConfig = ServerConfig(
            listenPort = testPort,
            sharedSecret = secretStr,
            stunSecret = secretStr
        )
        val router = TurnDataplaneRouter(
            config = serverConfig,
            tunDevice = virtualTun,
            sessionManager = sessionManager
        )
        val epollServer = TurnEpollServer(
            listenPort = testPort,
            workerThreads = 1
        )
        epollServer.start { ctx, msg ->
            router.processInboundPacket(ctx, msg)
        }
        router.start()

        val clientChannel = DatagramChannel.open().apply {
            configureBlocking(false)
            connect(InetSocketAddress("127.0.0.1", testPort))
        }

        val clientDtls = CovertDtlsEngine(isClient = true, portIndex = 0)

        // 1. ICE STUN Request
        val txId = ByteArray(12) { (it + 1).toByte() }
        val stunBuf = ByteBuffer.allocate(512)
        val reqLen = StunCodec.createIceBindingRequest(
            serverUfrag = "srvUfrag",
            clientUfrag = "clntUfrag",
            serverIcePwd = sharedSecret,
            transactionId = txId,
            priority = 0x6e0000ffL,
            tieBreaker = 0x1122334455667788L,
            targetBuffer = stunBuf.asBufferView()
        )
        stunBuf.position(0).limit(reqLen)
        clientChannel.write(stunBuf)

        // Wait for STUN Response
        val respBuf = ByteBuffer.allocate(512)
        val stunDeadline = System.currentTimeMillis() + 2000L
        var stunOk = false
        while (System.currentTimeMillis() < stunDeadline) {
            respBuf.clear()
            if (clientChannel.read(respBuf) > 0) {
                stunOk = true
                break
            }
            Thread.sleep(5)
        }
        assertTrue(stunOk, "STUN ICE binding failed")

        // 2. Covert DTLS Handshake
        clientDtls.onStunBindingValidated()
        val flight1 = clientDtls.buildClientHelloFlight1()
        clientChannel.write(ByteBuffer.wrap(flight1))

        val dtlsBuf = ByteBuffer.allocate(2048)
        val dtlsDeadline = System.currentTimeMillis() + 3000L
        var dtlsOk = false
        while (System.currentTimeMillis() < dtlsDeadline) {
            dtlsBuf.clear()
            val n = clientChannel.read(dtlsBuf)
            if (n > 0) {
                dtlsBuf.flip()
                val bytes = ByteArray(n)
                dtlsBuf.get(bytes)
                val nextFlight = clientDtls.processInboundDtlsPacket(bytes, 0, n)
                if (nextFlight != null) {
                    clientChannel.write(ByteBuffer.wrap(nextFlight))
                }
                if (clientDtls.state.get() == PortHandshakeState.SRTP_ACTIVE) {
                    dtlsOk = true
                    break
                }
            }
            Thread.sleep(5)
        }
        assertTrue(dtlsOk, "Covert DTLS handshake failed")

        val session = sessionManager.getSession(TurnDataplaneRouter.DEFAULT_CLIENT_IP)
        assertNotNull(session)
        assertEquals(1, session.endpoints.size)
        val ep = session.endpoints[0]

        val deadline = System.currentTimeMillis() + 500
        while (System.currentTimeMillis() < deadline && ep.rtcpEngine == null) {
            Thread.sleep(5)
        }

        assertEquals(PortHandshakeState.SRTP_ACTIVE, ep.dtlsEngine.state.get())
        assertNotNull(ep.rtcpEngine)

        return Triple(virtualTun, router, clientChannel)
    }

    @Test
    fun testServerDownlinkOutboundRtcpAccounting() {
        val port = ServerSocket(0).use { it.localPort }
        val secret = "test-rtcp-accounting-secret-32b!"
        val (virtualTun, router, clientChannel) = setupConnectedWebRtcSession(port, secret)

        try {
            val sessionManager = router.sessionManager
            val session = sessionManager.getSession(TurnDataplaneRouter.DEFAULT_CLIENT_IP)!!
            val ep = session.endpoints[0]
            val rtcpEngine = ep.rtcpEngine!!

            assertEquals(0L, rtcpEngine.sentPackets, "Initial sentPacketCount must be 0")
            assertEquals(0L, rtcpEngine.sentOctets, "Initial sentOctetCount must be 0")

            // Inject 3 synthetic downlink packets to TUN
            val pkt = createSyntheticIpv4Udp(
                srcIp = 0x08080808,
                dstIp = TurnDataplaneRouter.DEFAULT_CLIENT_IP,
                payloadSize = 300
            )
            for (i in 0 until 3) {
                virtualTun.injectOutboundPacket(pkt)
            }

            // Drain client channel
            val readBuf = ByteBuffer.allocate(2048)
            var receivedMediaCount = 0
            val deadline = System.currentTimeMillis() + 3000L
            while (System.currentTimeMillis() < deadline && receivedMediaCount < 3) {
                readBuf.clear()
                val n = clientChannel.read(readBuf)
                if (n > 0) {
                    receivedMediaCount++
                }
                Thread.sleep(10)
            }
            assertEquals(3, receivedMediaCount, "Client must receive 3 media packets")

            // RTCP engine on endpoint must have recorded packets and octets sent
            assertTrue(rtcpEngine.sentPackets >= 3L, "sentPackets must be >= 3, actual: ${rtcpEngine.sentPackets}")
            assertTrue(rtcpEngine.sentOctets > 0L, "sentOctets must be > 0, actual: ${rtcpEngine.sentOctets}")
        } finally {
            clientChannel.close()
            router.close()
        }
    }

    @Test
    fun testServerDownlink5msPacingCadence() {
        val port = ServerSocket(0).use { it.localPort }
        val secret = "test-downlink-pacing-secret-32b!"
        val (virtualTun, router, clientChannel) = setupConnectedWebRtcSession(port, secret)

        try {
            val session = router.sessionManager.getSession(TurnDataplaneRouter.DEFAULT_CLIENT_IP)!!
            session.scheduler.directPacer.setPacingRateBps(25_000_000L)
            // Inject a burst of 70 packets of 1000B each (= 70 KB).
            // With WebRtcPacingController at 25 Mbps (3.125 MB/s), 70 KB takes ~22ms total
            // and exceeds the initial 5ms burst allowance (~15.6 KB) by ~54.4 KB (~17.4ms drain).
            // Therefore, packets must be paced across at least 15ms.
            val pkt = createSyntheticIpv4Udp(
                srcIp = 0x08080808,
                dstIp = TurnDataplaneRouter.DEFAULT_CLIENT_IP,
                payloadSize = 972 // + 28B IP/UDP = 1000B
            )

            val drainBuf = ByteBuffer.allocate(2048)
            while (clientChannel.read(drainBuf) > 0) {
                drainBuf.clear()
            }

            val packetCount = 70
            val receiveTimesMs = mutableListOf<Long>()
            val readBuf = ByteBuffer.allocate(2048)

            for (i in 0 until packetCount) {
                virtualTun.injectOutboundPacket(pkt)
            }

            val deadline = System.currentTimeMillis() + 4000L
            while (System.currentTimeMillis() < deadline && receiveTimesMs.size < packetCount) {
                readBuf.clear()
                val n = clientChannel.read(readBuf)
                if (n > 0) {
                    receiveTimesMs.add(System.currentTimeMillis())
                } else {
                    Thread.sleep(1)
                }
            }

            assertEquals(packetCount, receiveTimesMs.size, "Must receive all $packetCount packets")
            val totalSpanMs = receiveTimesMs.last() - receiveTimesMs.first()

            assertTrue(
                totalSpanMs >= 10L,
                "Expected paced burst span >= 10ms at 25Mbps for 50KB, but got ${totalSpanMs}ms (unpaced blast detected)"
            )
        } finally {
            clientChannel.close()
            router.close()
        }
    }
}
