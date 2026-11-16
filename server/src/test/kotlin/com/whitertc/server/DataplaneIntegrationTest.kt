package com.whitertc.server

import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.buffer.asBufferView
import com.whitertc.core.crypto.*
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.protocol.*
import com.whitertc.core.protocol.TurnMuxFrame
import com.whitertc.core.protocol.WebRtcMediaFramer
import com.whitertc.core.protocol.WebRtcMimicFramer
import com.whitertc.core.reliability.*
import com.whitertc.server.config.ServerConfig
import com.whitertc.server.net.TurnEpollServer
import com.whitertc.server.router.TurnDataplaneRouter
import com.whitertc.server.session.ClientSessionManager
import com.whitertc.server.tun.VirtualLoopbackTun

class DataplaneIntegrationTest {

    @Test
    fun testBidirectionalEndToEndDataplane() {
        val testPort = 57421
        val secretKey = "test-secret-key-32-bytes-long!!".toByteArray(Charsets.UTF_8).copyOf(32)
        val config = ServerConfig(listenPort = testPort, sharedSecret = "test-secret-key-32-bytes-long!!")

        val virtualTun = VirtualLoopbackTun()
        val sessionManager = ClientSessionManager(secretKey)
        val router = TurnDataplaneRouter(config, virtualTun, sessionManager)
        router.start()

        val server = TurnEpollServer(listenPort = testPort, workerThreads = 1)
        server.start { ctx, msg ->
            router.processInboundPacket(ctx, msg)
        }

        try {
            // Клиентский сокет
            val clientChannel = DatagramChannel.open()
            clientChannel.configureBlocking(false)
            clientChannel.connect(InetSocketAddress("127.0.0.1", testPort))

            val clientNoise = NoiseTunnelSession.createClient(
                sharedSecret = secretKey,
                sessionIndex = TurnDataplaneRouter.DEFAULT_CLIENT_IP
            )
            val clientFramer = WebRtcMediaFramer()

            // 1. Клиент -> Сервер: Отправляем синтетический IPv4 ICMP пакет (28 байт)
            val ipPacket = createSyntheticIpv4Icmp(
                srcIp = TurnDataplaneRouter.DEFAULT_CLIENT_IP, // 10.8.0.2
                dstIp = 0x08080808 // 8.8.8.8
            )

            val clientBuffer = ByteBuffer.allocateDirect(1500)
            val clientView = clientBuffer.asBufferView()
            val headroom = 48
            TurnMuxFrame.writeHeader(
                buffer = clientView,
                offset = headroom,
                frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                pathId = 0,
                timestamp100us = TurnMuxFrame.nowTimestamp100us(),
                pathSeqNum = 1L,
                streamOrFlowId = 0,
                flagsOrReserved = 0,
                seqOrOffset = 0L
            )
            clientBuffer.position(headroom + TurnMuxFrame.HEADER_SIZE)
            clientBuffer.put(ipPacket)

            val totalPlainLen = TurnMuxFrame.HEADER_SIZE + ipPacket.size
            val cipherLen = clientNoise.encryptInPlace(clientView, headroom, totalPlainLen)
            val framed = clientFramer.framePacket(
                buffer = clientView,
                payloadOffset = headroom - NoiseTunnelSession.HEADER_SIZE,
                payloadLen = cipherLen
            )

            clientChannel.write(framed.nioBuffer)

            // Проверяем доставку в виртуальный TUN интерфейс сервера
            var receivedPacket: ByteArray? = null
            val deadline = System.currentTimeMillis() + 3000L
            while (System.currentTimeMillis() < deadline) {
                receivedPacket = virtualTun.pollInboundPacket()
                if (receivedPacket != null) break
                Thread.sleep(10)
            }

            assertNotNull(receivedPacket, "Пакет из WebRTC туннеля не был доставлен в TUN интерфейс")
            assertEquals(28, receivedPacket.size)
            assertEquals(0x45.toByte(), receivedPacket[0], "Ожидался IPv4 заголовок")
            assertEquals(1.toByte(), receivedPacket[9], "Ожидался протокол ICMP (1)")
            val srcIpInTun = ByteBuffer.wrap(receivedPacket).getInt(12)
            assertEquals(TurnDataplaneRouter.DEFAULT_CLIENT_IP, srcIpInTun, "Src IP должен быть 10.8.0.2")

            // 2. Сервер -> Клиент: Инжектируем ICMP Reply в TUN интерфейс
            val replyPacket = createSyntheticIpv4Icmp(
                srcIp = 0x08080808, // 8.8.8.8
                dstIp = TurnDataplaneRouter.DEFAULT_CLIENT_IP // 10.8.0.2
            )
            virtualTun.injectOutboundPacket(replyPacket)

            // Проверяем прием и дешифрование на клиенте
            val clientReadBuf = ByteBuffer.allocateDirect(2048)
            var clientReceived = false
            val replyDeadline = System.currentTimeMillis() + 3000L
            while (System.currentTimeMillis() < replyDeadline) {
                clientReadBuf.clear()
                val bytesRead = clientChannel.read(clientReadBuf)
                if (bytesRead > 0) {
                    clientReadBuf.flip()
                    val deframed = clientFramer.deframePacket(clientReadBuf.asBufferView())
                    if (deframed != null) {
                        val plainLen = clientNoise.decryptInPlace(
                            buffer = deframed.payloadView,
                            frameOffset = 0,
                            frameLen = deframed.payloadView.capacity()
                        )
                        if (plainLen >= TurnMuxFrame.HEADER_SIZE + 28) {
                            val ipOffset = NoiseTunnelSession.HEADER_SIZE + TurnMuxFrame.HEADER_SIZE
                            val replyDstIp = deframed.payloadView.getInt(ipOffset + 16)
                            assertEquals(TurnDataplaneRouter.DEFAULT_CLIENT_IP, replyDstIp)
                            clientReceived = true
                            break
                        }
                    }
                }
                Thread.sleep(10)
            }

            assertTrue(clientReceived, "Клиент не получил ответный пакет из туннеля")
            clientChannel.close()

        } finally {
            server.close()
            router.close()
        }
    }

    @Test
    fun testAntiSpoofingDropsMismatchedSrcIp() {
        val testPort = 57422
        val secretKey = "test-secret-key-32-bytes-long!!".toByteArray(Charsets.UTF_8).copyOf(32)
        val config = ServerConfig(listenPort = testPort, sharedSecret = "test-secret-key-32-bytes-long!!")

        val virtualTun = VirtualLoopbackTun()
        val sessionManager = ClientSessionManager(secretKey)
        val router = TurnDataplaneRouter(config, virtualTun, sessionManager)
        router.start()

        val server = TurnEpollServer(listenPort = testPort, workerThreads = 1)
        server.start { ctx, msg ->
            router.processInboundPacket(ctx, msg)
        }

        try {
            val clientChannel = DatagramChannel.open()
            clientChannel.configureBlocking(false)
            clientChannel.connect(InetSocketAddress("127.0.0.1", testPort))

            val clientNoise = NoiseTunnelSession.createClient(
                sharedSecret = secretKey,
                sessionIndex = TurnDataplaneRouter.DEFAULT_CLIENT_IP // Session registered as 10.8.0.2
            )
            val clientFramer = WebRtcMediaFramer()

            // Spoofed packet: client session is 10.8.0.2, but inner IP packet claims to be 10.8.0.99
            val spoofedIpPacket = createSyntheticIpv4Icmp(
                srcIp = 0x0A080063, // 10.8.0.99
                dstIp = 0x08080808
            )

            val clientBuffer = ByteBuffer.allocateDirect(1500)
            val clientView = clientBuffer.asBufferView()
            val headroom = 48
            TurnMuxFrame.writeHeader(
                buffer = clientView,
                offset = headroom,
                frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                pathId = 0,
                timestamp100us = TurnMuxFrame.nowTimestamp100us(),
                pathSeqNum = 1L,
                streamOrFlowId = 0,
                flagsOrReserved = 0,
                seqOrOffset = 0L
            )
            clientBuffer.position(headroom + TurnMuxFrame.HEADER_SIZE)
            clientBuffer.put(spoofedIpPacket)

            val totalPlainLen = TurnMuxFrame.HEADER_SIZE + spoofedIpPacket.size
            val cipherLen = clientNoise.encryptInPlace(clientView, headroom, totalPlainLen)
            val framed = clientFramer.framePacket(
                buffer = clientView,
                payloadOffset = headroom - NoiseTunnelSession.HEADER_SIZE,
                payloadLen = cipherLen
            )

            clientChannel.write(framed.nioBuffer)

            // Ensure packet is DROPPED by anti-spoofing check and does not enter TUN
            Thread.sleep(200)
            val received = virtualTun.pollInboundPacket()
            kotlin.test.assertNull(received, "Spoofed packet must be dropped by anti-spoofing filter")

            clientChannel.close()
        } finally {
            server.close()
            router.close()
        }
    }

    @Test
    fun testStatelessNatAllowsDefaultClientIpForNonDefaultSessionTunnelIp() {
        val testPort = 57429
        val serverSecret = "server-secret-key-32-bytes-long!".toByteArray(Charsets.UTF_8).copyOf(32)
        val clientSecret = "client-user20-secret-32-bytes!!".toByteArray(Charsets.UTF_8).copyOf(32)
        val config = ServerConfig(listenPort = testPort, sharedSecret = "server-secret-key-32-bytes-long!")

        val virtualTun = VirtualLoopbackTun()
        val assignedTunnelIp = 0x0A080014 // 10.8.0.20
        val sessionManager = ClientSessionManager(serverSecret)
        // Register key for 10.8.0.20
        sessionManager.upsertKey(assignedTunnelIp, clientSecret)

        val router = TurnDataplaneRouter(config, virtualTun, sessionManager)
        router.start()

        val server = TurnEpollServer(listenPort = testPort, workerThreads = 1)
        server.start { ctx, msg ->
            router.processInboundPacket(ctx, msg)
        }

        try {
            val clientChannel = DatagramChannel.open()
            clientChannel.configureBlocking(false)
            clientChannel.connect(InetSocketAddress("127.0.0.1", testPort))

            // Step 1: STUN ICE handshake binds client endpoint to session 10.8.0.20 via clientSecret
            val txId = ByteArray(12) { 0x33.toByte() }
            val reqBytes = StunCodec.createIceBindingRequest(
                serverUfrag = "srvUfrag",
                clientUfrag = "clntUfrag",
                serverIcePwd = clientSecret,
                transactionId = txId
            )
            clientChannel.write(ByteBuffer.wrap(reqBytes))

            val respBuf = ByteBuffer.allocate(512)
            val deadline = System.currentTimeMillis() + 3000L
            var bound = false
            while (System.currentTimeMillis() < deadline) {
                respBuf.clear()
                if (clientChannel.read(respBuf) > 0) {
                    bound = true
                    break
                }
                Thread.sleep(10)
            }
            kotlin.test.assertTrue(bound, "Client must complete STUN handshake to bind endpoint")

            // Step 2: Client creates session using standard DEFAULT_CLIENT_IP (10.8.0.2)
            val clientNoise = NoiseTunnelSession.createClient(
                sharedSecret = clientSecret,
                sessionIndex = TurnDataplaneRouter.DEFAULT_CLIENT_IP
            )
            val clientFramer = WebRtcMediaFramer()

            // Client sends IP packet with standard srcIp = 10.8.0.2
            val clientIpPacket = createSyntheticIpv4Icmp(
                srcIp = TurnDataplaneRouter.DEFAULT_CLIENT_IP, // 10.8.0.2
                dstIp = 0x08080808
            )

            val clientBuffer = ByteBuffer.allocateDirect(1500)
            val clientView = clientBuffer.asBufferView()
            val headroom = 48
            TurnMuxFrame.writeHeader(
                buffer = clientView,
                offset = headroom,
                frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                pathId = 0,
                timestamp100us = TurnMuxFrame.nowTimestamp100us(),
                pathSeqNum = 1L,
                streamOrFlowId = 0,
                flagsOrReserved = 0,
                seqOrOffset = 0L
            )
            clientBuffer.position(headroom + TurnMuxFrame.HEADER_SIZE)
            clientBuffer.put(clientIpPacket)

            val totalPlainLen = TurnMuxFrame.HEADER_SIZE + clientIpPacket.size
            val cipherLen = clientNoise.encryptInPlace(clientView, headroom, totalPlainLen)
            val framed = clientFramer.framePacket(
                buffer = clientView,
                payloadOffset = headroom - NoiseTunnelSession.HEADER_SIZE,
                payloadLen = cipherLen
            )

            clientChannel.write(framed.nioBuffer)

            // Ensure packet is NOT dropped by anti-spoofing and enters TUN translated to assignedTunnelIp (10.8.0.20)
            Thread.sleep(200)
            val received = virtualTun.pollInboundPacket()
            kotlin.test.assertNotNull(received, "Packet with DEFAULT_CLIENT_IP must NOT be dropped by anti-spoofing")
            val receivedSrcIp = ByteBuffer.wrap(received).getInt(12)
            kotlin.test.assertEquals(assignedTunnelIp, receivedSrcIp, "StatelessNat44 must translate 10.8.0.2 to 10.8.0.20")

            clientChannel.close()
        } finally {
            server.close()
            router.close()
        }
    }

    @Test
    fun testDataplanePacketLossRecoveryViaTarotFec() {
        val testPort = 57423
        val secretKey = "test-secret-key-32-bytes-long!!".toByteArray(Charsets.UTF_8).copyOf(32)
        val config = ServerConfig(listenPort = testPort, sharedSecret = "test-secret-key-32-bytes-long!!")

        val virtualTun = VirtualLoopbackTun()
        val sessionManager = ClientSessionManager(secretKey)
        val router = TurnDataplaneRouter(config, virtualTun, sessionManager)
        router.start()

        val server = TurnEpollServer(listenPort = testPort, workerThreads = 1)
        server.start { ctx, msg ->
            router.processInboundPacket(ctx, msg)
        }

        try {
            val clientChannel = DatagramChannel.open()
            clientChannel.configureBlocking(false)
            clientChannel.connect(InetSocketAddress("127.0.0.1", testPort))

            val clientNoise = NoiseTunnelSession.createClient(
                sharedSecret = secretKey,
                sessionIndex = TurnDataplaneRouter.DEFAULT_CLIENT_IP
            )
            val clientFramer = WebRtcMediaFramer()
            val clientFec = TarotFecController(
                initialMode = TarotFecMode.STAGGERED_2D_STANDARD,
                autoLengthPrefix = true
            )

            val droppedSeq = 3L
            val headroom = 48

            for (pIndex in 1..5) {
                val ipPacket = createSyntheticIpv4Icmp(
                    srcIp = TurnDataplaneRouter.DEFAULT_CLIENT_IP,
                    dstIp = 0x08080808 + pIndex
                )

                val clientBuffer = ByteBuffer.allocateDirect(1500)
                val clientView = clientBuffer.asBufferView()
                TurnMuxFrame.writeHeader(
                    buffer = clientView,
                    offset = headroom,
                    frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                    pathId = 0,
                    timestamp100us = TurnMuxFrame.nowTimestamp100us(),
                    pathSeqNum = pIndex.toLong(),
                    streamOrFlowId = 0,
                    flagsOrReserved = 0,
                    seqOrOffset = pIndex.toLong()
                )
                clientBuffer.position(headroom + TurnMuxFrame.HEADER_SIZE)
                clientBuffer.put(ipPacket)

                val totalPlainLen = TurnMuxFrame.HEADER_SIZE + ipPacket.size
                val cipherLen = clientNoise.encryptInPlace(clientView, headroom, totalPlainLen)
                val cipherOffset = headroom - NoiseTunnelSession.HEADER_SIZE
                val seq = clientBuffer.getLong(cipherOffset + 4)

                val cipherSlice = clientView.slice(cipherOffset, cipherLen)

                val parities = clientFec.onOutgoingDataPacket(
                    seq = seq,
                    data = cipherSlice,
                    bufferHeadroom = headroom
                )

                val framed = clientFramer.framePacket(
                    buffer = clientView,
                    payloadOffset = cipherOffset,
                    payloadLen = cipherLen
                )

                // Если это не выпавший пакет - отправляем его на сервер
                if (seq != droppedSeq) {
                    clientChannel.write(framed.nioBuffer)
                }

                // Отправляем сгенерированные пакеты четности
                for (parityBuf in parities) {
                    val framedParity = clientFec.frameParityPacket(
                        parityBuf = parityBuf,
                        framer = clientFramer,
                        bufferHeadroom = headroom
                    )
                    clientChannel.write(framedParity.nioBuffer)
                }
            }

            // Проверяем, что виртуальный TUN интерфейс сервера получил ВСЕ 5 пакетов,
            // включая восстановленный пакет #3!
            val receivedPackets = mutableListOf<ByteArray>()
            val deadline = System.currentTimeMillis() + 4000L
            while (System.currentTimeMillis() < deadline && receivedPackets.size < 5) {
                val p = virtualTun.pollInboundPacket()
                if (p != null) {
                    receivedPackets.add(p)
                } else {
                    Thread.sleep(10)
                }
            }

            assertEquals(5, receivedPackets.size, "Сервер должен получить все 5 пакетов (пакет #3 восстанавливается через FEC)")

            val dstIps = receivedPackets.map { ByteBuffer.wrap(it).getInt(16) }
            for (pIndex in 1..5) {
                val expectedDst = 0x08080808 + pIndex
                assertTrue(dstIps.contains(expectedDst), "Пакет с dstIp 0x${Integer.toHexString(expectedDst)} должен быть доставлен")
            }

            val session = sessionManager.getSession(TurnDataplaneRouter.DEFAULT_CLIENT_IP)
            assertNotNull(session)
            assertEquals(1L, session.fecController.lossMonitor.totalPacketsRecovered, "FEC должен зафиксировать ровно 1 восстановленный пакет")

            clientChannel.close()
        } finally {
            server.close()
            router.close()
        }
    }

    @Test
    fun testMultiPortStunIceBindingGatekeeper() {
        val ports = listOf(58101, 58102, 58103)
        val secretKey = "test-secret-key-32-bytes-long!!".toByteArray(Charsets.UTF_8).copyOf(32)
        val config = ServerConfig(
            listenPorts = ports,
            sharedSecret = "test-secret-key-32-bytes-long!!",
            stunSecret = "test-secret-key-32-bytes-long!!"
        )

        val virtualTun = VirtualLoopbackTun()
        val sessionManager = ClientSessionManager(secretKey)
        val router = TurnDataplaneRouter(config, virtualTun, sessionManager)
        router.start()

        val server = TurnEpollServer(listenPorts = ports, workerThreads = 1)
        server.start { ctx, msg ->
            router.processInboundPacket(ctx, msg)
        }

        try {
            val clientChannel = DatagramChannel.open()
            clientChannel.configureBlocking(false)

            // 1. Send valid STUN Binding Request to port 58101
            clientChannel.connect(InetSocketAddress("127.0.0.1", 58101))
            val txId1 = ByteArray(12) { (it + 1).toByte() }
            val reqBuf1 = ByteBuffer.allocate(512)
            val reqLen1 = StunCodec.createIceBindingRequest(
                serverUfrag = "srvUfrag",
                clientUfrag = "clntUfrag",
                serverIcePwd = secretKey,
                transactionId = txId1,
                priority = 0x6e0000ffL,
                tieBreaker = 0x1122334455667788L,
                targetBuffer = reqBuf1.asBufferView()
            )
            reqBuf1.position(0).limit(reqLen1)
            clientChannel.write(reqBuf1)

            // Read response from server
            val respBuf1 = ByteBuffer.allocate(512)
            val deadline1 = System.currentTimeMillis() + 3000L
            var gotResp1 = false
            while (System.currentTimeMillis() < deadline1) {
                respBuf1.clear()
                val n = clientChannel.read(respBuf1)
                if (n > 0) {
                    respBuf1.flip()
                    val decoded = StunCodec.decodeMessage(respBuf1.asBufferView(), 0, n)
                    if (decoded != null && decoded.messageType == StunCodec.BINDING_SUCCESS) {
                        assertTrue(txId1.contentEquals(decoded.transactionId))
                        gotResp1 = true
                        break
                    }
                }
                Thread.sleep(10)
            }
            assertTrue(gotResp1, "Server must respond with STUN BINDING_SUCCESS on port 58101")

            // 2. Anti-replay test: Re-send exact same STUN request with txId1 -> server must silently drop it
            reqBuf1.position(0)
            clientChannel.write(reqBuf1)
            Thread.sleep(100)
            respBuf1.clear()
            val replayRead = clientChannel.read(respBuf1)
            assertTrue(replayRead <= 0, "Replayed STUN request with same transactionId must be silently dropped")

            // 3. Invalid MESSAGE-INTEGRITY test: corrupt the key -> server must silently drop it
            val txIdBad = ByteArray(12) { (it + 50).toByte() }
            val badKey = "wrong-ice-password-1234567890!!".toByteArray(Charsets.UTF_8).copyOf(32)
            val reqBufBad = ByteBuffer.allocate(512)
            val reqLenBad = StunCodec.createIceBindingRequest(
                serverUfrag = "srvUfrag",
                clientUfrag = "clntUfrag",
                serverIcePwd = badKey,
                transactionId = txIdBad,
                priority = 0x6e0000ffL,
                tieBreaker = 0x1122334455667788L,
                targetBuffer = reqBufBad.asBufferView()
            )
            reqBufBad.position(0).limit(reqLenBad)
            clientChannel.write(reqBufBad)
            Thread.sleep(100)
            respBuf1.clear()
            val badRead = clientChannel.read(respBuf1)
            assertTrue(badRead <= 0, "STUN request with invalid HMAC must be silently dropped (zero-oracle)")

            // 4. Scanner probe test: random 64-byte payload -> must be silently dropped
            clientChannel.write(ByteBuffer.wrap(ByteArray(64) { 0xFF.toByte() }))
            Thread.sleep(100)
            respBuf1.clear()
            val probeRead = clientChannel.read(respBuf1)
            assertTrue(probeRead <= 0, "Scanner probe must be silently dropped")

            // 5. Connect to second port 58102 and verify multi-port functionality
            val clientChannel2 = DatagramChannel.open()
            clientChannel2.configureBlocking(false)
            clientChannel2.connect(InetSocketAddress("127.0.0.1", 58102))

            val txId2 = ByteArray(12) { (it + 10).toByte() }
            val reqBuf2 = ByteBuffer.allocate(512)
            val reqLen2 = StunCodec.createIceBindingRequest(
                serverUfrag = "srvUfrag",
                clientUfrag = "clntUfrag",
                serverIcePwd = secretKey,
                transactionId = txId2,
                priority = 0x6e0000ffL,
                tieBreaker = 0x1122334455667788L,
                targetBuffer = reqBuf2.asBufferView()
            )
            reqBuf2.position(0).limit(reqLen2)
            clientChannel2.write(reqBuf2)

            val respBuf2 = ByteBuffer.allocate(512)
            val deadline2 = System.currentTimeMillis() + 3000L
            var gotResp2 = false
            while (System.currentTimeMillis() < deadline2) {
                respBuf2.clear()
                val n = clientChannel2.read(respBuf2)
                if (n > 0) {
                    respBuf2.flip()
                    val decoded = StunCodec.decodeMessage(respBuf2.asBufferView(), 0, n)
                    if (decoded != null && decoded.messageType == StunCodec.BINDING_SUCCESS) {
                        assertTrue(txId2.contentEquals(decoded.transactionId))
                        gotResp2 = true
                        break
                    }
                }
                Thread.sleep(10)
            }
            assertTrue(gotResp2, "Server must respond with STUN BINDING_SUCCESS on second port 58102")

            val session = sessionManager.getSession(TurnDataplaneRouter.DEFAULT_CLIENT_IP)
            assertNotNull(session)
            assertTrue(session.endpoints.size >= 2, "Server session must contain both authorized endpoints across multiple ports")

            clientChannel.close()
            clientChannel2.close()
        } finally {
            server.close()
            router.close()
        }
    }

    @Test
    fun testMultiPortWebRtcMimicDataplane() {
        val testPort = 58201
        val secretKey = "test-secret-key-32-bytes-long!!".toByteArray(Charsets.UTF_8).copyOf(32)
        val config = ServerConfig(
            listenPort = testPort,
            sharedSecret = "test-secret-key-32-bytes-long!!",
            stunSecret = "test-secret-key-32-bytes-long!!"
        )

        val virtualTun = VirtualLoopbackTun()
        val sessionManager = ClientSessionManager(secretKey)
        val router = TurnDataplaneRouter(config, virtualTun, sessionManager)
        router.start()

        val server = TurnEpollServer(listenPort = testPort, workerThreads = 1)
        server.start { ctx, msg ->
            router.processInboundPacket(ctx, msg)
        }

        try {
            val clientChannel = DatagramChannel.open()
            clientChannel.configureBlocking(false)
            clientChannel.connect(InetSocketAddress("127.0.0.1", testPort))

            // Step 1: Client performs STUN ICE Binding handshake
            val txId = ByteArray(12) { 0x42.toByte() }
            val reqBuf = ByteBuffer.allocate(512)
            val reqLen = StunCodec.createIceBindingRequest(
                serverUfrag = "srvUfrag",
                clientUfrag = "clntUfrag",
                serverIcePwd = secretKey,
                transactionId = txId,
                priority = 0x6e0000ffL,
                tieBreaker = 0x1122334455667788L,
                targetBuffer = reqBuf.asBufferView()
            )
            reqBuf.position(0).limit(reqLen)
            clientChannel.write(reqBuf)

            val respBuf = ByteBuffer.allocate(512)
            val deadline = System.currentTimeMillis() + 3000L
            var bound = false
            while (System.currentTimeMillis() < deadline) {
                respBuf.clear()
                if (clientChannel.read(respBuf) > 0) {
                    bound = true
                    break
                }
                Thread.sleep(10)
            }
            assertTrue(bound, "Client must complete initial STUN handshake")

            // Step 2: Client -> Server via WebRtcMimicFramer (VP8 header bound as AAD)
            val clientNoise = NoiseTunnelSession.createClient(
                sharedSecret = secretKey,
                sessionIndex = TurnDataplaneRouter.DEFAULT_CLIENT_IP
            )
            val clientMimic = WebRtcMimicFramer()

            val ipPacket = createSyntheticIpv4Icmp(
                srcIp = TurnDataplaneRouter.DEFAULT_CLIENT_IP,
                dstIp = 0x08080808
            )

            val clientBuffer = ByteBuffer.allocateDirect(1500)
            val clientView = clientBuffer.asBufferView()
            val headroom = 80
            TurnMuxFrame.writeHeader(
                buffer = clientView,
                offset = headroom,
                frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                pathId = 0,
                timestamp100us = TurnMuxFrame.nowTimestamp100us(),
                pathSeqNum = 1L,
                streamOrFlowId = 0,
                flagsOrReserved = 0,
                seqOrOffset = 0L
            )
            clientBuffer.position(headroom + TurnMuxFrame.HEADER_SIZE)
            clientBuffer.put(ipPacket)

            val totalPlainLen = TurnMuxFrame.HEADER_SIZE + ipPacket.size
            val headerLen = WebRtcMimicFramer.VP8_HEADER_LEN
            val outerHeaderOffset = headroom - NoiseTunnelSession.HEADER_SIZE - headerLen
            clientMimic.writeVp8SrtpHeader(clientView, outerHeaderOffset)

            val cipherLen = clientNoise.encryptInPlace(
                buffer = clientView,
                payloadOffset = headroom,
                payloadLen = totalPlainLen,
                aadOffset = outerHeaderOffset,
                aadLen = headerLen
            )

            val packetSlice = clientBuffer.duplicate().apply {
                position(outerHeaderOffset)
                limit(outerHeaderOffset + headerLen + cipherLen)
            }
            clientChannel.write(packetSlice)

            // Verify packet in TUN interface
            var receivedInTun: ByteArray? = null
            val tunDeadline = System.currentTimeMillis() + 3000L
            while (System.currentTimeMillis() < tunDeadline) {
                receivedInTun = virtualTun.pollInboundPacket()
                if (receivedInTun != null) break
                Thread.sleep(10)
            }
            assertNotNull(receivedInTun, "Mimic-framed packet must decrypt and arrive in TUN")
            assertEquals(28, receivedInTun.size)
            assertEquals(TurnDataplaneRouter.DEFAULT_CLIENT_IP, ByteBuffer.wrap(receivedInTun).getInt(12))

            // Step 3: Server -> Client via WebRtcMimicFramer downlink
            val replyIpPacket = createSyntheticIpv4Icmp(
                srcIp = 0x08080808,
                dstIp = TurnDataplaneRouter.DEFAULT_CLIENT_IP
            )
            virtualTun.injectOutboundPacket(replyIpPacket)

            val clientReadBuf = ByteBuffer.allocateDirect(2048)
            var clientReceived = false
            val replyDeadline = System.currentTimeMillis() + 3000L
            while (System.currentTimeMillis() < replyDeadline) {
                clientReadBuf.clear()
                val n = clientChannel.read(clientReadBuf)
                if (n > 0) {
                    clientReadBuf.flip()
                    val readView = clientReadBuf.asBufferView()
                    val deframed = clientMimic.deframePacket(readView, 0, n)
                    if (deframed != null) {
                        val plainLen = clientNoise.decryptInPlace(
                            buffer = readView,
                            frameOffset = deframed.headerLen,
                            frameLen = n - deframed.headerLen,
                            aadOffset = 0,
                            aadLen = deframed.headerLen
                        )
                        if (plainLen >= TurnMuxFrame.HEADER_SIZE + 28) {
                            val ipOffset = deframed.headerLen + NoiseTunnelSession.HEADER_SIZE + TurnMuxFrame.HEADER_SIZE
                            val replyDst = readView.getInt(ipOffset + 16)
                            assertEquals(TurnDataplaneRouter.DEFAULT_CLIENT_IP, replyDst)
                            clientReceived = true
                            break
                        }
                    }
                }
                Thread.sleep(10)
            }
            assertTrue(clientReceived, "Client must receive and authenticate WebRtcMimic downlink packet with AAD")

            // Step 4: Tamper test: Alter 1 bit in outer header -> must fail Poly1305 MAC and drop
            clientBuffer.clear()
            TurnMuxFrame.writeHeader(
                buffer = clientView,
                offset = headroom,
                frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                pathId = 0,
                timestamp100us = TurnMuxFrame.nowTimestamp100us(),
                pathSeqNum = 2L,
                streamOrFlowId = 0,
                flagsOrReserved = 0,
                seqOrOffset = 0L
            )
            clientBuffer.position(headroom + TurnMuxFrame.HEADER_SIZE)
            clientBuffer.put(ipPacket)

            clientMimic.writeVp8SrtpHeader(clientView, outerHeaderOffset)
            val tamperedCipherLen = clientNoise.encryptInPlace(
                buffer = clientView,
                payloadOffset = headroom,
                payloadLen = totalPlainLen,
                aadOffset = outerHeaderOffset,
                aadLen = headerLen
            )

            // Tamper outer header (e.g. change RTP sequence or timestamp by 1)
            val tamperedByte = (clientBuffer.get(outerHeaderOffset + 3).toInt() xor 0x01).toByte()
            clientBuffer.put(outerHeaderOffset + 3, tamperedByte)

            val tamperedSlice = clientBuffer.duplicate().apply {
                position(outerHeaderOffset)
                limit(outerHeaderOffset + headerLen + tamperedCipherLen)
            }
            clientChannel.write(tamperedSlice)

            Thread.sleep(150)
            val tamperedTun = virtualTun.pollInboundPacket()
            kotlin.test.assertNull(tamperedTun, "Tampered outer RTP header must fail Noise Poly1305 MAC and drop")

            clientChannel.close()
        } finally {
            server.close()
            router.close()
        }
    }

    @Test
    fun testMultiPortSimultaneous8Ports() {
        val testSockets = (0 until 8).map { DatagramSocket(0) }
        val testPorts = testSockets.map { it.localPort }
        testSockets.forEach { it.close() }
        val virtualTun = VirtualLoopbackTun()
        val secretStr = "whitertc-secret-key-32b-long!!"
        val sharedSecret = secretStr.toByteArray(Charsets.UTF_8).copyOf(32)
        val sessionManager = ClientSessionManager(defaultSharedSecret = sharedSecret)

        val server = TurnEpollServer(
            listenPorts = testPorts,
            workerThreads = 2
        )

        val serverConfig = ServerConfig(
            listenPorts = testPorts,
            sharedSecret = secretStr
        )

        val router = TurnDataplaneRouter(
            config = serverConfig,
            tunDevice = virtualTun,
            sessionManager = sessionManager
        )

        try {
            server.start { ctx, msg ->
                router.processInboundPacket(ctx, msg)
            }
            router.start()

            val clientChannels = testPorts.map { port ->
                val ch = DatagramChannel.open()
                ch.configureBlocking(false)
                ch.connect(InetSocketAddress("127.0.0.1", port))
                ch
            }

            // Step 1: Send STUN Binding Request across all 8 ports
            val txIds = mutableListOf<ByteArray>()
            for ((idx, ch) in clientChannels.withIndex()) {
                val txId = ByteArray(12) { (idx * 16 + it).toByte() }
                txIds.add(txId)
                val reqBuf = ByteBuffer.allocate(512)
                val reqLen = StunCodec.createIceBindingRequest(
                    serverUfrag = "whiteproxy-client",
                    clientUfrag = "whiteproxy-server",
                    serverIcePwd = sharedSecret,
                    transactionId = txId,
                    targetBuffer = reqBuf.asBufferView()
                )
                reqBuf.position(0).limit(reqLen)
                ch.write(reqBuf)
            }

            // Step 2: Verify STUN Binding Success on all 8 ports
            val responseBuf = ByteBuffer.allocate(1500)
            for ((idx, ch) in clientChannels.withIndex()) {
                var received = false
                val start = System.currentTimeMillis()
                while (System.currentTimeMillis() - start < 2000) {
                    responseBuf.clear()
                    val n = ch.read(responseBuf)
                    if (n > 0) {
                        responseBuf.flip()
                        val msgType = responseBuf.getShort(0).toInt() and 0xFFFF
                        val cookie = responseBuf.getInt(4)
                        assertEquals(0x0101, msgType, "Port $idx response must be STUN Binding Success")
                        assertEquals(0x2112A442, cookie)
                        val expectedTxId = txIds[idx]
                        for (i in 0 until 12) {
                            assertEquals(expectedTxId[i], responseBuf.get(8 + i))
                        }
                        received = true
                        break
                    }
                    Thread.sleep(10)
                }
                assertTrue(received, "Must receive STUN Success response on port ${testPorts[idx]}")
            }

            val clientIpInt = TurnDataplaneRouter.DEFAULT_CLIENT_IP // 10.8.0.2
            val session = sessionManager.getSession(clientIpInt)
            assertNotNull(session, "Session must be created for client")
            assertEquals(8, session.endpoints.size, "All 8 ports must be registered as active endpoints")

            // Step 3: Send WebRTC VP8 packets from each of the 8 channels
            val clientNoise = NoiseTunnelSession.createClient(
                sharedSecret = sharedSecret,
                sessionIndex = clientIpInt
            )
            val clientMimic = WebRtcMimicFramer()

            for (idx in 0 until 8) {
                val icmpPayload = createSyntheticIpv4Icmp(srcIp = clientIpInt, dstIp = 0x08080808.toInt())
                val bufferHeadroom = 128
                val sendBuf = ByteBuffer.allocate(1500)
                val sendView = sendBuf.asBufferView()
                sendBuf.position(bufferHeadroom)
                TurnMuxFrame.writeHeader(
                    buffer = sendView,
                    offset = bufferHeadroom,
                    frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                    pathId = idx,
                    timestamp100us = TurnMuxFrame.nowTimestamp100us(),
                    pathSeqNum = (idx + 1).toLong(),
                    streamOrFlowId = idx * 100,
                    flagsOrReserved = 0,
                    seqOrOffset = (idx + 1).toLong()
                )
                sendBuf.position(bufferHeadroom + TurnMuxFrame.HEADER_SIZE)
                sendBuf.put(icmpPayload)

                val plainLen = TurnMuxFrame.HEADER_SIZE + icmpPayload.size
                val headerLen = WebRtcMimicFramer.VP8_HEADER_LEN
                val outerHeaderOffset = bufferHeadroom - NoiseTunnelSession.HEADER_SIZE - headerLen
                clientMimic.writeVp8SrtpHeader(sendView, outerHeaderOffset)

                val cipherLen = clientNoise.encryptInPlace(
                    buffer = sendView,
                    payloadOffset = bufferHeadroom,
                    payloadLen = plainLen,
                    aadOffset = outerHeaderOffset,
                    aadLen = headerLen
                )

                val packetSlice = sendBuf.duplicate().apply {
                    position(outerHeaderOffset)
                    limit(outerHeaderOffset + headerLen + cipherLen)
                }
                clientChannels[idx].write(packetSlice)

                // Verify TUN receives the ICMP packet
                var polled: ByteArray? = null
                val deadline = System.currentTimeMillis() + 2000L
                while (System.currentTimeMillis() < deadline) {
                    polled = virtualTun.pollInboundPacket()
                    if (polled != null) break
                    Thread.sleep(10)
                }
                assertNotNull(polled, "Virtual TUN must receive packet sent on port $idx")
                assertEquals(icmpPayload.size, polled.size)
            }

            // Step 4: Inject packet to TUN and verify downlink delivery across endpoints
            val downlinkPayload = createSyntheticIpv4Icmp(srcIp = 0x08080808.toInt(), dstIp = clientIpInt)
            virtualTun.injectOutboundPacket(downlinkPayload)

            var downlinkReceived = false
            val dlStart = System.currentTimeMillis()
            while (System.currentTimeMillis() - dlStart < 2000 && !downlinkReceived) {
                for (ch in clientChannels) {
                    responseBuf.clear()
                    val n = ch.read(responseBuf)
                    if (n > 0) {
                        responseBuf.flip()
                        val respView = responseBuf.asBufferView()
                        val deframed = clientMimic.deframePacket(respView, 0, n)
                        if (deframed != null) {
                            val decLen = clientNoise.decryptInPlace(
                                buffer = respView,
                                frameOffset = deframed.headerLen,
                                frameLen = n - deframed.headerLen,
                                aadOffset = 0,
                                aadLen = deframed.headerLen
                            )
                            if (decLen >= TurnMuxFrame.HEADER_SIZE) {
                                val payloadLen = decLen - TurnMuxFrame.HEADER_SIZE
                                assertEquals(downlinkPayload.size, payloadLen)
                                downlinkReceived = true
                                break
                            }
                        }
                    }
                }
                Thread.sleep(10)
            }
            assertTrue(downlinkReceived, "Downlink packet must be received on one of the 8 client sockets")

            for (ch in clientChannels) {
                ch.close()
            }
        } finally {
            server.close()
            router.close()
        }
    }

    private fun createSyntheticIpv4Icmp(srcIp: Int, dstIp: Int): ByteArray {
        val buf = ByteBuffer.allocate(28)
        buf.put(0x45.toByte()) // IPv4, IHL = 5
        buf.put(0x00.toByte()) // DSCP / ECN
        buf.putShort(28.toShort()) // Total length
        buf.putShort(0x1234.toShort()) // Identification
        buf.putShort(0x0000.toShort()) // Flags / Fragment
        buf.put(64.toByte()) // TTL
        buf.put(1.toByte()) // Protocol: ICMP
        buf.putShort(0x0000.toShort()) // Checksum (mock)
        buf.putInt(srcIp)
        buf.putInt(dstIp)

        // ICMP Echo
        buf.put(0x08.toByte()) // Echo Request
        buf.put(0x00.toByte()) // Code
        buf.putShort(0x0000.toShort()) // Checksum
        buf.putShort(0x0001.toShort()) // Identifier
        buf.putShort(0x0001.toShort()) // Sequence
        return buf.array()
    }
}
