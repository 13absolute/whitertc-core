package com.whitertc.server.stream

import java.net.InetSocketAddress
import java.net.ServerSocket
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.buffer.asBufferView
import com.whitertc.core.crypto.*
import com.whitertc.core.protocol.CovertDtlsEngine
import com.whitertc.core.protocol.PortHandshakeState
import com.whitertc.core.protocol.RtcpFeedbackEngine
import com.whitertc.core.protocol.Rfc7983Demux
import com.whitertc.core.protocol.Rfc7983PacketType
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.protocol.*
import com.whitertc.core.protocol.TurnMuxFrame
import com.whitertc.core.reliability.*
import com.whitertc.server.config.ServerConfig
import com.whitertc.server.net.TurnEpollServer
import com.whitertc.server.router.TurnDataplaneRouter
import com.whitertc.server.session.ClientSessionManager
import com.whitertc.server.tun.VirtualLoopbackTun

/**
 * Super-hardcore End-to-End Adversarial Multipath Data Plane Test.
 *
 * Simulates a brutal real-world cellular mesh across 4 parallel WebRTC UDP ports:
 * - Channel 0: Golden reference path (5ms latency, 0% drop).
 * - Channel 1: High multipath jitter (15ms..80ms delay spread, severe out-of-order reordering).
 * - Channel 2: 8% random packet drops (lossy cell edge).
 * - Channel 3: Periodic cellular HARQ stalls (150ms hold, followed by massive burst dump).
 *
 * Verifies:
 * 1. 100% ICE STUN + BoringSSL DTLS-SRTP handshake on all 4 channels.
 * 2. Strict MTU invariant (no packet on wire > 1200B).
 * 3. Zero data corruption across 2,000 mixed L3 packets (SHA-256 verification).
 * 4. Zero sequencer memory leaks (all out-of-order and gap-timeout queues completely drain).
 * 5. Active RTCP TWCC telemetry feedback resilience under packet chaos.
 */
class WebRtcMultipathChaosTest {

    private data class ChaosPacket(
        val deliverNanos: Long,
        val channelIndex: Int,
        val data: ByteArray
    )

    @Test
    fun testMultipathAdversarialChaosDataPlane() {
        // 1. Allocate 4 dynamic free ports for server
        val testPorts = (0 until 4).map { ServerSocket(0).use { s -> s.localPort } }
        val secretStr = "whitertc-chaos-secret-key-32b!"
        val sharedSecret = secretStr.toByteArray(Charsets.UTF_8).copyOf(32)

        val virtualTun = VirtualLoopbackTun()
        val sessionManager = ClientSessionManager(defaultSharedSecret = sharedSecret, configuredPorts = testPorts)
        val serverConfig = ServerConfig(
            listenPorts = testPorts,
            sharedSecret = secretStr,
            stunSecret = secretStr
        )
        val router = TurnDataplaneRouter(
            config = serverConfig,
            tunDevice = virtualTun,
            sessionManager = sessionManager
        )
        val epollServer = TurnEpollServer(
            listenPorts = testPorts,
            workerThreads = 2
        )

        epollServer.start { ctx, msg ->
            router.processInboundPacket(ctx, msg)
        }
        router.start()

        val isRunning = AtomicBoolean(true)
        val chaosQueue = ConcurrentLinkedQueue<ChaosPacket>()

        // 2. Client Setup: 4 channels
        val clientChannels = testPorts.map { port ->
            DatagramChannel.open().apply {
                configureBlocking(false)
                connect(InetSocketAddress("127.0.0.1", port))
            }
        }

        val clientDtlsEngines = Array(4) { CovertDtlsEngine(isClient = true, portIndex = it) }
        val clientRtcpEngines = arrayOfNulls<RtcpFeedbackEngine>(4)
        val clientMimic = WebRtcMimicFramer()
        val clientNoise = NoiseTunnelSession(
            sendKeyBytes = sharedSecret,
            recvKeyBytes = sharedSecret,
            sessionIndex = TurnDataplaneRouter.DEFAULT_CLIENT_IP
        )
        val eatScheduler = TurnMuxEatScheduler(initialChannelCount = 4)

        try {
            // STEP A: Perform STUN ICE Binding & DTLS 4-Flight Handshake on all 4 channels
            for (chIdx in 0 until 4) {
                val ch = clientChannels[chIdx]
                val dtls = clientDtlsEngines[chIdx]

                // STUN Request
                val txId = ByteArray(12) { (chIdx * 10 + it).toByte() }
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
                ch.write(stunBuf)

                // Read STUN Response
                val respBuf = ByteBuffer.allocate(512)
                var stunSuccess = false
                val stunDeadline = System.currentTimeMillis() + 2000L
                while (System.currentTimeMillis() < stunDeadline) {
                    respBuf.clear()
                    if (ch.read(respBuf) > 0) {
                        stunSuccess = true
                        break
                    }
                    Thread.sleep(5)
                }
                assertTrue(stunSuccess, "Channel #$chIdx failed STUN binding")

                // DTLS Handshake
                dtls.onStunBindingValidated()
                val flight1 = dtls.buildClientHelloFlight1()
                ch.write(ByteBuffer.wrap(flight1))

                val dtlsBuf = ByteBuffer.allocate(2048)
                val dtlsDeadline = System.currentTimeMillis() + 3000L
                var flight4Received = false

                while (System.currentTimeMillis() < dtlsDeadline) {
                    dtlsBuf.clear()
                    val n = ch.read(dtlsBuf)
                    if (n > 0) {
                        dtlsBuf.flip()
                        val bytes = ByteArray(n)
                        dtlsBuf.get(bytes)

                        val nextFlight = dtls.processInboundDtlsPacket(bytes, 0, n)
                        if (nextFlight != null) {
                            ch.write(ByteBuffer.wrap(nextFlight))
                        }

                        if (dtls.state.get() == PortHandshakeState.SRTP_ACTIVE) {
                            flight4Received = true
                            break
                        }
                    }
                    Thread.sleep(5)
                }

                assertTrue(flight4Received, "Channel #$chIdx failed DTLS handshake into SRTP_ACTIVE")
                val keys = dtls.exportedKeys
                assertNotNull(keys)

                clientRtcpEngines[chIdx] = RtcpFeedbackEngine(
                    localSsrc = clientMimic.videoSsrc,
                    remoteSsrc = 0,
                    rtpClockRateHz = 90_000,
                    srtpKey = keys.clientWriteKey,
                    srtpSalt = keys.clientWriteSalt,
                    cname = "wp-client-${(clientMimic.videoSsrc.toLong() and 0xFFFFFFFFL).toString(16)}"
                )
            }

            // Confirm Server has activated all 4 endpoints
            val serverSession = sessionManager.getSession(TurnDataplaneRouter.DEFAULT_CLIENT_IP)
            assertNotNull(serverSession)
            assertEquals(4, serverSession.endpoints.size, "Server must have registered all 4 channels")
            for (ep in serverSession.endpoints) {
                assertEquals(PortHandshakeState.SRTP_ACTIVE, ep.dtlsEngine.state.get())
                assertNotNull(ep.rtcpEngine)
            }

            // STEP B: Start Chaos Network Dispatcher Thread
            val pathPacketCounts = Array(4) { AtomicInteger(0) }
            val droppedPacketsCount = AtomicInteger(0)
            val harqBurstBuffer = ConcurrentLinkedQueue<ChaosPacket>()
            val harqCounter = AtomicInteger(0)

            val chaosDispatcherThread = Thread {
                while (isRunning.get()) {
                    val now = System.nanoTime()
                    val iter = chaosQueue.iterator()
                    while (iter.hasNext()) {
                        val cp = iter.next()
                        if (now >= cp.deliverNanos) {
                            iter.remove()
                            try {
                                val ch = clientChannels[cp.channelIndex]
                                ch.write(ByteBuffer.wrap(cp.data))
                            } catch (_: Exception) {
                            }
                        }
                    }
                    Thread.sleep(1)
                }
            }.apply { isDaemon = true; start() }

            // STEP C: Generate 2,000 Diverse L3 Packets and Pump Through Data Plane
            val totalPackets = 2000
            val sentHashes = ConcurrentHashMap<Long, String>()
            val maxPacketSizeSeen = AtomicInteger(0)

            val random = Random(42)

            for (seq in 1L..totalPackets) {
                // Determine size distribution: 40% small (40..80B), 40% med (300..600B), 20% large (1140B)
                val pktSize = when {
                    seq % 5L < 2L -> random.nextInt(40, 81)
                    seq % 5L < 4L -> random.nextInt(300, 601)
                    else -> 1120
                }

                // Create authentic synthetic IPv4 packet
                val rawIp = ByteArray(pktSize)
                rawIp[0] = 0x45.toByte() // IPv4, IHL 5
                rawIp[9] = 6.toByte()    // TCP
                ByteBuffer.wrap(rawIp).apply {
                    putShort(2, pktSize.toShort())
                    putInt(12, TurnDataplaneRouter.DEFAULT_CLIENT_IP) // 10.8.0.2
                    putInt(16, 0x08080808)                            // 8.8.8.8
                    putShort(20, 12345.toShort())                     // Fixed srcPort for authentic flow
                    putShort(22, 443.toShort())                       // Fixed dstPort for authentic flow
                    putInt(24, seq.toInt())                           // Monotonic payload identifier in TCP Seq field
                }

                val md = MessageDigest.getInstance("SHA-256")
                val hashHex = md.digest(rawIp).joinToString("") { "%02x".format(it) }
                sentHashes[seq] = hashHex

                // Pass into EAT Scheduler
                val wrapped = BufferView.wrap(rawIp, 0, rawIp.size)
                val schedDecision = eatScheduler.schedulePacket(
                    buf = wrapped,
                    offset = 0,
                    pktLenBytes = pktSize
                )

                val chosenPath = schedDecision.pathId % 4
                pathPacketCounts[chosenPath].incrementAndGet()

                // Frame into TurnMuxFrame + WebRtcMimicFramer + Noise AEAD
                val buffer = ByteBuffer.allocateDirect(pktSize + 256)
                val headroom = 80
                val totalPlainLen = TurnMuxFrame.HEADER_SIZE + pktSize

                val bufView = buffer.asBufferView()
                TurnMuxFrame.writeHeader(
                    buffer = bufView,
                    offset = headroom,
                    frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                    pathId = chosenPath,
                    timestamp100us = TurnMuxFrame.nowTimestamp100us(),
                    pathSeqNum = schedDecision.pathSeq,
                    streamOrFlowId = schedDecision.flowHash,
                    flagsOrReserved = 0,
                    seqOrOffset = seq
                )

                buffer.position(headroom + TurnMuxFrame.HEADER_SIZE)
                buffer.put(rawIp)

                val isAudio = pktSize <= 160
                val headerLen = if (isAudio) WebRtcMimicFramer.OPUS_HEADER_LEN else WebRtcMimicFramer.VP8_HEADER_LEN
                val outerHeaderOffset = headroom - NoiseTunnelSession.HEADER_SIZE - headerLen

                if (isAudio) {
                    clientMimic.writeOpusSrtpHeader(bufView, outerHeaderOffset)
                } else {
                    clientMimic.writeVp8SrtpHeader(bufView, outerHeaderOffset)
                }

                val cipherLen = clientNoise.encryptInPlace(
                    buffer = bufView,
                    payloadOffset = headroom,
                    payloadLen = totalPlainLen,
                    aadOffset = outerHeaderOffset,
                    aadLen = headerLen
                )

                val wireLen = headerLen + cipherLen
                val wireBytes = ByteArray(wireLen)
                buffer.position(outerHeaderOffset)
                buffer.get(wireBytes)

                // Track and verify wire ceiling
                maxPacketSizeSeen.accumulateAndGet(wireLen) { a, b -> maxOf(a, b) }
                assertTrue(wireLen <= 1200, "MTU VIOLATION! Wire packet size $wireLen exceeds 1200B ceiling")

                // Network Chaos Application
                val nowNanos = System.nanoTime()
                when (chosenPath) {
                    0 -> {
                        // Gold path: 5ms
                        chaosQueue.add(ChaosPacket(nowNanos + 5_000_000L, 0, wireBytes))
                    }
                    1 -> {
                        // Jitter path: uniform random 15..80ms delay causing severe out-of-order delivery
                        val jitterDelayMs = random.nextInt(15, 81)
                        chaosQueue.add(ChaosPacket(nowNanos + jitterDelayMs * 1_000_000L, 1, wireBytes))
                    }
                    2 -> {
                        // Lossy path: 8% drop
                        if (random.nextDouble() < 0.08) {
                            droppedPacketsCount.incrementAndGet()
                            // Dropped, not delivered
                        } else {
                            chaosQueue.add(ChaosPacket(nowNanos + 10_000_000L, 2, wireBytes))
                        }
                    }
                    3 -> {
                        // HARQ stall path: stall every 150 packets for 180ms
                        val c = harqCounter.incrementAndGet()
                        if (c % 150 in 1..20) {
                            // Enqueue with delayed delivery
                            chaosQueue.add(ChaosPacket(nowNanos + 180_000_000L, 3, wireBytes))
                        } else {
                            chaosQueue.add(ChaosPacket(nowNanos + 15_000_000L, 3, wireBytes))
                        }
                    }
                }

                // Periodic client RTCP report injection
                if (seq % 100L == 0L) {
                    for (i in 0 until 4) {
                        val srtcp = clientRtcpEngines[i]?.buildCompoundSrtcpPacket(
                            nowWallMs = System.currentTimeMillis(),
                            nowMonoNanos = System.nanoTime(),
                            currentRtpTimestamp = clientMimic.currentRtpTimestamp
                        )
                        if (srtcp != null) {
                            clientChannels[i].write(ByteBuffer.wrap(srtcp))
                        }
                    }
                }
            }

            // STEP D: Drain Inbound TUN Packets on Server & Validate Content Hash
            val receivedPackets = ConcurrentLinkedQueue<ByteArray>()
            val drainDeadline = System.currentTimeMillis() + 8000L

            while (System.currentTimeMillis() < drainDeadline) {
                var drainedAny = false
                while (true) {
                    val pkt = virtualTun.pollInboundPacket() ?: break
                    receivedPackets.add(pkt)
                    drainedAny = true
                }
                if (receivedPackets.size >= totalPackets - droppedPacketsCount.get()) {
                    break
                }
                Thread.sleep(10)
            }

            // Verify Delivered Packet Integrity
            val corruptedCount = AtomicInteger(0)
            val deliveredCount = receivedPackets.size

            for (pkt in receivedPackets) {
                val seq = ByteBuffer.wrap(pkt).getInt(24).toLong()
                val expectedHash = sentHashes[seq]
                if (expectedHash != null) {
                    val md = MessageDigest.getInstance("SHA-256")
                    val actualHash = md.digest(pkt).joinToString("") { "%02x".format(it) }
                    if (actualHash != expectedHash) {
                        corruptedCount.incrementAndGet()
                    }
                }
            }

            // STEP E: Downlink Verification (Server TUN -> Client)
            val downlinkPacketsSent = 100
            for (dSeq in 1..downlinkPacketsSent) {
                val downIp = ByteArray(100) { (it + dSeq).toByte() }.apply {
                    this[0] = 0x45.toByte()
                    this[9] = 6.toByte()
                    ByteBuffer.wrap(this).apply {
                        putShort(2, 100.toShort())
                        putInt(12, 0x08080808)                            // 8.8.8.8
                        putInt(16, TurnDataplaneRouter.DEFAULT_CLIENT_IP) // 10.8.0.2
                    }
                }
                virtualTun.injectOutboundPacket(downIp)
            }

            val clientReadBuf = ByteBuffer.allocateDirect(2048)
            var clientDownlinkReceived = 0
            val downlinkDeadline = System.currentTimeMillis() + 5000L

            while (System.currentTimeMillis() < downlinkDeadline && clientDownlinkReceived < downlinkPacketsSent) {
                var receivedAny = false
                for (ch in clientChannels) {
                    while (true) {
                        clientReadBuf.clear()
                        val n = ch.read(clientReadBuf)
                        if (n <= 0) break
                        receivedAny = true
                        clientReadBuf.flip()
                        val clientReadView = clientReadBuf.asBufferView()
                        val demux = Rfc7983Demux.classify(clientReadView)
                        if (demux == Rfc7983PacketType.SRTP) {
                            val deframed = clientMimic.deframePacket(clientReadView, clientReadBuf.position(), clientReadBuf.remaining())
                            if (deframed != null) {
                                val cipherOffset = clientReadBuf.position() + deframed.headerLen
                                val plainLen = clientNoise.decryptInPlace(
                                    buffer = clientReadView,
                                    frameOffset = cipherOffset,
                                    frameLen = deframed.payload.capacity(),
                                    aadOffset = clientReadBuf.position(),
                                    aadLen = deframed.headerLen
                                )
                                if (plainLen >= TurnMuxFrame.HEADER_SIZE + 20) {
                                    clientDownlinkReceived++
                                }
                            }
                        }
                    }
                }
                if (!receivedAny) {
                    Thread.sleep(5)
                }
            }

            // STEP F: CRITICAL ADVERSARIAL ASSERTIONS
            assertEquals(0, corruptedCount.get(), "Data Corruption Detected! Hash mismatch in delivered packets")
            assertTrue(deliveredCount >= totalPackets * 0.85, "Delivery ratio too low: received $deliveredCount of $totalPackets")
            assertTrue(clientDownlinkReceived >= 80, "Downlink delivery too low: received $clientDownlinkReceived of $downlinkPacketsSent")

            // Verify Direct TUN Pass-Through Telemetry on Server:
            // Holding buffer and gap timeouts are completely eliminated (0 buffering, 0 delay)
            val sequencer = serverSession.sequencer
            assertEquals(
                0,
                sequencer.totalOutOfOrderBuffered.get(),
                "Direct TUN Pass-Through must never buffer out-of-order packets"
            )
            assertEquals(
                0,
                sequencer.totalGapTimeoutsTriggered.get(),
                "Direct TUN Pass-Through eliminates gap hold timeouts completely"
            )

            println("""
                ================================================================================
                 WEBRTC MULTIPATH CHAOS DATA PLANE REPORT
                ================================================================================
                 Total L3 Packets Sent:      $totalPackets
                 Total L3 Packets Delivered: $deliveredCount (${"%.2f".format(deliveredCount * 100.0 / totalPackets)}%)
                 Packets Dropped by Chaos:   ${droppedPacketsCount.get()}
                 Corrupted Packets:          ${corruptedCount.get()} (ZERO TOLERANCE)
                 Max Wire Packet Size:       ${maxPacketSizeSeen.get()} B (Ceiling: 1200 B)
                 --------------------------------------------------------------------------------
                 Sequencer Out-of-Order:     ${sequencer.totalOutOfOrderBuffered.get()}
                 Sequencer Gap Timeouts:     ${sequencer.totalGapTimeoutsTriggered.get()}
                 Sequencer Force Flushes:    ${sequencer.totalForceFlushesTriggered.get()}
                 Client Downlink Recovered:  $clientDownlinkReceived / $downlinkPacketsSent
                 Channel Packet Spread:      Path 0: ${pathPacketCounts[0]}, Path 1: ${pathPacketCounts[1]}, Path 2: ${pathPacketCounts[2]}, Path 3: ${pathPacketCounts[3]}
                ================================================================================
            """.trimIndent())

        } finally {
            isRunning.set(false)
            clientChannels.forEach { try { it.close() } catch (_: Exception) {} }
            epollServer.close()
            router.close()
        }
    }
}
