package com.whitertc.core.dns

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.time.parkNanos
import com.whitertc.core.transport.MultipathSocketMultiplexer
import com.whitertc.core.transport.SocketEndpoint
import com.whitertc.core.transport.UdpSocketChannel
import com.whitertc.core.transport.UdpSocketFactory

class DnsTunnelTransportTest {

    @Test
    fun bidirectionalMultiResolverTransferSurvivesPacketDropsAndOutOfOrder() = runBlocking {
        val domain = DnsDomain("t.whitertc.net")
        val sessionId = 0x0A080002
        val serverStream = DnsStreamSession(sessionIndex = sessionId, defaultRtoNanos = 80_000_000L)

        // Seed 6 large server->client frames (~6 KB total) to test pipelined downlink pull
        val rng = Random(31337)
        val serverToClientFrames = List(6) { i -> rng.nextBytes(950 + i * 40) }
        serverToClientFrames.forEach { assertTrue(serverStream.enqueueFrame(it)) }

        val clientToServerFrames = List(10) { i -> rng.nextBytes(150 + i * 90) }
        val serverAssembled = ArrayList<ByteArray>()

        val resolvers = (1..8).map { idx ->
            DnsResolverCandidate(
                endpoint = DnsResolverEndpoint("198.51.100.$idx", 53),
                status = DnsResolverStatus.VERIFIED,
                rttMs = (10L + idx * 5L),
                ednsPayloadSize = 1232
            )
        }

        val factory = FakeMultiResolverFactory(
            domain = domain,
            serverStream = serverStream,
            onServerFrameReceived = { serverAssembled.add(it) }
        )

        val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
        val transport = DnsTunnelTransport(
            tunnelDomain = domain,
            sessionIndex = sessionId,
            resolverCandidates = resolvers,
            socketFactory = factory,
            forgedResponseFilter = true
        )

        try {
            assertTrue(transport.start(scope))
            clientToServerFrames.forEach { frame ->
                assertTrue(transport.enqueueOutboundFrame(frame))
            }

            val clientReceived = ArrayList<ByteArray>()
            withTimeout(6000L) {
                while (clientReceived.size < serverToClientFrames.size || serverAssembled.size < clientToServerFrames.size) {
                    val item = transport.inboundFrameChannel.tryReceive().getOrNull()
                    if (item != null) {
                        clientReceived.add(item)
                    } else {
                        kotlinx.coroutines.delay(10)
                    }
                }
            }

            assertEquals(serverToClientFrames.size, clientReceived.size)
            for (i in serverToClientFrames.indices) {
                assertContentEquals(serverToClientFrames[i], clientReceived[i], "Downlink frame $i mismatch")
            }
            assertEquals(clientToServerFrames.size, serverAssembled.size)
            for (i in clientToServerFrames.indices) {
                assertContentEquals(clientToServerFrames[i], serverAssembled[i], "Uplink frame $i mismatch")
            }

            // Ensure traffic was actually distributed across multiple resolvers
            assertTrue(factory.usedResolvers.size >= 3, "Expected multi-resolver spread, used=${factory.usedResolvers}")
        } finally {
            transport.close()
            scope.cancel()
        }
    }

    private class FakeMultiResolverFactory(
        private val domain: DnsDomain,
        private val serverStream: DnsStreamSession,
        private val onServerFrameReceived: (ByteArray) -> Unit
    ) : UdpSocketFactory {
        val usedResolvers = HashSet<String>()
        private var packetCounter = 0

        override suspend fun createConnectedChannel(
            target: SocketEndpoint,
            preConnect: ((UdpSocketChannel) -> Unit)?
        ): UdpSocketChannel {
            val ch = FakeSlotChannel(target)
            preConnect?.invoke(ch)
            return ch
        }

        override fun createMultiplexer(): MultipathSocketMultiplexer =
            object : MultipathSocketMultiplexer {
                override fun selectReadable(channels: List<UdpSocketChannel>, timeoutMs: Long): List<Int> {
                    val ready = ArrayList<Int>()
                    for (i in channels.indices) {
                        if (channels[i].hasBufferedData) ready.add(i)
                    }
                    if (ready.isEmpty() && timeoutMs > 0) {
                        parkNanos(timeoutMs * 1_000_000L)
                    }
                    return ready
                }

                override fun close() {}
            }

        private inner class FakeSlotChannel(
            override val remoteEndpoint: SocketEndpoint
        ) : UdpSocketChannel {
            override var isOpen: Boolean = true
            override val isConnected: Boolean = true
            private val replies = ArrayDeque<ByteArray>()
            override val hasBufferedData: Boolean get() = synchronized(replies) { replies.isNotEmpty() }

            override fun send(buffer: BufferView, offset: Int, length: Int): Int {
                val query = ByteArray(length)
                buffer.getBytes(offset, query, 0, length)
                synchronized(usedResolvers) {
                    usedResolvers.add(remoteEndpoint.host)
                    packetCounter++
                    // Drop every 9th packet to force Selective-Repeat ARQ recovery via other slots
                    if (packetCounter % 9 == 0) {
                        return length
                    }
                }

                val decoded = DnsWireCodec.decodeTunnelQuery(query, tunnelDomain = domain)
                if (decoded !is DnsQueryDecodeResult.Valid) return length

                val ingested = serverStream.ingestInboundPacket(decoded.payload)
                if (ingested != null) {
                    ingested.second.forEach(onServerFrameReceived)
                }

                val maxDown = DnsWireCodec.maxDownlinkPayloadBytes(
                    rawQuestionLen = decoded.rawQuestion.size,
                    ednsPayloadSize = decoded.clientEdnsPayloadSize
                )
                val outMux = serverStream.buildOutboundPacket(
                    maxTotalBytes = maxDown,
                    allowPoll = false
                )
                val resp = if (outMux != null) {
                    DnsWireCodec.buildTunnelResponse(
                        queryId = decoded.queryId,
                        requestFlags = decoded.flags,
                        rawQuestion = decoded.rawQuestion,
                        payload = outMux.encodedPayload
                    )
                } else {
                    // Still send ACK header in TXT if no stream data pending, so client learns ackOffset
                    val ackOnly = serverStream.buildOutboundPacket(
                        maxTotalBytes = maxDown,
                        allowPoll = true,
                        pollNonce = decoded.queryId
                    )
                    DnsWireCodec.buildTunnelResponse(
                        queryId = decoded.queryId,
                        requestFlags = decoded.flags,
                        rawQuestion = decoded.rawQuestion,
                        payload = ackOnly?.encodedPayload ?: ByteArray(0)
                    )
                }

                synchronized(replies) {
                    replies.addLast(resp)
                }
                return length
            }

            override fun receive(buffer: BufferView): Int {
                val next = synchronized(replies) { replies.removeFirstOrNull() } ?: return 0
                buffer.putBytes(0, next, 0, next.size)
                return next.size
            }

            override fun close() {
                isOpen = false
            }
        }
    }
}
