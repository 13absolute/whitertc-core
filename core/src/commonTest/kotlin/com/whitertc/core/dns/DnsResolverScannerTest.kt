package com.whitertc.core.dns

import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.time.parkNanos
import com.whitertc.core.transport.MultipathSocketMultiplexer
import com.whitertc.core.transport.SocketEndpoint
import com.whitertc.core.transport.UdpSocketChannel
import com.whitertc.core.transport.UdpSocketFactory

class DnsResolverScannerTest {

    @Test
    fun probeCodecVerifiesValidSecretAndRejectsWrongSecret() {
        val secret = "super-secret-key".encodeToByteArray()
        val wrongSecret = "wrong-secret-key".encodeToByteArray()

        val (queryPayload, nonce) = DnsProbeCodec.buildProbePayload(secret)
        assertNull(DnsProbeCodec.handleProbeOnServer(queryPayload, wrongSecret))

        val serverResp = DnsProbeCodec.handleProbeOnServer(queryPayload, secret)
        assertNotNull(serverResp)
        assertTrue(DnsProbeCodec.verifyProbeResponse(serverResp, nonce, secret))
        assertEquals(false, DnsProbeCodec.verifyProbeResponse(serverResp, nonce, wrongSecret))
    }

    @Test
    fun scannerFiltersHijackersTruncatedAndRejectedResolversAndSortsByRtt() = runBlocking {
        val domain = DnsDomain("t.whitertc.net")
        val secret = "test-secret".encodeToByteArray()

        val fakeFactory = FakeDnsUdpSocketFactory(domain, secret)
        val scanner = DnsResolverScanner(fakeFactory)

        val candidates = listOf(
            DnsResolverEndpoint("10.0.0.1", 53), // slow valid (40ms)
            DnsResolverEndpoint("10.0.0.2", 53), // hijacked
            DnsResolverEndpoint("10.0.0.3", 53), // truncated TC=1
            DnsResolverEndpoint("10.0.0.4", 53), // REFUSED
            DnsResolverEndpoint("10.0.0.5", 53), // unreachable (no reply)
            DnsResolverEndpoint("10.0.0.6", 53)  // fast valid (5ms)
        )

        val verified = scanner.scan(
            candidates = candidates,
            tunnelDomain = domain,
            sharedSecret = secret,
            checkHijack = true,
            timeoutMs = 300L
        )

        assertEquals(2, verified.size)
        assertEquals("10.0.0.6", verified[0].endpoint.host)
        assertEquals("10.0.0.1", verified[1].endpoint.host)
        assertTrue(verified[0].rttMs <= verified[1].rttMs)
    }

    private class FakeDnsUdpSocketFactory(
        private val domain: DnsDomain,
        private val secret: ByteArray
    ) : UdpSocketFactory {
        override suspend fun createConnectedChannel(
            target: SocketEndpoint,
            preConnect: ((UdpSocketChannel) -> Unit)?
        ): UdpSocketChannel {
            val ch = FakeDnsChannel(target, domain, secret)
            preConnect?.invoke(ch)
            return ch
        }

        override fun createMultiplexer(): MultipathSocketMultiplexer =
            object : MultipathSocketMultiplexer {
                override fun selectReadable(channels: List<UdpSocketChannel>, timeoutMs: Long): List<Int> = emptyList()
                override fun close() {}
            }
    }

    private class FakeDnsChannel(
        override val remoteEndpoint: SocketEndpoint,
        private val domain: DnsDomain,
        private val secret: ByteArray
    ) : UdpSocketChannel {
        override var isOpen: Boolean = true
        override val isConnected: Boolean = true
        private val pendingReplies = ArrayDeque<ByteArray>()

        override fun send(buffer: BufferView, offset: Int, length: Int): Int {
            val req = ByteArray(length)
            buffer.getBytes(offset, req, 0, length)
            val queryId = ((req[0].toInt() and 0xFF) shl 8) or (req[1].toInt() and 0xFF)
            val host = remoteEndpoint.host

            if (host == "10.0.0.5") return length // Drop all packets

            // Distinguish hijack probe (QTYPE=A to .invalid) vs tunnel probe (QTYPE=TXT)
            val decodedTunnel = DnsWireCodec.decodeTunnelQuery(req, tunnelDomain = domain)
            if (decodedTunnel !is DnsQueryDecodeResult.Valid) {
                // Must be the anti-hijack A query for nxd-*.invalid
                val resp = buildSimpleAResponse(
                    queryId = queryId,
                    req = req,
                    hijack = (host == "10.0.0.2")
                )
                pendingReplies.addLast(resp)
                return length
            }

            if (host == "10.0.0.1") {
                parkNanos(45_000_000L)
            } else if (host == "10.0.0.6") {
                parkNanos(3_000_000L)
            }

            val resp = when (host) {
                "10.0.0.3" -> {
                    val base = DnsWireCodec.buildTunnelResponse(queryId, decodedTunnel.flags, decodedTunnel.rawQuestion)
                    base[2] = (base[2].toInt() or 0x02).toByte() // Set TC=1
                    base
                }
                "10.0.0.4" -> DnsWireCodec.buildTunnelResponse(
                    queryId = queryId,
                    requestFlags = decodedTunnel.flags,
                    rawQuestion = decodedTunnel.rawQuestion,
                    rcode = DnsResponseCode.REFUSED
                )
                else -> {
                    val probeReply = DnsProbeCodec.handleProbeOnServer(decodedTunnel.payload, secret)!!
                    DnsWireCodec.buildTunnelResponse(
                        queryId = queryId,
                        requestFlags = decodedTunnel.flags,
                        rawQuestion = decodedTunnel.rawQuestion,
                        payload = probeReply
                    )
                }
            }
            pendingReplies.addLast(resp)
            return length
        }

        override fun receive(buffer: BufferView): Int {
            val next = pendingReplies.removeFirstOrNull() ?: return 0
            buffer.putBytes(0, next, 0, next.size)
            return next.size
        }

        override fun close() {
            isOpen = false
        }

        private fun buildSimpleAResponse(queryId: Int, req: ByteArray, hijack: Boolean): ByteArray {
            if (!hijack) {
                // NXDOMAIN with 0 answers
                val out = req.copyOf()
                out[0] = ((queryId ushr 8) and 0xFF).toByte()
                out[1] = (queryId and 0xFF).toByte()
                out[2] = 0x81.toByte()
                out[3] = 0x83.toByte() // RCODE=3 NXDOMAIN
                return out
            }
            // Hijacked NOERROR with ANCOUNT=1 (4-byte IP answer)
            val questionLen = req.size - 12
            val out = ByteArray(12 + questionLen + 16)
            out[0] = ((queryId ushr 8) and 0xFF).toByte()
            out[1] = (queryId and 0xFF).toByte()
            out[2] = 0x81.toByte()
            out[3] = 0x80.toByte() // NOERROR
            out[5] = 0x01 // QDCOUNT=1
            out[7] = 0x01 // ANCOUNT=1
            req.copyInto(out, 12, 12, req.size)
            val ansPos = 12 + questionLen
            out[ansPos] = 0xC0.toByte(); out[ansPos + 1] = 0x0C
            out[ansPos + 3] = 0x01 // TYPE A
            out[ansPos + 5] = 0x01 // CLASS IN
            out[ansPos + 11] = 0x04 // RDLEN 4
            out[ansPos + 12] = 127; out[ansPos + 15] = 1
            return out
        }
    }
}
