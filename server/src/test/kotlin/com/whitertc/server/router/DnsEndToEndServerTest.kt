package com.whitertc.server.router

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import java.util.concurrent.LinkedBlockingQueue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.client.WhiteRtcClient
import com.whitertc.core.config.WhiteRtcConfig
import com.whitertc.core.dns.DnsDomain
import com.whitertc.core.dns.DnsResolverEndpoint
import com.whitertc.core.dns.DnsResolverScanner
import com.whitertc.core.dns.DnsResolverStatus
import com.whitertc.core.engine.TunnelStatus
import com.whitertc.core.transport.JvmUdpSocketFactory
import com.whitertc.core.transport.UdpSocketChannel
import com.whitertc.core.tun.TunDevice as ClientTunDevice
import com.whitertc.server.config.ServerConfig
import com.whitertc.server.net.DnsServer
import com.whitertc.server.session.ClientSessionManager
import com.whitertc.server.tun.VirtualLoopbackTun

class DnsEndToEndServerTest {

    @Test
    fun fullClientAndServerNettyDnsTunnelRoundTrip() = runBlocking {
        val secret = "whitertc-dns-e2e-secret-32bytes!"
        val secretBytes = secret.toByteArray(Charsets.UTF_8).copyOf(32)
        val domainStr = "t.whitertc.test"
        val domain = DnsDomain(domainStr)

        val serverTun = VirtualLoopbackTun("vtun-srv")
        val sessionManager = ClientSessionManager(secretBytes)
        val serverConfig = ServerConfig(
            listenPort = 0,
            sharedSecret = secret,
            mtu = 1120,
            workerThreads = 2,
            dnsDomain = domainStr,
            dnsEnabled = true,
            dnsPort = 0,
            dnsEnableTcp = false
        )
        val router = TurnDataplaneRouter(serverConfig, serverTun, sessionManager)
        router.start()

        val adapter = DnsDataplaneAdapter(domain, sessionManager, router)
        val dnsServer = DnsServer(listenPort = 0, enableTcp = false, workerThreads = 2)
        dnsServer.start { queryBytes -> adapter.processDnsQuery(queryBytes) }
        val dnsPort = dnsServer.actualUdpPort

        val clientTun = FakeClientTun()
        val socketFactory = JvmUdpSocketFactory()
        val clientScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

        try {
            // 1. Verify authenticated resolver probing works end-to-end against Netty DnsServer
            val scanner = DnsResolverScanner(socketFactory)
            val probeResult = scanner.probeSingle(
                endpoint = DnsResolverEndpoint("127.0.0.1", dnsPort),
                tunnelDomain = domain,
                sharedSecret = secretBytes,
                checkHijack = false,
                timeoutMs = 1500L
            )
            assertEquals(DnsResolverStatus.VERIFIED, probeResult.status)

            // 2. Start full WhiteRtcClient in MODE_DNS pointing to multiple local slots on the Netty DnsServer
            val clientConfig = WhiteRtcConfig(
                serverHost = "127.0.0.1",
                sharedSecret = secret,
                providerType = WhiteRtcConfig.PROVIDER_DNS_TUNNEL,
                connectionMode = WhiteRtcConfig.MODE_DNS,
                parallelChannels = 4,
                mtu = 1120,
                dnsDomain = domainStr,
                dnsResolvers = listOf("127.0.0.1:$dnsPort"),
                dnsAutoScan = false
            )
            val client = WhiteRtcClient.create(
                config = clientConfig,
                tunDevice = clientTun,
                socketFactory = socketFactory,
                externalScope = clientScope
            )
            val startRes = client.start()
            assertTrue(startRes.isSuccess, "Client start failed: ${startRes.exceptionOrNull()}")

            withTimeout(5000L) {
                while (client.status.value !is TunnelStatus.Connected) {
                    delay(20)
                }
            }

            // 3. Uplink: Client TUN -> DnsTunnelTransport -> UDP -> Netty DnsServer -> Noise decrypt -> Server TUN
            val uplinkIpPacket = buildFakeIpv4UdpPacket(
                srcIp = 0x0A080002,
                dstIp = 0x01010101,
                payload = "hello-dns-uplink-payload-1234567890".toByteArray()
            )
            clientTun.injectFromOs(uplinkIpPacket)

            val receivedOnServer = withTimeout(5000L) {
                var pkt: ByteArray? = null
                while (pkt == null) {
                    pkt = serverTun.pollInboundPacket()
                    if (pkt == null) delay(15)
                }
                pkt
            }
            assertContentEquals(uplinkIpPacket, receivedOnServer)

            // 4. Downlink: Server TUN -> TurnDataplaneRouter -> DnsStreamSession -> TXT -> Client TUN
            val downlinkIpPacket = buildFakeIpv4UdpPacket(
                srcIp = 0x01010101,
                dstIp = 0x0A080002,
                payload = ByteArray(980) { (it * 3 and 0xFF).toByte() }
            )
            serverTun.injectOutboundPacket(downlinkIpPacket)

            val receivedOnClient = withTimeout(5000L) {
                var pkt: ByteArray? = null
                while (pkt == null) {
                    pkt = clientTun.pollWrittenToOs()
                    if (pkt == null) delay(15)
                }
                pkt
            }
            assertNotNull(receivedOnClient)
            assertContentEquals(downlinkIpPacket, receivedOnClient)

            client.stop()
        } finally {
            clientScope.cancel()
            dnsServer.close()
            router.close()
        }
    }

    private fun buildFakeIpv4UdpPacket(srcIp: Int, dstIp: Int, payload: ByteArray): ByteArray {
        val totalLen = 20 + 8 + payload.size
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45.toByte()
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[8] = 64
        pkt[9] = 17 // UDP
        pkt[12] = ((srcIp ushr 24) and 0xFF).toByte()
        pkt[13] = ((srcIp ushr 16) and 0xFF).toByte()
        pkt[14] = ((srcIp ushr 8) and 0xFF).toByte()
        pkt[15] = (srcIp and 0xFF).toByte()
        pkt[16] = ((dstIp ushr 24) and 0xFF).toByte()
        pkt[17] = ((dstIp ushr 16) and 0xFF).toByte()
        pkt[18] = ((dstIp ushr 8) and 0xFF).toByte()
        pkt[19] = (dstIp and 0xFF).toByte()
        // UDP ports 12345 -> 443
        pkt[20] = 0x30; pkt[21] = 0x39
        pkt[22] = 0x01; pkt[23] = 0xBB.toByte()
        val udpLen = 8 + payload.size
        pkt[24] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[25] = (udpLen and 0xFF).toByte()
        payload.copyInto(pkt, 28)
        return pkt
    }

    private class FakeClientTun : ClientTunDevice {
        override val name: String = "fake-client-tun"
        private val outgoingFromOs = LinkedBlockingQueue<ByteArray>()
        private val incomingToOs = LinkedBlockingQueue<ByteArray>()

        fun injectFromOs(pkt: ByteArray) {
            outgoingFromOs.offer(pkt)
        }

        fun pollWrittenToOs(): ByteArray? = incomingToOs.poll()

        override fun read(buffer: BufferView): Int {
            val pkt = outgoingFromOs.poll() ?: return 0
            val len = minOf(pkt.size, buffer.capacity())
            buffer.putBytes(0, pkt, 0, len)
            return len
        }

        override fun write(buffer: BufferView) {
            incomingToOs.offer(buffer.toByteArray())
        }

        override fun protectSocket(channel: UdpSocketChannel) {}
        override fun onUnderlayReady(): Boolean = true
        override fun close() {
            outgoingFromOs.clear()
            incomingToOs.clear()
        }
    }
}
