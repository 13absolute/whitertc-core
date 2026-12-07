package com.whitertc.server.router

import com.whitertc.core.buffer.BufferView
import com.whitertc.core.client.WhiteRtcClient
import com.whitertc.core.config.WhiteRtcConfig
import com.whitertc.core.dns.DnsDomain
import com.whitertc.core.dns.DnsResponseCode
import com.whitertc.core.dns.DnsWireCodec
import com.whitertc.core.engine.TunnelStatus
import com.whitertc.core.logging.LogLevel
import com.whitertc.core.logging.LogSink
import com.whitertc.core.logging.WhiteLogger
import com.whitertc.core.transport.MultipathSocketMultiplexer
import com.whitertc.core.transport.SocketEndpoint
import com.whitertc.core.transport.UdpSocketChannel
import com.whitertc.core.transport.UdpSocketFactory
import com.whitertc.core.tun.TunDevice as ClientTunDevice
import com.whitertc.server.config.ServerConfig
import com.whitertc.server.session.ClientSessionManager
import com.whitertc.server.tun.VirtualLoopbackTun
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertTrue
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.PriorityBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.LockSupport
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.ln
import kotlin.math.pow
import kotlin.random.Random

/**
 * Packet-level emulated DNS network test running the real [WhiteRtcClient] /
 * [com.whitertc.core.dns.DnsTunnelTransport] against the real [DnsDataplaneAdapter] /
 * [TurnDataplaneRouter] over virtual UDP sockets with realistic cellular access-link queueing,
 * periodic radio micro-stalls, explicit REFUSED rate limiters, OpenDNS/NextDNS burst blackouts,
 * Quad9 quota blackholes, and slow-reserve failover.
 */
class DnsRealisticEmulatorTest {

    private enum class PolicerMode { SILENT_DROP, EXPLICIT_REFUSED, TC_SLIP, QUEUE_BLOAT }

    private sealed interface BlackoutPolicy {
        data object None : BlackoutPolicy

        data class SlidingBurstBlackout(
            val windowSec: Double,
            val maxPktsInWindow: Int,
            val minQueriesBeforeArming: Int,
            val blackoutDurationSec: Double,
            val repeatEscalationFactor: Double
        ) : BlackoutPolicy

        data class QuotaBlackhole(
            val maxSuccessBeforeBan: Int,
            val banDurationSec: Double
        ) : BlackoutPolicy
    }

    private data class ResolverProfile(
        val ip: String,
        val baseRttMs: Double,
        val jitterMs: Double,
        val tailProb: Double,
        val tailExtraMs: Double,
        val qpsCap: Double,
        val bucketCap: Double,
        val randomLossProb: Double,
        val mode: PolicerMode,
        val blackoutPolicy: BlackoutPolicy
    )

    private data class RadioStallConfig(
        val intervalMs: Long,
        val jitterMs: Long,
        val durationMs: Long
    )

    private data class AccessLinkConfig(
        val uplinkBps: Double,
        val uplinkMaxPps: Double,
        val uplinkQueueMaxPkts: Int,
        val downlinkBps: Double,
        val downlinkMaxPps: Double,
        val downlinkQueueMaxPkts: Int,
        val serverServiceNsPerReq: Long,
        val appWindowBytes: Int,
        val radioStall: RadioStallConfig
    )

    @Test
    fun emulateRealisticFieldProfileDownloadAndUpload() = runBlocking {
        val networkConfig = AccessLinkConfig(
            uplinkBps = 2_400_000.0,
            uplinkMaxPps = 1_350.0,
            uplinkQueueMaxPkts = 1_600,
            downlinkBps = 18_000_000.0,
            downlinkMaxPps = 2_400.0,
            downlinkQueueMaxPkts = 2_200,
            serverServiceNsPerReq = 120_000L,
            appWindowBytes = 1536 * 1024,
            radioStall = RadioStallConfig(
                intervalMs = 2_200L,
                jitterMs = 800L,
                durationMs = 55L
            )
        )
        val resolvers = realisticFieldCatalog()
        val secret = "whitertc-dns-sim-secret-32bytes!"
        val secretBytes = secret.toByteArray(Charsets.UTF_8).copyOf(32)
        val domainStr = "d.avalonchat.site"
        val domain = DnsDomain(domainStr)

        val serverTun = VirtualLoopbackTun("vtun-sim")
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

        val prevDebug = WhiteLogger.isDebugEnabled
        WhiteLogger.isDebugEnabled = true
        val minHealthySlots = AtomicInteger(Int.MAX_VALUE)
        val lastHealthySlots = AtomicInteger(0)
        val totalSlots = AtomicInteger(0)
        val maxQuarantinedSlots = AtomicInteger(0)
        val slotsPattern = Regex("""slots=(\d+)/(\d+)""")
        val quarantinePattern = Regex(""":Q-[ABC]\(""")
        val diagSink = LogSink { level, tag, message, _ ->
            if (tag == "DNS-DIAG" || tag == "DNS-SLOTS" ||
                (tag == "DnsTunnelTransport" && (level == LogLevel.WARN || level == LogLevel.INFO))
            ) {
                if (tag == "DNS-DIAG") {
                    slotsPattern.find(message)?.let { m ->
                        val healthy = m.groupValues[1].toInt()
                        val total = m.groupValues[2].toInt()
                        totalSlots.set(total)
                        lastHealthySlots.set(healthy)
                        minHealthySlots.updateAndGet { cur -> minOf(cur, healthy) }
                    }
                } else if (tag == "DNS-SLOTS") {
                    val qCount = quarantinePattern.findAll(message).count()
                    maxQuarantinedSlots.updateAndGet { cur -> maxOf(cur, qCount) }
                }
                println("SIM-LOG [$tag] $message")
            }
        }
        WhiteLogger.addSink(diagSink)

        val network = EmulatedDnsNetwork(networkConfig, resolvers, adapter, seed = 2026)
        val clientTun = FakeClientTun()
        val clientScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

        try {
            val clientConfig = WhiteRtcConfig(
                serverHost = "127.0.0.1",
                sharedSecret = secret,
                providerType = WhiteRtcConfig.PROVIDER_DNS_TUNNEL,
                connectionMode = WhiteRtcConfig.MODE_DNS,
                parallelChannels = 24,
                mtu = 1120,
                dnsDomain = domainStr,
                dnsResolvers = resolvers.map { "${it.ip}:53" },
                dnsAutoScan = true
            )
            val client = WhiteRtcClient.create(
                config = clientConfig,
                tunDevice = clientTun,
                socketFactory = network,
                externalScope = clientScope
            )
            val startRes = client.start()
            assertTrue(startRes.isSuccess, "Client start failed: ${startRes.exceptionOrNull()}")

            withTimeout(5000L) {
                while (client.status.value !is TunnelStatus.Connected) {
                    delay(20)
                }
            }
            delay(100)

            // Prime session binding until server receives first decrypted packet
            try {
                withTimeout(5000L) {
                    var attempts = 0
                    while (serverTun.pollInboundPacket() == null) {
                        if (attempts % 10 == 0) {
                            clientTun.injectFromOs(buildIpv4UdpPacket(0x0A080002, 0x01010101, seq = 0, payloadSize = 64))
                        }
                        attempts++
                        delay(20)
                    }
                }
            } catch (t: Throwable) {
                val srvMux = sessionManager.getSession(0x0A080002)?.dnsStream?.diagSnapshot()
                println("SIM-PRIME-FAIL: srvMux=$srvMux net=${network.summary()}")
                throw t
            }

            // Phase 1: Download (15s, matching real Speedtest DL duration) with TCP-like application window + ACKs
            val dlStats = runTransferPhase(
                label = "DOWNLOAD",
                durationMs = 15_000L,
                packetPayloadSize = 980,
                appWindowBytes = networkConfig.appWindowBytes,
                sendSide = { seq, size ->
                    serverTun.injectOutboundPacket(buildIpv4UdpPacket(0x01010101, 0x0A080002, seq, size))
                },
                pollReceivedData = { clientTun.pollWrittenToOs() },
                sendAckSide = { seq ->
                    clientTun.injectFromOs(buildIpv4UdpPacket(0x0A080002, 0x01010101, seq, payloadSize = 32))
                },
                pollAckSide = { serverTun.pollInboundPacket() }
            )

            // Drain remaining in-flight DL packets from server before Upload starts (mirrors Speedtest HTTP socket teardown)
            val drainDeadline = System.nanoTime() + 2_500_000_000L
            while (System.nanoTime() < drainDeadline) {
                var drained = false
                while (clientTun.pollWrittenToOs() != null) drained = true
                while (serverTun.pollInboundPacket() != null) drained = true
                if (!drained) delay(100L) else delay(20L)
            }

            // Phase 2: Upload (6s) with TCP-like application window + ACKs
            val ulStats = runTransferPhase(
                label = "UPLOAD",
                durationMs = 6_000L,
                packetPayloadSize = 980,
                appWindowBytes = networkConfig.appWindowBytes,
                sendSide = { seq, size ->
                    clientTun.injectFromOs(buildIpv4UdpPacket(0x0A080002, 0x01010101, seq, size))
                },
                pollReceivedData = { serverTun.pollInboundPacket() },
                sendAckSide = { seq ->
                    serverTun.injectOutboundPacket(buildIpv4UdpPacket(0x01010101, 0x0A080002, seq, payloadSize = 32))
                },
                pollAckSide = { clientTun.pollWrittenToOs() }
            )

            val netSummary = network.summary()
            val srvMux = sessionManager.getSession(0x0A080002)?.dnsStream?.diagSnapshot()
            val minSlots = if (minHealthySlots.get() == Int.MAX_VALUE) 0 else minHealthySlots.get()
            println(
                "SIM-SUMMARY: DL=${"%.2f".format(dlStats.goodputMbps)} Mbps (peak2s=${"%.2f".format(dlStats.peakIntervalMbps)} Mbps, ${dlStats.deliveredBytes / 1024} KB), " +
                    "UL=${"%.2f".format(ulStats.goodputMbps)} Mbps (peak2s=${"%.2f".format(ulStats.peakIntervalMbps)} Mbps, ${ulStats.deliveredBytes / 1024} KB), " +
                    "net=(upDrop=${netSummary.upDrop}, dnDrop=${netSummary.dnDrop}, policerDrop=${netSummary.policerDrop}, " +
                    "blackoutDrop=${netSummary.blackoutDrop}, refusedErr=${netSummary.refusedErr}, tcSlip=${netSummary.tcSlip}, " +
                    "radioStalls=${netSummary.radioStalls}, maxUpQ=${netSummary.maxUpQueue})"
            )
            println(
                "SIM-HEALTH-MATCH: slotsMin=$minSlots/${totalSlots.get()}, slotsEnd=${lastHealthySlots.get()}/${totalSlots.get()}, " +
                    "peakQuarantined=${maxQuarantinedSlots.get()}, srvMux=$srvMux"
            )

            client.stop()

            assertTrue(dlStats.deliveredBytes > 0L, "Expected downlink delivery > 0")
            assertTrue(ulStats.deliveredBytes > 0L, "Expected uplink delivery > 0")
            assertTrue(
                minSlots >= 20,
                "Healthy slots collapsed to $minSlots/${totalSlots.get()} (peakQuarantined=${maxQuarantinedSlots.get()})"
            )
            assertTrue(
                dlStats.goodputMbps >= 6.80 && dlStats.peakIntervalMbps >= 7.50,
                "DL goodput avg=${"%.2f".format(dlStats.goodputMbps)} peak2s=${"%.2f".format(dlStats.peakIntervalMbps)} below threshold"
            )
            assertTrue(
                ulStats.goodputMbps >= 0.72 && ulStats.peakIntervalMbps >= 0.80,
                "UL goodput avg=${"%.2f".format(ulStats.goodputMbps)} peak2s=${"%.2f".format(ulStats.peakIntervalMbps)} below threshold"
            )
        } finally {
            WhiteLogger.removeSink(diagSink)
            WhiteLogger.isDebugEnabled = prevDebug
            network.close()
            clientScope.cancel()
            router.close()
        }
    }

    private data class PhaseResult(
        val deliveredBytes: Long,
        val goodputMbps: Double,
        val peakIntervalMbps: Double
    )

    private suspend fun runTransferPhase(
        label: String,
        durationMs: Long,
        packetPayloadSize: Int,
        appWindowBytes: Int,
        sendSide: (seq: Int, payloadSize: Int) -> Unit,
        pollReceivedData: () -> ByteArray?,
        sendAckSide: (ackSeq: Int) -> Unit,
        pollAckSide: () -> ByteArray?
    ): PhaseResult {
        val windowPkts = (appWindowBytes / packetPayloadSize).coerceAtLeast(8)
        var nextSendSeq = 1
        var ackedSeq = 0
        var highestRxSeq = 0
        var deliveredBytes = 0L
        var lastIntervalBytes = 0L
        var peakIntervalMbps = 0.0
        var ackPendingCount = 0

        val startNs = System.nanoTime()
        val endNs = startNs + durationMs * 1_000_000L
        var nextReportNs = startNs + 2_000_000_000L

        while (System.nanoTime() < endNs) {
            // Drain incoming data on receiver side and generate delayed TCP-style ACK every 2 packets
            while (true) {
                val pkt = pollReceivedData() ?: break
                val seq = extractSeq(pkt)
                if (pkt.size > 28 + 32) {
                    deliveredBytes += pkt.size
                    if (seq > highestRxSeq) highestRxSeq = seq
                    ackPendingCount++
                    if (ackPendingCount >= 2) {
                        sendAckSide(highestRxSeq)
                        ackPendingCount = 0
                    }
                }
            }
            if (ackPendingCount > 0) {
                sendAckSide(highestRxSeq)
                ackPendingCount = 0
            }

            // Drain ACKs on sender side to advance app TCP window
            while (true) {
                val ackPkt = pollAckSide() ?: break
                val ack = extractSeq(ackPkt)
                if (ack > ackedSeq) ackedSeq = ack
            }

            // Fill app window up to windowPkts (plus bounded burst per tick)
            var sentThisTick = 0
            while (nextSendSeq - ackedSeq <= windowPkts && sentThisTick < 24) {
                sendSide(nextSendSeq++, packetPayloadSize)
                sentThisTick++
            }

            val now = System.nanoTime()
            if (now >= nextReportNs) {
                val deltaBytes = deliveredBytes - lastIntervalBytes
                lastIntervalBytes = deliveredBytes
                val mbps = (deltaBytes * 8.0) / (2.0 * 1_000_000.0)
                if (mbps > peakIntervalMbps) peakIntervalMbps = mbps
                println("SIM-PHASE [$label] 2s goodput=${"%.2f".format(mbps)} Mbps, totalKB=${deliveredBytes / 1024}, inFlightApp=${nextSendSeq - ackedSeq - 1}")
                nextReportNs += 2_000_000_000L
            }
            delay(2)
        }

        val elapsedSec = ((System.nanoTime() - startNs).coerceAtLeast(1L)) / 1_000_000_000.0
        val avgMbps = (deliveredBytes * 8.0) / (elapsedSec * 1_000_000.0)
        println("SIM-PHASE [$label] DONE: avg=${"%.2f".format(avgMbps)} Mbps, peak2s=${"%.2f".format(peakIntervalMbps)} Mbps, totalKB=${deliveredBytes / 1024}")
        return PhaseResult(deliveredBytes, avgMbps, peakIntervalMbps)
    }

    private fun buildIpv4UdpPacket(srcIp: Int, dstIp: Int, seq: Int, payloadSize: Int): ByteArray {
        val totalLen = 28 + payloadSize
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45.toByte()
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[8] = 64
        pkt[9] = 17
        pkt[12] = ((srcIp ushr 24) and 0xFF).toByte()
        pkt[13] = ((srcIp ushr 16) and 0xFF).toByte()
        pkt[14] = ((srcIp ushr 8) and 0xFF).toByte()
        pkt[15] = (srcIp and 0xFF).toByte()
        pkt[16] = ((dstIp ushr 24) and 0xFF).toByte()
        pkt[17] = ((dstIp ushr 16) and 0xFF).toByte()
        pkt[18] = ((dstIp ushr 8) and 0xFF).toByte()
        pkt[19] = (dstIp and 0xFF).toByte()
        pkt[20] = 0x30; pkt[21] = 0x39
        pkt[22] = 0x01; pkt[23] = 0xBB.toByte()
        val udpLen = 8 + payloadSize
        pkt[24] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[25] = (udpLen and 0xFF).toByte()
        pkt[28] = ((seq ushr 24) and 0xFF).toByte()
        pkt[29] = ((seq ushr 16) and 0xFF).toByte()
        pkt[30] = ((seq ushr 8) and 0xFF).toByte()
        pkt[31] = (seq and 0xFF).toByte()
        for (i in 32 until totalLen) {
            pkt[i] = ((i + seq) and 0xFF).toByte()
        }
        return pkt
    }

    private fun extractSeq(pkt: ByteArray): Int {
        if (pkt.size < 32) return 0
        return ((pkt[28].toInt() and 0xFF) shl 24) or
            ((pkt[29].toInt() and 0xFF) shl 16) or
            ((pkt[30].toInt() and 0xFF) shl 8) or
            (pkt[31].toInt() and 0xFF)
    }

    /**
     * 47 resolver profiles empirically calibrated from live phone logs (локклиент.txt 13:29 & 13:46):
     * - OpenDNS (208.67.*) & NextDNS (45.90.*): low initial RTT (~124-135ms), trigger 2.4-2.8s burst blackouts after ~360-500 queries
     * - Explicit rate-limiters (45.11.45.11, 185.222.222.222): answer DNS REFUSED instead of dropping silently (to~0, e=17..34)
     * - Fast reliable core (64.6.*, 8.20.*, 8.26.*, 156.154.*): 125-140ms base RTT, 120-135 QPS; 8.26.56.26 also has rare burst stalls
     * - Quad9 (9.9.9.*, 149.112.*): clean initially then 18-22s quota blackholes after ~500-680 queries
     * - High-loss global anycast (8.8.*, 1.1/1.0.*, 4.2.2.*, 216.146.*) + slow queue-bloating reserves (385-936ms)
     */
    private fun realisticFieldCatalog(): List<ResolverProfile> = listOf(
        // OpenDNS (4): ~124-138ms, clean for ~340-440 queries then ~2.5s burst-drop blackouts above ~50 QPS sustained
        ResolverProfile("208.67.222.222", 128.0, 20.0, 0.03, 160.0, 110.0, 20.0, 0.004, PolicerMode.SILENT_DROP, BlackoutPolicy.SlidingBurstBlackout(2.0, 102, 360, 2.5, 1.15)),
        ResolverProfile("208.67.220.220", 126.0, 20.0, 0.03, 170.0, 105.0, 18.0, 0.005, PolicerMode.SILENT_DROP, BlackoutPolicy.SlidingBurstBlackout(2.0, 96, 340, 2.6, 1.15)),
        ResolverProfile("208.67.220.222", 132.0, 20.0, 0.03, 165.0, 115.0, 20.0, 0.004, PolicerMode.SILENT_DROP, BlackoutPolicy.SlidingBurstBlackout(2.0, 106, 400, 2.4, 1.15)),
        ResolverProfile("208.67.222.220", 135.0, 22.0, 0.03, 170.0, 110.0, 18.0, 0.005, PolicerMode.SILENT_DROP, BlackoutPolicy.SlidingBurstBlackout(2.0, 100, 380, 2.5, 1.15)),
        // NextDNS (2): ~124-128ms, escalating blackouts after ~300-350 queries
        ResolverProfile("45.90.28.0", 124.0, 22.0, 0.03, 170.0, 95.0, 16.0, 0.005, PolicerMode.SILENT_DROP, BlackoutPolicy.SlidingBurstBlackout(2.0, 92, 300, 2.7, 1.4)),
        ResolverProfile("45.90.30.0", 128.0, 22.0, 0.03, 175.0, 95.0, 16.0, 0.005, PolicerMode.SILENT_DROP, BlackoutPolicy.SlidingBurstBlackout(2.0, 96, 330, 2.8, 1.4)),
        // Explicit REFUSED rate limiters (2): answer DNS REFUSED above ~46-50 QPS (e=17..34, to~0)
        ResolverProfile("45.11.45.11", 136.0, 24.0, 0.03, 160.0, 50.0, 9.0, 0.004, PolicerMode.EXPLICIT_REFUSED, BlackoutPolicy.None),
        ResolverProfile("185.222.222.222", 135.0, 22.0, 0.03, 160.0, 46.0, 8.0, 0.003, PolicerMode.EXPLICIT_REFUSED, BlackoutPolicy.None),
        // Fast core (8)
        ResolverProfile("64.6.64.6", 128.0, 20.0, 0.03, 155.0, 135.0, 24.0, 0.003, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("64.6.65.6", 132.0, 20.0, 0.03, 155.0, 130.0, 22.0, 0.003, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("8.20.247.20", 125.0, 20.0, 0.03, 150.0, 130.0, 22.0, 0.003, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("8.26.56.26", 130.0, 20.0, 0.03, 155.0, 130.0, 22.0, 0.003, PolicerMode.SILENT_DROP, BlackoutPolicy.SlidingBurstBlackout(2.0, 108, 420, 2.4, 1.0)),
        ResolverProfile("156.154.70.1", 136.0, 22.0, 0.03, 160.0, 125.0, 20.0, 0.004, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("156.154.70.5", 138.0, 22.0, 0.03, 160.0, 125.0, 20.0, 0.004, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("156.154.71.1", 134.0, 22.0, 0.03, 160.0, 128.0, 20.0, 0.004, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("156.154.71.5", 140.0, 22.0, 0.03, 165.0, 120.0, 20.0, 0.004, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        // Quad9 quota blackhole family (6)
        ResolverProfile("9.9.9.9", 142.0, 24.0, 0.04, 180.0, 90.0, 16.0, 0.006, PolicerMode.SILENT_DROP, BlackoutPolicy.QuotaBlackhole(580, 20.0)),
        ResolverProfile("9.9.9.10", 145.0, 24.0, 0.04, 180.0, 95.0, 16.0, 0.006, PolicerMode.SILENT_DROP, BlackoutPolicy.QuotaBlackhole(640, 20.0)),
        ResolverProfile("9.9.9.11", 152.0, 26.0, 0.04, 190.0, 88.0, 14.0, 0.008, PolicerMode.SILENT_DROP, BlackoutPolicy.QuotaBlackhole(600, 22.0)),
        ResolverProfile("149.112.112.10", 148.0, 26.0, 0.04, 190.0, 85.0, 14.0, 0.010, PolicerMode.SILENT_DROP, BlackoutPolicy.QuotaBlackhole(540, 20.0)),
        ResolverProfile("149.112.112.11", 162.0, 28.0, 0.04, 200.0, 80.0, 14.0, 0.012, PolicerMode.SILENT_DROP, BlackoutPolicy.QuotaBlackhole(500, 22.0)),
        ResolverProfile("149.112.112.112", 154.0, 25.0, 0.04, 185.0, 95.0, 16.0, 0.006, PolicerMode.SILENT_DROP, BlackoutPolicy.QuotaBlackhole(680, 18.0)),
        // Flaky / burst-policed global anycast (11)
        ResolverProfile("8.8.8.8", 145.0, 30.0, 0.05, 200.0, 28.0, 6.0, 0.140, PolicerMode.SILENT_DROP, BlackoutPolicy.SlidingBurstBlackout(1.5, 45, 90, 2.8, 1.1)),
        ResolverProfile("8.8.4.4", 146.0, 30.0, 0.05, 200.0, 26.0, 6.0, 0.150, PolicerMode.SILENT_DROP, BlackoutPolicy.SlidingBurstBlackout(1.5, 42, 85, 2.8, 1.1)),
        ResolverProfile("1.1.1.1", 150.0, 32.0, 0.05, 210.0, 32.0, 7.0, 0.180, PolicerMode.SILENT_DROP, BlackoutPolicy.SlidingBurstBlackout(1.5, 50, 100, 2.5, 1.1)),
        ResolverProfile("1.0.0.1", 156.0, 32.0, 0.05, 210.0, 34.0, 7.0, 0.100, PolicerMode.TC_SLIP, BlackoutPolicy.None),
        ResolverProfile("4.2.2.1", 155.0, 35.0, 0.07, 230.0, 22.0, 5.0, 0.380, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("4.2.2.2", 152.0, 35.0, 0.07, 230.0, 22.0, 5.0, 0.320, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("4.2.2.3", 158.0, 35.0, 0.07, 230.0, 20.0, 5.0, 0.360, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("4.2.2.4", 154.0, 35.0, 0.07, 230.0, 22.0, 5.0, 0.340, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("216.146.35.35", 148.0, 38.0, 0.08, 240.0, 15.0, 4.0, 0.650, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("216.146.36.36", 150.0, 38.0, 0.08, 240.0, 15.0, 4.0, 0.680, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("74.82.42.42", 158.0, 28.0, 0.05, 200.0, 42.0, 9.0, 0.110, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        // Medium tier / CleanBrowsing / AdGuard / ControlD / Yandex (9)
        ResolverProfile("185.228.168.9", 172.0, 32.0, 0.05, 210.0, 35.0, 7.0, 0.070, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("185.228.168.168", 175.0, 32.0, 0.05, 210.0, 45.0, 8.0, 0.040, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("94.140.14.14", 168.0, 28.0, 0.04, 190.0, 55.0, 10.0, 0.030, PolicerMode.EXPLICIT_REFUSED, BlackoutPolicy.None),
        ResolverProfile("94.140.15.15", 170.0, 28.0, 0.04, 190.0, 55.0, 10.0, 0.030, PolicerMode.EXPLICIT_REFUSED, BlackoutPolicy.None),
        ResolverProfile("76.76.2.0", 164.0, 28.0, 0.04, 190.0, 50.0, 10.0, 0.025, PolicerMode.SILENT_DROP, BlackoutPolicy.SlidingBurstBlackout(2.0, 95, 220, 3.0, 1.2)),
        ResolverProfile("77.88.8.88", 188.0, 30.0, 0.04, 200.0, 45.0, 8.0, 0.030, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("77.88.8.8", 195.0, 32.0, 0.05, 210.0, 38.0, 8.0, 0.050, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("77.88.8.2", 202.0, 32.0, 0.05, 210.0, 35.0, 8.0, 0.060, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        ResolverProfile("77.88.8.1", 215.0, 35.0, 0.05, 220.0, 28.0, 6.0, 0.180, PolicerMode.SILENT_DROP, BlackoutPolicy.None),
        // Slow high-RTT reserves (5)
        ResolverProfile("205.171.2.65", 385.0, 45.0, 0.05, 260.0, 80.0, 18.0, 0.003, PolicerMode.QUEUE_BLOAT, BlackoutPolicy.None),
        ResolverProfile("205.171.3.65", 415.0, 45.0, 0.05, 260.0, 75.0, 18.0, 0.003, PolicerMode.QUEUE_BLOAT, BlackoutPolicy.None),
        ResolverProfile("101.102.103.104", 560.0, 65.0, 0.06, 300.0, 65.0, 15.0, 0.008, PolicerMode.QUEUE_BLOAT, BlackoutPolicy.None),
        ResolverProfile("101.101.101.101", 715.0, 75.0, 0.06, 320.0, 60.0, 14.0, 0.008, PolicerMode.QUEUE_BLOAT, BlackoutPolicy.None),
        ResolverProfile("134.195.4.2", 936.0, 85.0, 0.08, 350.0, 55.0, 12.0, 0.010, PolicerMode.QUEUE_BLOAT, BlackoutPolicy.None)
    )

    private data class SimNetSummary(
        val upDrop: Long,
        val dnDrop: Long,
        val policerDrop: Long,
        val blackoutDrop: Long,
        val refusedErr: Long,
        val tcSlip: Long,
        val radioStalls: Long,
        val maxUpQueue: Int
    )

    @JvmInline
    private value class DispatchOutcome(val raw: Long) {
        val isSilentDrop: Boolean get() = raw == RAW_SILENT_DROP
        val isBlackoutDrop: Boolean get() = raw == RAW_BLACKOUT_DROP
        val isTcSlip: Boolean get() = raw == RAW_TC_SLIP
        val isExplicitRefused: Boolean get() = raw == RAW_EXPLICIT_REFUSED
        val transitNs: Long get() = raw

        companion object {
            private const val RAW_SILENT_DROP = -1L
            private const val RAW_BLACKOUT_DROP = -2L
            private const val RAW_TC_SLIP = -3L
            private const val RAW_EXPLICIT_REFUSED = -4L

            val SilentDrop = DispatchOutcome(RAW_SILENT_DROP)
            val BlackoutDrop = DispatchOutcome(RAW_BLACKOUT_DROP)
            val TcSlip = DispatchOutcome(RAW_TC_SLIP)
            val ExplicitRefused = DispatchOutcome(RAW_EXPLICIT_REFUSED)
            fun deliver(transitNs: Long): DispatchOutcome = DispatchOutcome(transitNs)
        }
    }

    private class EmulatedDnsNetwork(
        private val config: AccessLinkConfig,
        profiles: List<ResolverProfile>,
        private val adapter: DnsDataplaneAdapter,
        seed: Int
    ) : UdpSocketFactory, AutoCloseable {

        private sealed class ScheduledEvent(val atNs: Long, val seq: Long) : Comparable<ScheduledEvent> {
            override fun compareTo(other: ScheduledEvent): Int {
                val c = atNs.compareTo(other.atNs)
                return if (c != 0) c else seq.compareTo(other.seq)
            }

            class ToServer(
                atNs: Long,
                seq: Long,
                val channel: EmulatedUdpSocketChannel,
                val resolver: ResolverState,
                val queryBytes: ByteArray,
                val sentAtNs: Long,
                val upQueueNs: Long,
                val resolverNs: Long,
                val serverQueueNs: Long
            ) : ScheduledEvent(atNs, seq)

            class ToClient(
                atNs: Long,
                seq: Long,
                val channel: EmulatedUdpSocketChannel,
                val replyBytes: ByteArray,
                val sentAtNs: Long,
                val upQueueNs: Long,
                val resolverNs: Long,
                val serverQueueNs: Long,
                val dnQueueNs: Long
            ) : ScheduledEvent(atNs, seq)
        }

        private class ResolverState(val profile: ResolverProfile) {
            var tokens: Double = profile.bucketCap
            var lastTokenSec: Double = -1.0
            var resolverQueueNextFreeNs: Long = 0L
            var blackoutUntilSec: Double = 0.0
            var blackoutCount: Int = 0
            var queriesSinceArmingReset: Int = 0
            var acceptedBeforeBan: Int = 0
            val recentArrivalSecs = ArrayDeque<Double>()

            @Synchronized
            fun scheduleOrDrop(arrivalNs: Long, rng: Random): DispatchOutcome {
                val nowSec = arrivalNs / 1_000_000_000.0
                if (nowSec < blackoutUntilSec) {
                    return DispatchOutcome.BlackoutDrop
                }

                if (lastTokenSec < 0.0) {
                    lastTokenSec = nowSec
                } else {
                    val dt = (nowSec - lastTokenSec).coerceAtLeast(0.0)
                    lastTokenSec = nowSec
                    tokens = (tokens + dt * profile.qpsCap).coerceAtMost(profile.bucketCap)
                }

                when (val policy = profile.blackoutPolicy) {
                    BlackoutPolicy.None -> Unit
                    is BlackoutPolicy.SlidingBurstBlackout -> {
                        val cutoffSec = nowSec - policy.windowSec
                        while (recentArrivalSecs.isNotEmpty() && recentArrivalSecs.first() < cutoffSec) {
                            recentArrivalSecs.removeFirst()
                        }
                        recentArrivalSecs.addLast(nowSec)
                        queriesSinceArmingReset++
                        if (queriesSinceArmingReset >= policy.minQueriesBeforeArming &&
                            recentArrivalSecs.size >= policy.maxPktsInWindow
                        ) {
                            val duration = policy.blackoutDurationSec *
                                policy.repeatEscalationFactor.pow(blackoutCount.coerceAtMost(3).toDouble())
                            blackoutUntilSec = nowSec + duration
                            blackoutCount++
                            queriesSinceArmingReset = 0
                            recentArrivalSecs.clear()
                            return DispatchOutcome.BlackoutDrop
                        }
                    }
                    is BlackoutPolicy.QuotaBlackhole -> {
                        if (acceptedBeforeBan >= policy.maxSuccessBeforeBan) {
                            blackoutUntilSec = nowSec + policy.banDurationSec
                            acceptedBeforeBan = 0
                            return DispatchOutcome.BlackoutDrop
                        }
                    }
                }

                if (rng.nextDouble() < profile.randomLossProb) {
                    return DispatchOutcome.SilentDrop
                }

                var extraQueueNs = 0L
                if (tokens >= 1.0) {
                    tokens -= 1.0
                } else {
                    when (profile.mode) {
                        PolicerMode.SILENT_DROP -> return DispatchOutcome.SilentDrop
                        PolicerMode.EXPLICIT_REFUSED -> return DispatchOutcome.ExplicitRefused
                        PolicerMode.TC_SLIP -> return DispatchOutcome.TcSlip
                        PolicerMode.QUEUE_BLOAT -> {
                            val serviceNs = (1_000_000_000.0 / profile.qpsCap).toLong()
                            val start = maxOf(arrivalNs, resolverQueueNextFreeNs)
                            val backlog = start - arrivalNs
                            if (backlog > 900_000_000L) return DispatchOutcome.SilentDrop
                            resolverQueueNextFreeNs = start + serviceNs
                            extraQueueNs = backlog + serviceNs
                        }
                    }
                }

                acceptedBeforeBan++
                val gauss = kotlin.math.sqrt(-2.0 * ln(rng.nextDouble().coerceAtLeast(1e-9))) *
                    kotlin.math.cos(2.0 * kotlin.math.PI * rng.nextDouble())
                val tailMs = if (rng.nextDouble() < profile.tailProb) {
                    profile.tailExtraMs * (0.4 + 0.6 * rng.nextDouble())
                } else 0.0
                val halfRttMs = (0.5 * (profile.baseRttMs + gauss * (profile.jitterMs * 0.45) + tailMs))
                    .coerceIn(10.0, 1_200.0)
                return DispatchOutcome.deliver((halfRttMs * 1_000_000.0).toLong() + extraQueueNs)
            }
        }

        private val resolverMap = profiles.associate { it.ip to ResolverState(it) }
        private val unknownResolver = ResolverState(
            ResolverProfile("0.0.0.0", 20.0, 2.0, 0.0, 0.0, 1.0, 1.0, 1.0, PolicerMode.SILENT_DROP, BlackoutPolicy.None)
        )
        private val rng = Random(seed)
        private val eventSeq = AtomicLong(0L)
        private val events = PriorityBlockingQueue<ScheduledEvent>()
        private val closed = AtomicBoolean(false)

        private val linkLock = Any()
        private var uplinkNextFreeNs = 0L
        private var nextRadioStallAtNs = 0L
        private var downlinkNextFreeNs = 0L
        private var serverNextFreeNs = 0L

        private val droppedAccessUp = AtomicLong(0L)
        private val droppedAccessDn = AtomicLong(0L)
        private val droppedPolicer = AtomicLong(0L)
        private val droppedBlackout = AtomicLong(0L)
        private val returnedRefused = AtomicLong(0L)
        private val tcSlips = AtomicLong(0L)
        private val radioStalls = AtomicLong(0L)
        private val maxUpQueueDepth = AtomicInteger(0)
        private val statSamples = AtomicLong(0L)
        private val statUpQNs = AtomicLong(0L)
        private val statResNs = AtomicLong(0L)
        private val statSrvQNs = AtomicLong(0L)
        private val statDnQNs = AtomicLong(0L)
        private val statTotNs = AtomicLong(0L)
        private val lastBreakdownAtNs = AtomicLong(System.nanoTime())

        private val signalLock = ReentrantLock()
        private val signalCond = signalLock.newCondition()

        private val workerThread = Thread({ runEventLoop() }, "dns-net-emulator").apply {
            isDaemon = true
            start()
        }

        private fun runEventLoop() {
            while (!closed.get()) {
                val head = events.peek()
                if (head == null) {
                    LockSupport.parkNanos(2_000_000L)
                    continue
                }
                val waitNs = head.atNs - System.nanoTime()
                if (waitNs > 250_000L) {
                    LockSupport.parkNanos(waitNs.coerceAtMost(2_000_000L))
                    continue
                }
                val ev = events.poll() ?: continue
                when (ev) {
                    is ScheduledEvent.ToServer -> handleServerDelivery(ev)
                    is ScheduledEvent.ToClient -> {
                        if (ev.channel.isOpen) {
                            ev.channel.enqueueInbound(ev.replyBytes)
                            signalLock.withLock { signalCond.signalAll() }
                            if (ev.sentAtNs > 0L) {
                                val now = System.nanoTime()
                                statSamples.incrementAndGet()
                                statUpQNs.addAndGet(ev.upQueueNs)
                                statResNs.addAndGet(ev.resolverNs)
                                statSrvQNs.addAndGet(ev.serverQueueNs)
                                statDnQNs.addAndGet(ev.dnQueueNs)
                                statTotNs.addAndGet(now - ev.sentAtNs)
                                val prev = lastBreakdownAtNs.get()
                                if (now - prev >= 2_000_000_000L && lastBreakdownAtNs.compareAndSet(prev, now)) {
                                    val cnt = statSamples.getAndSet(0L).coerceAtLeast(1L)
                                    val u = statUpQNs.getAndSet(0L) / cnt / 1_000_000.0
                                    val r = statResNs.getAndSet(0L) / cnt / 1_000_000.0
                                    val s = statSrvQNs.getAndSet(0L) / cnt / 1_000_000.0
                                    val d = statDnQNs.getAndSet(0L) / cnt / 1_000_000.0
                                    val tot = statTotNs.getAndSet(0L) / cnt / 1_000_000.0
                                    println(
                                        "SIM-LATENCY-BREAKDOWN: n=$cnt tot=${"%.1f".format(tot)}ms " +
                                            "(upQ=${"%.1f".format(u)}ms, res+rtt=${"%.1f".format(r)}ms, " +
                                            "srvQ=${"%.1f".format(s)}ms, dnQ=${"%.1f".format(d)}ms)"
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        private fun handleServerDelivery(ev: ScheduledEvent.ToServer) {
            val nowNs = System.nanoTime()
            val srvFinishNs: Long
            synchronized(linkLock) {
                val sStart = maxOf(nowNs, serverNextFreeNs)
                srvFinishNs = sStart + config.serverServiceNsPerReq
                serverNextFreeNs = srvFinishNs
            }
            val serverQNs = srvFinishNs - nowNs
            val reply = adapter.processDnsQuery(ev.queryBytes, ev.queryBytes.size) ?: return
            val arrivalAtClientNs: Long
            val dnQueueNs: Long
            val halfBackNs: Long
            synchronized(linkLock) {
                val dnStart = maxOf(srvFinishNs, downlinkNextFreeNs)
                val approxAvgService = (600.0 * 8_000_000_000.0 / config.downlinkBps)
                val qDepth = ((dnStart - srvFinishNs) / approxAvgService.coerceAtLeast(1.0)).toInt()
                if (qDepth > config.downlinkQueueMaxPkts) {
                    droppedAccessDn.incrementAndGet()
                    return
                }
                val byteSvcNs = (reply.size.toDouble() * 8_000_000_000.0) / config.downlinkBps
                val ppsSvcNs = 1_000_000_000.0 / config.downlinkMaxPps
                val dnFinish = dnStart + maxOf(byteSvcNs, ppsSvcNs).toLong()
                downlinkNextFreeNs = dnFinish
                dnQueueNs = dnFinish - srvFinishNs

                val profile = ev.resolver.profile
                val gauss = synchronized(rng) {
                    kotlin.math.sqrt(-2.0 * ln(rng.nextDouble().coerceAtLeast(1e-9))) *
                        kotlin.math.cos(2.0 * kotlin.math.PI * rng.nextDouble())
                }
                val halfBackMs = (0.5 * (profile.baseRttMs + gauss * (profile.jitterMs * 0.45))).coerceIn(10.0, 900.0)
                halfBackNs = (halfBackMs * 1_000_000.0).toLong()
                arrivalAtClientNs = dnFinish + halfBackNs
            }
            events.offer(
                ScheduledEvent.ToClient(
                    atNs = arrivalAtClientNs,
                    seq = eventSeq.incrementAndGet(),
                    channel = ev.channel,
                    replyBytes = reply,
                    sentAtNs = ev.sentAtNs,
                    upQueueNs = ev.upQueueNs,
                    resolverNs = ev.resolverNs + halfBackNs,
                    serverQueueNs = serverQNs,
                    dnQueueNs = dnQueueNs
                )
            )
        }

        internal fun onClientSend(channel: EmulatedUdpSocketChannel, resolver: ResolverState, rawQuery: ByteArray) {
            if (closed.get()) return
            if (resolver === unknownResolver) {
                val failPacket = buildErrorResponse(rawQuery, DnsResponseCode.SERVFAIL) ?: return
                events.offer(
                    ScheduledEvent.ToClient(
                        atNs = System.nanoTime() + 10_000_000L,
                        seq = eventSeq.incrementAndGet(),
                        channel = channel,
                        replyBytes = failPacket,
                        sentAtNs = 0L,
                        upQueueNs = 0L,
                        resolverNs = 0L,
                        serverQueueNs = 0L,
                        dnQueueNs = 0L
                    )
                )
                return
            }
            val nowNs = System.nanoTime()
            val stallOffsetNs = if (config.radioStall.jitterMs > 0L) {
                synchronized(rng) {
                    (config.radioStall.intervalMs + rng.nextLong(-config.radioStall.jitterMs, config.radioStall.jitterMs + 1L))
                        .coerceAtLeast(250L) * 1_000_000L
                }
            } else {
                config.radioStall.intervalMs * 1_000_000L
            }
            val uplinkFinishNs: Long
            synchronized(linkLock) {
                if (nextRadioStallAtNs == 0L && config.radioStall.durationMs > 0L) {
                    nextRadioStallAtNs = nowNs + stallOffsetNs
                }
                var upStart = maxOf(nowNs, uplinkNextFreeNs)
                if (config.radioStall.durationMs > 0L && nowNs >= nextRadioStallAtNs) {
                    upStart += config.radioStall.durationMs * 1_000_000L
                    nextRadioStallAtNs = upStart + stallOffsetNs
                    radioStalls.incrementAndGet()
                }
                val avgServiceNs = maxOf(
                    (120.0 * 8_000_000_000.0) / config.uplinkBps,
                    1_000_000_000.0 / config.uplinkMaxPps
                )
                val qDepth = ((upStart - nowNs) / avgServiceNs).toInt()
                maxUpQueueDepth.updateAndGet { maxOf(it, qDepth) }
                if (qDepth > config.uplinkQueueMaxPkts) {
                    droppedAccessUp.incrementAndGet()
                    return
                }
                val byteSvcNs = (rawQuery.size.toDouble() * 8_000_000_000.0) / config.uplinkBps
                val ppsSvcNs = 1_000_000_000.0 / config.uplinkMaxPps
                uplinkFinishNs = upStart + maxOf(byteSvcNs, ppsSvcNs).toLong()
                uplinkNextFreeNs = uplinkFinishNs
            }

            val outcome = synchronized(rng) {
                resolver.scheduleOrDrop(uplinkFinishNs, rng)
            }
            if (outcome.isBlackoutDrop) {
                droppedBlackout.incrementAndGet()
                return
            }
            if (outcome.isSilentDrop) {
                droppedPolicer.incrementAndGet()
                return
            }
            if (outcome.isExplicitRefused) {
                returnedRefused.incrementAndGet()
                val refusedPacket = buildErrorResponse(rawQuery, DnsResponseCode.REFUSED) ?: return
                scheduleImmediateClientReply(uplinkFinishNs, channel, resolver, refusedPacket)
                return
            }
            if (outcome.isTcSlip) {
                tcSlips.incrementAndGet()
                val tcPacket = buildEmptyTcResponse(rawQuery) ?: return
                scheduleImmediateClientReply(uplinkFinishNs, channel, resolver, tcPacket)
                return
            }

            val resolverTransitNs = outcome.transitNs
            val serverArrivalNs = uplinkFinishNs + resolverTransitNs
            events.offer(
                ScheduledEvent.ToServer(
                    atNs = serverArrivalNs,
                    seq = eventSeq.incrementAndGet(),
                    channel = channel,
                    resolver = resolver,
                    queryBytes = rawQuery,
                    sentAtNs = nowNs,
                    upQueueNs = uplinkFinishNs - nowNs,
                    resolverNs = resolverTransitNs,
                    serverQueueNs = 0L
                )
            )
        }

        private fun scheduleImmediateClientReply(
            uplinkFinishNs: Long,
            channel: EmulatedUdpSocketChannel,
            resolver: ResolverState,
            replyBytes: ByteArray
        ) {
            val halfMs = (0.5 * resolver.profile.baseRttMs).coerceIn(10.0, 500.0)
            events.offer(
                ScheduledEvent.ToClient(
                    atNs = uplinkFinishNs + (halfMs * 2_000_000.0).toLong(),
                    seq = eventSeq.incrementAndGet(),
                    channel = channel,
                    replyBytes = replyBytes,
                    sentAtNs = 0L,
                    upQueueNs = 0L,
                    resolverNs = 0L,
                    serverQueueNs = 0L,
                    dnQueueNs = 0L
                )
            )
        }

        private fun buildEmptyTcResponse(rawQuery: ByteArray): ByteArray? {
            val resp = buildErrorResponse(rawQuery, DnsResponseCode.NOERROR) ?: return null
            // Set TC=1 (bit 1 of byte 2)
            resp[2] = (resp[2].toInt() or 0x02).toByte()
            return resp
        }

        private fun buildErrorResponse(rawQuery: ByteArray, rcode: DnsResponseCode): ByteArray? {
            if (rawQuery.size < DnsWireCodec.DNS_HEADER_SIZE) return null
            val queryId = ((rawQuery[0].toInt() and 0xFF) shl 8) or (rawQuery[1].toInt() and 0xFF)
            val flags = ((rawQuery[2].toInt() and 0xFF) shl 8) or (rawQuery[3].toInt() and 0xFF)
            val qdEnd = findQuestionEnd(rawQuery) ?: return null
            val rawQuestion = rawQuery.copyOfRange(DnsWireCodec.DNS_HEADER_SIZE, qdEnd)
            return DnsWireCodec.buildTunnelResponse(
                queryId = queryId,
                requestFlags = flags,
                rawQuestion = rawQuestion,
                rcode = rcode
            )
        }

        private fun findQuestionEnd(pkt: ByteArray): Int? {
            var pos = DnsWireCodec.DNS_HEADER_SIZE
            while (pos < pkt.size) {
                val len = pkt[pos].toInt() and 0xFF
                pos++
                if (len == 0) break
                if ((len and 0xC0) == 0xC0) {
                    pos++
                    break
                }
                pos += len
            }
            return if (pos + 4 <= pkt.size) pos + 4 else null
        }

        fun summary(): SimNetSummary = SimNetSummary(
            upDrop = droppedAccessUp.get(),
            dnDrop = droppedAccessDn.get(),
            policerDrop = droppedPolicer.get(),
            blackoutDrop = droppedBlackout.get(),
            refusedErr = returnedRefused.get(),
            tcSlip = tcSlips.get(),
            radioStalls = radioStalls.get(),
            maxUpQueue = maxUpQueueDepth.get()
        )

        override suspend fun createConnectedChannel(
            target: SocketEndpoint,
            preConnect: ((UdpSocketChannel) -> Unit)?
        ): UdpSocketChannel {
            val resolver = resolverMap[target.host] ?: unknownResolver
            return EmulatedUdpSocketChannel(target, resolver, this).also { ch ->
                preConnect?.invoke(ch)
            }
        }

        override fun createMultiplexer(): MultipathSocketMultiplexer = object : MultipathSocketMultiplexer {
            override fun selectReadable(channels: List<UdpSocketChannel>, timeoutMs: Long): List<Int> {
                val ready = collectReady(channels)
                if (ready.isNotEmpty() || timeoutMs <= 0L) return ready
                val deadlineNs = System.nanoTime() + timeoutMs * 1_000_000L
                signalLock.withLock {
                    while (!closed.get()) {
                        val again = collectReady(channels)
                        if (again.isNotEmpty()) return again
                        val rem = deadlineNs - System.nanoTime()
                        if (rem <= 0L) return emptyList()
                        signalCond.await(rem, TimeUnit.NANOSECONDS)
                    }
                }
                return emptyList()
            }

            private fun collectReady(channels: List<UdpSocketChannel>): List<Int> {
                val list = ArrayList<Int>(4)
                for (i in channels.indices) {
                    if (channels[i].hasBufferedData) list.add(i)
                }
                return list
            }

            override fun close() {}
        }

        override fun close() {
            closed.set(true)
            signalLock.withLock { signalCond.signalAll() }
            workerThread.interrupt()
        }

        internal class EmulatedUdpSocketChannel(
            override val remoteEndpoint: SocketEndpoint,
            private val resolver: ResolverState,
            private val network: EmulatedDnsNetwork
        ) : UdpSocketChannel {
            private val open = AtomicBoolean(true)
            private val inbound = ConcurrentLinkedQueue<ByteArray>()

            override val isOpen: Boolean get() = open.get()
            override val isConnected: Boolean get() = open.get()
            override val hasBufferedData: Boolean get() = inbound.isNotEmpty()

            fun enqueueInbound(bytes: ByteArray) {
                if (open.get()) inbound.offer(bytes)
            }

            override fun send(buffer: BufferView, offset: Int, length: Int): Int {
                if (!open.get()) return -1
                val copy = ByteArray(length)
                buffer.getBytes(offset, copy, 0, length)
                network.onClientSend(this, resolver, copy)
                return length
            }

            override fun receive(buffer: BufferView): Int {
                if (!open.get()) return -1
                val pkt = inbound.poll() ?: return 0
                val copyLen = minOf(pkt.size, buffer.capacity())
                buffer.putBytes(0, pkt, 0, copyLen)
                return copyLen
            }

            override fun close() {
                open.set(false)
                inbound.clear()
            }
        }
    }

    private class FakeClientTun : ClientTunDevice {
        override val name: String = "fake-sim-tun"
        private val outgoingFromOs = ConcurrentLinkedQueue<ByteArray>()
        private val incomingToOs = ConcurrentLinkedQueue<ByteArray>()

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
