package com.whitertc.core.reliability

import com.whitertc.core.buffer.BufferView
import kotlin.math.min
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Authentic integration test for [TurnMuxEatScheduler] and TURN relay policer interaction.
 *
 * Reproduces the exact real-world scenario from live LTE benchmarks:
 * - 9 parallel TURN relay channels, each governed by an independent token bucket policer (247 KB/s rate, 10.5 KB bucket).
 * - Blind TCP traffic source dumping windows into the scheduler without token introspection.
 * - Confirms that unpaced bursts cause policer tail-drops (reproducing the live VPS benchmark failure mode).
 * - Confirms that respecting pacing wait eliminates policer tail-drops completely.
 */
class TurnMuxRealWorldIntegrationTest {

    /**
     * Strict emulation of the VK TURN relay hardware policer.
     * Rate: 247 KB/s (1.976 Mbps per channel).
     * Bucket: 10.5 KB (burst allowance).
     */
    class StrictTurnRelayPolicer(
        val rateBytesPerSec: Double = 247_000.0,
        val bucketCapacityBytes: Double = 10_500.0
    ) {
        var currentTokens: Double = bucketCapacityBytes
        var lastRefillNs: Long = 0L
        var droppedPackets: Int = 0
        var forwardedPackets: Int = 0
        var droppedBytes: Long = 0L
        var forwardedBytes: Long = 0L

        fun processPacket(wireBytes: Int, nowNs: Long): Boolean {
            if (lastRefillNs == 0L) {
                lastRefillNs = nowNs
            }
            val elapsedSec = (nowNs - lastRefillNs).coerceAtLeast(0L) / 1_000_000_000.0
            lastRefillNs = nowNs
            currentTokens = min(bucketCapacityBytes, currentTokens + elapsedSec * rateBytesPerSec)

            return if (currentTokens >= wireBytes) {
                currentTokens -= wireBytes
                forwardedPackets++
                forwardedBytes += wireBytes
                true
            } else {
                droppedPackets++
                droppedBytes += wireBytes
                false
            }
        }
    }

    private fun createTcpPacket(srcPort: Int, dstPort: Int, payloadSize: Int = 1312): BufferView {
        val totalSize = 20 + 20 + payloadSize // 1352 bytes IP packet
        val buf = BufferView.allocate(totalSize)
        buf.put(0, 0x45.toByte()) // IPv4, IHL 5
        buf.put(9, 6.toByte())    // TCP
        buf.putInt(12, 0x0A080002) // Src IP: 10.8.0.2
        buf.putInt(16, 0x5DB8D822) // Dst IP: 93.184.216.34
        buf.putShort(20, srcPort.toShort())
        buf.putShort(22, dstPort.toShort())
        return buf
    }

    @Test
    fun testUnpacedBurstCausesRealPolicerTailDrops() {
        val channelCount = 9
        val scheduler = TurnMuxEatScheduler(initialChannelCount = channelCount)
        val policers = Array(channelCount) { StrictTurnRelayPolicer() }

        var simNowNs = 1_000_000_000L
        for (i in 0 until channelCount) {
            policers[i].lastRefillNs = simNowNs
        }

        // Blind TCP burst: 90 packets of 1352 bytes (~121 KB) dumped in 5 ms
        val packet = createTcpPacket(srcPort = 51234, dstPort = 443, payloadSize = 1312)
        val pktWireLen = 1352 + 48 // 1400 bytes on wire per TURN ChannelData frame

        var drops = 0
        var forwarded = 0
        val burstCount = 90

        for (i in 0 until burstCount) {
            simNowNs += 50_000L // 50 us spacing

            val decision = scheduler.schedulePacket(
                buf = packet,
                offset = 0,
                pktLenBytes = 1352,
                nowNs = simNowNs
            )

            val passed = policers[decision.pathId].processPacket(pktWireLen, simNowNs)
            if (passed) {
                forwarded++
            } else {
                drops++
            }
        }

        println("=== UNPACED BURST TEST RESULTS ===")
        println("Total sent: $burstCount packets (${burstCount * pktWireLen} bytes)")
        println("Forwarded: $forwarded packets")
        println("DROPPED by policer: $drops packets")
        for (idx in policers.indices) {
            val p = policers[idx]
            println("  Channel #$idx: fwd=${p.forwardedPackets}, drop=${p.droppedPackets}, remTokens=${p.currentTokens.toInt()}B")
        }

        assertTrue(drops > 0, "Unpaced burst must trigger real policer tail-drops! Got drops=$drops")
    }

    @Test
    fun testPacedBurstSmoothsTrafficAndEliminatesTailDrops() {
        val channelCount = 9
        val scheduler = TurnMuxEatScheduler(initialChannelCount = channelCount)
        val policers = Array(channelCount) { StrictTurnRelayPolicer() }

        var simNowNs = 1_000_000_000L
        for (i in 0 until channelCount) {
            policers[i].lastRefillNs = simNowNs
        }

        val packet = createTcpPacket(srcPort = 51234, dstPort = 443, payloadSize = 1312)
        val pktWireLen = 1352 + 48
        val burstCount = 90

        var drops = 0
        var forwarded = 0

        for (i in 0 until burstCount) {
            val waitNs = scheduler.getPacingWaitNanos(simNowNs)
            if (waitNs > 0) {
                simNowNs += waitNs
            } else {
                simNowNs += 50_000L
            }

            val decision = scheduler.schedulePacket(
                buf = packet,
                offset = 0,
                pktLenBytes = 1352,
                nowNs = simNowNs
            )

            val passed = policers[decision.pathId].processPacket(pktWireLen, simNowNs)
            if (passed) {
                forwarded++
            } else {
                drops++
            }
        }

        println("=== PACED BURST TEST RESULTS ===")
        println("Total sent: $burstCount packets")
        println("Forwarded: $forwarded packets")
        println("DROPPED by policer: $drops packets")

        assertEquals(0, drops, "Properly paced burst should experience 0 policer drops!")
        assertEquals(burstCount, forwarded, "All packets must be forwarded safely when paced!")
    }

    @Test
    fun testDynamicTelemetryFeedbackRecoversFromTailDrop() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 4)
        val path0 = scheduler.getPathState(0)!!
        val initialRate = path0.policerRateBps
        val initialGamma = path0.safetyGamma

        scheduler.onTelemetryFeedback(
            pathId = 0,
            sampleOwdUs = 45_000L,
            deliveredBps = initialRate,
            lostPkts = 5,
            totalPkts = 50
        )

        val throttledPath = scheduler.getPathState(0)!!
        assertTrue(throttledPath.policerRateBps < initialRate, "Rate must back off on policer loss")
        assertTrue(throttledPath.safetyGamma < initialGamma, "Safety gamma must decrease on policer loss")
        assertEquals(0.0, throttledPath.tokensBytes, 0.001, "Tokens must be drained on policer loss")

        val rateAfterDrop = throttledPath.policerRateBps
        scheduler.onTelemetryFeedback(
            pathId = 0,
            sampleOwdUs = 45_000L,
            deliveredBps = rateAfterDrop,
            lostPkts = 0,
            totalPkts = 50
        )

        val recoveredPath = scheduler.getPathState(0)!!
        assertTrue(recoveredPath.policerRateBps > rateAfterDrop, "Rate must probe upward additively during clean delivery")
    }

    @Test
    fun testSawtoothThroughputDynamics() {
        val channelCount = 9
        val scheduler = TurnMuxEatScheduler(initialChannelCount = channelCount)
        val policers = Array(channelCount) { StrictTurnRelayPolicer() }

        var simNowNs = 1_000_000_000L
        for (i in 0 until channelCount) {
            policers[i].lastRefillNs = simNowNs
        }

        val packet = createTcpPacket(srcPort = 51234, dstPort = 443, payloadSize = 1312)
        val pktWireLen = 1352 + 48

        // Simulate 20 time windows of 500ms each (10 seconds total)
        val windowDurationSec = 0.5
        val windowCount = 20
        var currentTcpRateMbps = 5.0
        var totalDeliveredBytes = 0L
        var totalDrops = 0

        println("\n=========================================================================================")
        println("  REAL-WORLD LTE DYNAMICS: TCP AIMD vs TURN POLICER (9 CHANNELS @ 247 KB/s)")
        println("=========================================================================================")
        println(String.format("%-8s | %-12s | %-14s | %-8s | %-20s", "Window", "Offered Rate", "Goodput", "Drops", "Status"))
        println("-----------------------------------------------------------------------------------------")

        for (w in 1..windowCount) {
            val bytesToSend = (currentTcpRateMbps * 1_000_000.0 / 8.0 * windowDurationSec).toLong()
            val packetsInWindow = (bytesToSend / 1352).toInt()
            
            // TCP dumps in 5 bursts per 500ms window (every 100ms RTT)
            val burstsInWindow = 5
            val pktsPerBurst = (packetsInWindow / burstsInWindow).coerceAtLeast(1)

            var windowDrops = 0
            var windowDelivered = 0

            for (b in 0 until burstsInWindow) {
                // Each burst arrives rapidly (simulating kernel socket buffer drain)
                for (p in 0 until pktsPerBurst) {
                    simNowNs += 40_000L // 40 us spacing between packets in burst

                    val decision = scheduler.schedulePacket(
                        buf = packet,
                        offset = 0,
                        pktLenBytes = 1352,
                                nowNs = simNowNs
                    )

                    val passed = policers[decision.pathId].processPacket(pktWireLen, simNowNs)
                    if (passed) {
                        windowDelivered++
                        totalDeliveredBytes += 1352
                    } else {
                        windowDrops++
                        totalDrops++
                    }
                }
                // RTT idle gap between bursts
                simNowNs += 100_000_000L // 100 ms RTT
            }

            val windowGoodputMbps = (windowDelivered * 1352.0 * 8.0) / (windowDurationSec * 1_000_000.0)

            val status: String
            if (windowDrops > 0) {
                status = "💥 DROP -> COLLAPSE (-50%)"
                // TCP Congestion Control: Multiplicative Decrease on packet loss
                currentTcpRateMbps = (currentTcpRateMbps * 0.5).coerceAtLeast(4.0)
            } else {
                status = "📈 CLEAN -> RAMP (+1.5M)"
                // TCP Congestion Control: Additive Increase
                currentTcpRateMbps = (currentTcpRateMbps + 1.5).coerceAtMost(16.0)
            }

            println(
                String.format(
                    "Window #%-2d | %5.2f Mbps   | %5.2f Mbps    | %5d   | %s",
                    w,
                    (packetsInWindow * 1352.0 * 8.0) / (windowDurationSec * 1_000_000.0),
                    windowGoodputMbps,
                    windowDrops,
                    status
                )
            )
        }

        val totalDurationSec = windowCount * windowDurationSec
        val averageGoodputMbps = (totalDeliveredBytes * 8.0) / (totalDurationSec * 1_000_000.0)

        println("-----------------------------------------------------------------------------------------")
        println(String.format("10-SECOND SUMMARY: Average goodput = %.2f Mbps, Total policer drops = %d", averageGoodputMbps, totalDrops))
        println("=========================================================================================\n")

        // Assert that the unpaced burst causes drops and traps the average speed around 5-7 Mbps
        assertTrue(totalDrops > 0, "Test must faithfully reproduce policer drops under speed spikes")
        assertTrue(averageGoodputMbps < 8.0, "Average goodput should be trapped below 8 Mbps due to sawtooth collapses")
    }

    @Test
    fun testTwentyMegabyteDownloadRamp() {
        val totalPayloadBytes = 20L * 1024L * 1024L // 20 MB
        val pktLenBytes = 1352
        val pktWireLen = pktLenBytes + 48
        val totalPackets = (totalPayloadBytes / pktLenBytes).toInt()
        val packet = createTcpPacket(srcPort = 51234, dstPort = 443, payloadSize = 1312)

        println("\n" + "=".repeat(85))
        println("  20 MB DOWNLOAD BENCHMARK: RAMP-UP DYNAMICS AND DROP PROFILES (9 TURN CHANNELS)")
        println("=".repeat(85))

        // --------------------------------------------------------------------
        // RUN 1: LEGACY UNPACED MODE (REPRODUCING CELLULAR RUNAWAY DROPS)
        // --------------------------------------------------------------------
        run {
            val scheduler = TurnMuxEatScheduler(initialChannelCount = 9)
            val policers = Array(9) { StrictTurnRelayPolicer() }
            var simNowNs = 1_000_000_000L
            for (p in policers) p.lastRefillNs = simNowNs

            var deliveredBytes = 0L
            var drops = 0
            var currentRateMbps = 2.0 // TCP slow-start initial rate
            val rampList = mutableListOf<String>()

            var secStartNs = simNowNs
            var secDeliveredBytes = 0L

            while (deliveredBytes < totalPayloadBytes) {
                // Packets arrive in RTT bursts (~50ms)
                val rttBurstPkts = ((currentRateMbps * 1_000_000.0 / 8.0 * 0.05) / pktLenBytes).toInt().coerceIn(1, 100)

                var burstLoss = false
                for (i in 0 until rttBurstPkts) {
                    if (deliveredBytes >= totalPayloadBytes) break
                    simNowNs += 35_000L // 35 us inter-packet interval within burst

                    val decision = scheduler.schedulePacket(packet, 0, pktLenBytes, nowNs = simNowNs)
                    val passed = policers[decision.pathId].processPacket(pktWireLen, simNowNs)

                    if (passed) {
                        deliveredBytes += pktLenBytes
                        secDeliveredBytes += pktLenBytes
                    } else {
                        drops++
                        burstLoss = true
                    }
                }
                simNowNs += 50_000_000L // 50ms pause between RTT bursts

                // TCP AIMD response to packet loss
                if (burstLoss) {
                    currentRateMbps = (currentRateMbps * 0.5).coerceAtLeast(1.5) // Halve window on loss
                } else {
                    currentRateMbps = (currentRateMbps + 1.2).coerceAtMost(18.0) // Additive increase
                }

                // Sample instantaneous throughput every simulated second
                if (simNowNs - secStartNs >= 1_000_000_000L) {
                    val secMbps = (secDeliveredBytes * 8.0) / ((simNowNs - secStartNs) / 1_000_000_000.0 * 1_000_000.0)
                    rampList.add(String.format("%.1fM", secMbps))
                    secStartNs = simNowNs
                    secDeliveredBytes = 0L
                }
            }

            val totalSec = (simNowNs - 1_000_000_000L) / 1_000_000_000.0
            val avgMbps = (totalPayloadBytes * 8.0) / (totalSec * 1_000_000.0)
            val rampStr = rampList.joinToString(" -> ")

            println("\n[LEGACY CODE - UNPACED BURSTS]")
            println("  [20MB DL Ramp] $rampStr")
            println(String.format("  Time: %.2f s | Average Speed: %.2f Mbps | Policer Drops: %d", totalSec, avgMbps, drops))
            assertTrue(drops > 0, "Unpaced mode with 20 MB burst must encounter policer drops")
        }

        // --------------------------------------------------------------------
        // RUN 2: PACED MODE (WITH getPacingWaitNanos)
        // --------------------------------------------------------------------
        run {
            val scheduler = TurnMuxEatScheduler(initialChannelCount = 9)
            val policers = Array(9) { StrictTurnRelayPolicer() }
            var simNowNs = 1_000_000_000L
            for (p in policers) p.lastRefillNs = simNowNs

            var deliveredBytes = 0L
            var drops = 0
            var currentRateMbps = 2.0
            val rampList = mutableListOf<String>()

            var secStartNs = simNowNs
            var secDeliveredBytes = 0L

            while (deliveredBytes < totalPayloadBytes) {
                val rttBurstPkts = ((currentRateMbps * 1_000_000.0 / 8.0 * 0.05) / pktLenBytes).toInt().coerceIn(1, 100)

                var burstLoss = false
                for (i in 0 until rttBurstPkts) {
                    if (deliveredBytes >= totalPayloadBytes) break

                    // Obey scheduler pacing wait horizon
                    val waitNs = scheduler.getPacingWaitNanos(simNowNs, pktWireLen)
                    if (waitNs > 0L) {
                        simNowNs += waitNs
                    } else {
                        simNowNs += 35_000L
                    }

                    val decision = scheduler.schedulePacket(packet, 0, pktLenBytes, nowNs = simNowNs)
                    val passed = policers[decision.pathId].processPacket(pktWireLen, simNowNs)

                    if (passed) {
                        deliveredBytes += pktLenBytes
                        secDeliveredBytes += pktLenBytes
                    } else {
                        drops++
                        burstLoss = true
                    }
                }
                simNowNs += 50_000_000L

                if (burstLoss) {
                    currentRateMbps = (currentRateMbps * 0.5).coerceAtLeast(1.5)
                } else {
                    currentRateMbps = (currentRateMbps + 1.2).coerceAtMost(18.0)
                }

                if (simNowNs - secStartNs >= 1_000_000_000L) {
                    val secMbps = (secDeliveredBytes * 8.0) / ((simNowNs - secStartNs) / 1_000_000_000.0 * 1_000_000.0)
                    rampList.add(String.format("%.1fM", secMbps))
                    secStartNs = simNowNs
                    secDeliveredBytes = 0L
                }
            }

            val totalSec = (simNowNs - 1_000_000_000L) / 1_000_000_000.0
            val avgMbps = (totalPayloadBytes * 8.0) / (totalSec * 1_000_000.0)
            val rampStr = rampList.joinToString(" -> ")

            println("\n[CORRECTED CODE - WITH SCHEDULER PACING]")
            println("  [20MB DL Ramp] $rampStr")
            println(String.format("  Time: %.2f s | Average Speed: %.2f Mbps | Policer Drops: %d", totalSec, avgMbps, drops))
            println("=".repeat(85) + "\n")

            assertEquals(0, drops, "Paced scheduling must eliminate policer drops entirely")
            assertTrue(avgMbps > 10.0, "Average goodput with pacing must exceed 10 Mbps")
        }
    }
}


