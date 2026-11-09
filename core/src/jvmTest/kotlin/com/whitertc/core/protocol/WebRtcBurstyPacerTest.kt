package com.whitertc.core.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import com.whitertc.core.reliability.TurnMuxEatScheduler

class WebRtcBurstyPacerTest {

    @Test
    fun testBurstAllowancePermits5msBurstWithoutDelay() {
        val rateBps = 20_000_000L // 20 Mbps = 2,500,000 B/s
        val pacer = WebRtcPacingController(pacingRateBps = rateBps, sendBurstIntervalMs = 5L)

        var simNowNs = 1_000_000_000L // 1.0s
        val pktSize = 1200

        // 5ms at 2.5 MB/s = 12,500 bytes allowance
        // 10 packets * 1200 = 12,000 bytes <= 12,500 bytes -> must all send with 0ns delay
        for (i in 0 until 10) {
            val delayNs = pacer.getNextSendDelayNs(pktSize, simNowNs)
            assertEquals(0L, delayNs, "Packet $i within 5ms burst allowance must have 0 delay")
            pacer.onPacketSent(pktSize, simNowNs)
        }
    }

    @Test
    fun testBurstExhaustionForcesInterBurstDrainWait() {
        val rateBps = 20_000_000L // 20 Mbps = 2.5 MB/s
        val pacer = WebRtcPacingController(pacingRateBps = rateBps, sendBurstIntervalMs = 5L)

        var simNowNs = 1_000_000_000L
        val pktSize = 1200

        // Send 10 packets = 12,000 bytes
        for (i in 0 until 10) {
            val delay = pacer.getNextSendDelayNs(pktSize, simNowNs)
            assertEquals(0L, delay)
            pacer.onPacketSent(pktSize, simNowNs)
        }

        // Packet 11 is within the 12,500 byte allowance (debt before packet 11 was 12,000)
        val delay11 = pacer.getNextSendDelayNs(pktSize, simNowNs)
        assertEquals(0L, delay11)
        pacer.onPacketSent(pktSize, simNowNs)
        // Debt now becomes 13,200 bytes (> 12,500 byte 5ms burst budget)

        // Packet 12 must wait for the debt to drain
        val delayNs = pacer.getNextSendDelayNs(pktSize, simNowNs)
        // Drain time = 13,200 / 2,500,000 = 5.28 ms = 5,280,000 ns
        assertTrue(delayNs >= 5_000_000L, "Exhausted burst must enforce >= 5ms inter-burst drain time (got ${delayNs}ns)")
        assertEquals(5_280_000L, delayNs, "Drain time must exactly match media_debt / rate")

        // Advance simulated time by drain time
        simNowNs += delayNs

        // Now debt is drained, next packet should send immediately
        val nextDelayNs = pacer.getNextSendDelayNs(pktSize, simNowNs)
        assertEquals(0L, nextDelayNs, "After drain time, next burst packet must send with 0 delay")
    }

    @Test
    fun testPacketTrainGenerates5msBurstCadence() {
        val rateBps = 20_000_000L // 20 Mbps = 2.5 MB/s
        val pacer = WebRtcPacingController(pacingRateBps = rateBps, sendBurstIntervalMs = 5L)

        var simNowNs = 1_000_000_000L
        val pktSize = 1200
        val totalPackets = 30
        val sendTimestampsNs = mutableListOf<Long>()

        for (i in 0 until totalPackets) {
            val delayNs = pacer.getNextSendDelayNs(pktSize, simNowNs)
            simNowNs += delayNs
            pacer.onPacketSent(pktSize, simNowNs)
            sendTimestampsNs.add(simNowNs)
        }

        assertEquals(30, sendTimestampsNs.size)

        // Group timestamps into bursts (packets within 1ms of each other belong to the same burst)
        val bursts = mutableListOf<MutableList<Long>>()
        var currentBurst = mutableListOf(sendTimestampsNs[0])
        for (i in 1 until sendTimestampsNs.size) {
            val gap = sendTimestampsNs[i] - sendTimestampsNs[i - 1]
            if (gap <= 1_000_000L) {
                currentBurst.add(sendTimestampsNs[i])
            } else {
                bursts.add(currentBurst)
                currentBurst = mutableListOf(sendTimestampsNs[i])
            }
        }
        bursts.add(currentBurst)

        // At 1200 bytes/pkt and 12,500 bytes/burst, each burst carries ~10-11 packets
        assertTrue(bursts.size in 3..4, "30 packets must be partitioned into 3-4 distinct bursts (got ${bursts.size})")

        // Inter-burst gaps must be >= 5ms (5,000,000 ns)
        for (b in 1 until bursts.size) {
            val interBurstGapNs = bursts[b].first() - bursts[b - 1].last()
            assertTrue(
                interBurstGapNs >= 5_000_000L,
                "Inter-burst gap between burst ${b-1} and $b must be >= 5ms, got ${interBurstGapNs}ns"
            )
        }
    }

    @Test
    fun testMaxDebtClampedTo500ms() {
        val rateBps = 8_000_000L // 8 Mbps = 1.0 MB/s
        val pacer = WebRtcPacingController(pacingRateBps = rateBps, sendBurstIntervalMs = 5L)

        val simNowNs = 1_000_000_000L
        // Send 10 MB in a blast
        val giantPacket = 1_000_000 // 1 MB
        for (i in 0 until 10) {
            pacer.onPacketSent(giantPacket, simNowNs)
        }

        // Max debt in time = 500ms -> at 1 MB/s, debt should be clamped to 500,000 bytes
        // Drain time should be capped at 500ms = 500,000,000 ns
        val delayNs = pacer.getNextSendDelayNs(1200, simNowNs)
        assertEquals(500_000_000L, delayNs, "Media debt must be clamped to 500ms (kMaxDebtInTime)")
    }

    @Test
    fun testMaxBurstSizeClampedTo63KbAtHighRates() {
        val rateBps = 400_000_000L // 400 Mbps = 50 MB/s
        val pacer = WebRtcPacingController(pacingRateBps = rateBps, sendBurstIntervalMs = 5L)

        // 5ms at 50 MB/s would be 250 KB, but kMaxBurstSize = 63,000 bytes
        // Maximum allowed burst bytes before delay is 63,000 bytes
        var simNowNs = 1_000_000_000L
        val pktSize = 1000

        // 63 packets * 1000 = 63,000 bytes
        for (i in 0 until 63) {
            val delay = pacer.getNextSendDelayNs(pktSize, simNowNs)
            assertEquals(0L, delay, "Packet $i within 63KB ceiling must have 0 delay")
            pacer.onPacketSent(pktSize, simNowNs)
        }

        // Packet 64 exceeds 63KB
        val delayNs = pacer.getNextSendDelayNs(pktSize, simNowNs)
        assertTrue(delayNs > 0L, "Exceeding 63KB burst limit must produce pacing delay even at 400 Mbps")
    }

    @Test
    fun testSchedulerIntegrationWithDirectPacer() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 8)
        scheduler.setDirectWebRtcMode(true)

        var simNowNs = 1_000_000_000L
        val pktSize = 1200

        // In Direct WebRTC mode, scheduler should now enforce 5ms burst pacing
        // Direct rate is 25 Mbps (3,125,000 B/s) per channel or aggregate
        // Over a series of packets exceeding the burst allowance (256 KB), getPacingWaitNanos must return > 0
        var sawPacingWait = false
        for (i in 0 until 400) {
            val waitNs = scheduler.getPacingWaitNanos(simNowNs, pktSize)
            if (waitNs > 0L) {
                sawPacingWait = true
                simNowNs += waitNs
            } else {
                simNowNs += 1_000L // 1 µs intra-burst line-rate arrival
            }
            scheduler.schedulePacket(com.whitertc.core.buffer.BufferView.wrap(ByteArray(pktSize)), 0, pktSize, nowNs = simNowNs)
        }

        assertTrue(sawPacingWait, "TurnMuxEatScheduler in Direct WebRTC mode must enforce burst pacing waits")
    }
}
