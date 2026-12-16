package com.whitertc.core.reliability

import com.whitertc.core.buffer.BufferView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.protocol.*

class TurnMuxEatSchedulerTest {

    private fun createDummyIpv4Packet(srcPort: Int, dstPort: Int, payloadSize: Int, isUdp: Boolean = false): BufferView {
        val totalSize = 20 + 8 + payloadSize
        val buf = BufferView.allocate(totalSize)
        // IPv4 Header
        buf.put(0, 0x45.toByte()) // Version 4, IHL 5
        buf.put(9, (if (isUdp) 17 else 6).toByte()) // Protocol: UDP or TCP
        buf.putInt(12, 0x0A080002) // Src IP: 10.8.0.2
        buf.putInt(16, 0x08080808) // Dst IP: 8.8.8.8
        // Ports
        buf.putShort(20, srcPort.toShort())
        buf.putShort(22, dstPort.toShort())
        return buf
    }

    @Test
    fun testTurnMuxFrameCodecRoundtrip() {
        val buffer = BufferView.allocate(64)
        val timestamp = TurnMuxFrame.nowTimestamp100us()
        val pathSeq = 123456L
        val streamOrFlowId = 42
        val seqOrOffset = 987654L

        TurnMuxFrame.writeHeader(
            buffer = buffer,
            offset = 8,
            frameType = TurnMuxFrame.TYPE_STREAM_DATA,
            pathId = 3,
            timestamp100us = timestamp,
            pathSeqNum = pathSeq,
            streamOrFlowId = streamOrFlowId,
            flagsOrReserved = 0,
            seqOrOffset = seqOrOffset
        )

        val header = TurnMuxFrame.readHeader(buffer, offset = 8)
        assertEquals(TurnMuxFrame.TYPE_STREAM_DATA, header.frameType)
        assertEquals(3, header.pathId)
        assertEquals(timestamp.toInt() and 0xFFFF, header.timestamp100us)
        assertEquals(pathSeq, header.pathSeqNum)
        assertEquals(streamOrFlowId, header.streamOrFlowId)
        assertEquals(seqOrOffset, header.seqOrOffset)
    }

    @Test
    fun testTurnMuxTimestampDiffUs() {
        val t1: Short = 100
        val t2: Short = 150
        val diff = TurnMuxFrame.timestampDiffUs(t1, t2)
        assertEquals(5000, diff) // 50 ticks * 100 us = 5000 us

        // Test rollover (from 65500 to 50)
        val rolloverT1: Short = 65500.toShort()
        val rolloverT2: Short = 50.toShort()
        val rolloverDiff = TurnMuxFrame.timestampDiffUs(rolloverT1, rolloverT2)
        assertEquals((65536 - 65500 + 50) * 100, rolloverDiff)
    }

    @Test
    fun testFlowletBurstStaysOnSamePathUntilDepleted() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 4)
        val packet = createDummyIpv4Packet(srcPort = 50000, dstPort = 443, payloadSize = 1300)

        // First packet initializes the flow
        val decision1 = scheduler.schedulePacket(packet, offset = 0, pktLenBytes = 1328)
        val initialPathId = decision1.pathId
        assertFalse(decision1.isSprayed)

        // Consecutive packets for the same flow within the 9,520 B flowlet quantum
        // (7 × 1328 B, token cushion included) should stay on the same path
        for (i in 1..5) {
            val decision = scheduler.schedulePacket(packet, offset = 0, pktLenBytes = 1328)
            assertEquals(initialPathId, decision.pathId, "Packet #$i within 9520 B burst should stay on path $initialPathId")
            assertFalse(decision.isSprayed)
        }

        // Once the 9,520 B quantum + token cushion are exhausted,
        // the flow spills to the next best EAT path
        var pathSwitched = false
        for (i in 6..16) {
            val decision = scheduler.schedulePacket(packet, offset = 0, pktLenBytes = 1328)
            if (decision.pathId != initialPathId) {
                pathSwitched = true
                break
            }
        }
        assertTrue(pathSwitched, "Flow should spill from the pinned path once the 9520 B flowlet burst is depleted")
    }

    @Test
    fun testFlowletSpillsToTokenRichPathWhenPinnedPathStarves() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 4)
        val packet = createDummyIpv4Packet(srcPort = 50001, dstPort = 443, payloadSize = 1300)

        val first = scheduler.schedulePacket(packet, offset = 0, pktLenBytes = 1328)
        val pinnedPathId = first.pathId

        // Drain the pinned path's tokens below packet+cushion while all other paths stay token-rich:
        // the next burst packet must waterfall-spill away from the starving path.
        scheduler.getPathState(pinnedPathId)!!.tokensBytes = 0.0

        for (i in 1..3) {
            val decision = scheduler.schedulePacket(packet, offset = 0, pktLenBytes = 1328)
            if (decision.pathId != pinnedPathId) {
                return
            }
        }
        throw AssertionError("Flowlet must spill off a token-starved pinned path instead of punching through the policer bucket")
    }

    @Test
    fun testSmallUdpStickiness() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 4)
        val dnsPacket = createDummyIpv4Packet(srcPort = 53000, dstPort = 53, payloadSize = 60, isUdp = true)

        val firstDecision = scheduler.schedulePacket(dnsPacket, offset = 0, pktLenBytes = 88)
        val stickyPath = firstDecision.pathId

        // Multiple DNS queries from the same 5-tuple within 1 second stay sticky
        for (i in 1..5) {
            val decision = scheduler.schedulePacket(dnsPacket, offset = 0, pktLenBytes = 88)
            assertEquals(stickyPath, decision.pathId, "Small UDP query #$i should remain sticky to path $stickyPath")
            assertFalse(decision.isSprayed)
        }
    }



    @Test
    fun testPolicerTailDropDetectionAndRateBackoff() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 2)
        val path = scheduler.getPathState(0)
        assertNotNull(path)

        val initialRate = path.policerRateBps
        val initialGamma = path.safetyGamma

        // Simulate telemetry report with packet loss under flat OWD (gradient < 3000 us) -> Policer Drop!
        scheduler.onTelemetryFeedback(
            pathId = 0,
            sampleOwdUs = 51_000L,
            deliveredBps = 200_000.0,
            lostPkts = 3,
            totalPkts = 50
        )

        val updatedPath = scheduler.getPathState(0)!!
        assertTrue(updatedPath.policerRateBps < initialRate, "Policer rate should back off on tail drop")
        assertTrue(updatedPath.safetyGamma < initialGamma, "Safety margin gamma should decrease on drop")
        assertEquals(0.0, updatedPath.tokensBytes, 0.001, "Tokens should be drained immediately on policer drop")
    }

    @Test
    fun testStandingQueueBufferbloatDefense() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 2)
        val path = scheduler.getPathState(0)!!

        // Establish baseline OWD at 40 ms
        scheduler.onTelemetryFeedback(
            pathId = 0,
            sampleOwdUs = 40_000L,
            deliveredBps = 240_000.0,
            lostPkts = 0,
            totalPkts = 50
        )

        // Sudden OWD jump by 15 ms (gradient = 55_000 - 40_000 = 15_000 us > 8_000 us threshold)
        scheduler.onTelemetryFeedback(
            pathId = 0,
            sampleOwdUs = 55_000L,
            deliveredBps = 240_000.0,
            lostPkts = 0,
            totalPkts = 50
        )

        val updatedPath = scheduler.getPathState(0)!!
        assertEquals(0.85, updatedPath.safetyGamma, 0.01, "Bufferbloat should trigger Copa/BBR-drain safety gamma of 0.85")
    }

    @Test
    fun testDynamicChannelCountResize() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 4)
        assertEquals(4, scheduler.channelCount)

        scheduler.updateChannelCount(12)
        assertEquals(12, scheduler.channelCount)

        for (i in 0 until 12) {
            assertNotNull(scheduler.getPathState(i))
            assertTrue(scheduler.getPathState(i)!!.active)
        }
    }



    @Test
    fun testPolicerRateAdditiveIncreaseRecovery() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 2)
        val path0 = scheduler.getPathState(0)!!

        // Simulate a packet loss backoff: rate dropped from 247 KB/s to 150 KB/s
        path0.policerRateBps = 150_000.0

        // Clean feedback arrives: lostPkts = 0, deliveredBps = 150_000.0 (paced rate)
        scheduler.onTelemetryFeedback(
            pathId = 0,
            sampleOwdUs = 50_000L,
            deliveredBps = 150_000.0,
            lostPkts = 0,
            totalPkts = 50
        )

        // Must probe upward additively!
        assertTrue(path0.policerRateBps > 150_000.0, "policerRateBps must recover additively during clean delivery")
    }

    @Test
    fun testFiveTupleHashWithOffsetAndRemainingZero() {
        val totalSize = 64 + 20 + 8 + 1000
        val buf = BufferView.allocate(totalSize)
        val offset = 64
        val pktLen = 20 + 8 + 1000

        // Populate IPv4 header at offset 64
        buf.put(offset, 0x45.toByte())
        buf.put(offset + 9, 6.toByte()) // TCP
        buf.putInt(offset + 12, 0x0A080002) // 10.8.0.2
        buf.putInt(offset + 16, 0x5DB8D822) // Yandex
        buf.putShort(offset + 20, 50123.toShort()) // srcPort
        buf.putShort(offset + 22, 443.toShort()) // dstPort

        val hash = PerFlowSequencer.computeFiveTupleHash(buf, offset, pktLen)
        assertTrue(hash != 0, "5-tuple hash must not be 0!")

        // Different port must produce a different hash
        val buf2 = BufferView.allocate(totalSize)
        buf2.put(offset, 0x45.toByte())
        buf2.put(offset + 9, 6.toByte())
        buf2.putInt(offset + 12, 0x0A080002)
        buf2.putInt(offset + 16, 0x5DB8D822)
        buf2.putShort(offset + 20, 50124.toShort()) // different srcPort
        buf2.putShort(offset + 22, 443.toShort())

        val hash2 = PerFlowSequencer.computeFiveTupleHash(buf2, offset, pktLen)
        assertTrue(hash2 != 0)
        assertTrue(hash != hash2, "Different 5-tuples must produce different hashes ($hash vs $hash2)")
    }

    @Test
    fun testMultiStreamParallelFlowsSpreadAcrossDistinctChannels() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 4)
        val offset = 64
        val pktLen = 1328

        // Create 4 distinct TCP streams (like Yandex Speedtest parallel connections)
        val streams = (1..4).map { streamId ->
            val buf = BufferView.allocate(offset + pktLen)
            buf.put(offset, 0x45.toByte())
            buf.put(offset + 9, 6.toByte()) // TCP
            buf.putInt(offset + 12, 0x0A080002)
            buf.putInt(offset + 16, 0x5DB8D800 + streamId)
            buf.putShort(offset + 20, (50000 + streamId).toShort())
            buf.putShort(offset + 22, 443.toShort())
            buf
        }

        // Each stream schedules its first packet
        val decisions = streams.map { pkt ->
            scheduler.schedulePacket(pkt, offset, pktLen)
        }

        val assignedPaths = decisions.map { it.pathId }.toSet()
        // With 4 channels and 4 streams, they must distribute across channels
        assertEquals(4, assignedPaths.size, "4 parallel TCP streams must be assigned across all 4 channels, got: ${decisions.map { it.pathId }}")
    }

    @Test
    fun testTcpPacketsReceiveMonotonicTSeqAcrossFlowletSwitches() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 4)
        val packet = createDummyIpv4Packet(srcPort = 50000, dstPort = 443, payloadSize = 1300, isUdp = false)

        // Schedule 20 consecutive TCP packets for the same flow
        val decisions = (1..20).map {
            scheduler.schedulePacket(packet, offset = 0, pktLenBytes = 1328)
        }

        // 1. Every TCP packet must have a strictly monotonic tseq starting from 1L
        for (i in 0 until 20) {
            val expectedSeq = (i + 1).toLong()
            assertEquals(expectedSeq, decisions[i].tseq, "Packet #$i must have tseq=$expectedSeq")
        }

        // 2. Flowlet switching must still occur across channels
        val pathsUsed = decisions.map { it.pathId }.toSet()
        assertTrue(pathsUsed.size > 1, "Flowlet must switch paths across the 20 packets")
    }

    @Test
    fun testSmallUdpDnsPacketsBypassTSeq() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 4)
        val dnsPacket = createDummyIpv4Packet(srcPort = 53000, dstPort = 53, payloadSize = 60, isUdp = true)

        for (i in 1..5) {
            val decision = scheduler.schedulePacket(dnsPacket, offset = 0, pktLenBytes = 88)
            assertEquals(0L, decision.tseq, "Small UDP (DNS) packets must have tseq = 0L for zero-latency cut-through")
        }
    }

    @Test
    fun testCellularRadioWarmupRamp() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 4)
        val aggregateRate = 2_000_000.0 // 2.0 MB/s (~16 Mbps)
        val t0 = 1_000_000_000L

        // Initial burst: at t=0, warmup starts at floor
        val r0 = scheduler.currentRadioLimitBps(nowNs = t0, aggregateRateBps = aggregateRate)
        assertEquals(TurnMuxEatScheduler.RADIO_WARMUP_FLOOR_BPS, r0, 1.0)

        // After 12.5 ms (halfway through 25ms ramp): rate should be halfway between floor and aggregate
        val tMid = t0 + TurnMuxEatScheduler.RADIO_WARMUP_DURATION_NS / 2
        val rMid = scheduler.currentRadioLimitBps(nowNs = tMid, aggregateRateBps = aggregateRate)
        val expectedMid = TurnMuxEatScheduler.RADIO_WARMUP_FLOOR_BPS + (aggregateRate - TurnMuxEatScheduler.RADIO_WARMUP_FLOOR_BPS) * 0.5
        assertEquals(expectedMid, rMid, 1.0)

        // After 25 ms: rate reaches full aggregate
        val tFull = t0 + TurnMuxEatScheduler.RADIO_WARMUP_DURATION_NS
        val rFull = scheduler.currentRadioLimitBps(nowNs = tFull, aggregateRateBps = aggregateRate)
        assertEquals(aggregateRate, rFull, 1.0)

        // Idle for > 50 ms (RADIO_IDLE_RESET_NS): resets back to warmup floor
        val tIdle = tFull + TurnMuxEatScheduler.RADIO_IDLE_RESET_NS + 10_000_000L
        val rReset = scheduler.currentRadioLimitBps(nowNs = tIdle, aggregateRateBps = aggregateRate)
        assertEquals(TurnMuxEatScheduler.RADIO_WARMUP_FLOOR_BPS, rReset, 1.0)
    }

    @Test
    fun testHasAvailableTokensAndEstimateArrivalTimeUs() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 2)
        val nowNs = 1_000_000_000L

        // Initially channels have fresh token buckets
        assertTrue(scheduler.hasAvailableTokens(nowNs))

        val path0 = scheduler.getPathState(0)
        assertNotNull(path0)
        path0.tokensBytes = 5000.0
        path0.smoothedOwdUs = 20_000.0

        // If tokens cover packet, arrival time has zero token wait
        val eat1 = scheduler.estimateArrivalTimeUs(path0, pktLenBytes = 1000, nowNs = nowNs)
        val nowUs = (nowNs / 1000L).toDouble()
        assertEquals(nowUs + 20_000.0, eat1, 10.0)

        // If tokens depleted into deficit, arrival time includes token wait
        path0.tokensBytes = 0.0
        val eat2 = scheduler.estimateArrivalTimeUs(path0, pktLenBytes = 1000, nowNs = nowNs)
        assertTrue(eat2 > eat1, "Arrival time should be delayed when waiting for tokens")
    }



    @Test
    fun testSetPathActiveExplicitToggle() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 3)
        val path1 = scheduler.getPathState(1)
        assertNotNull(path1)
        assertTrue(path1.active)

        scheduler.setPathActive(1, false)
        assertFalse(path1.active)

        scheduler.setPathActive(1, true)
        assertTrue(path1.active)
    }

    @Test
    fun testSymmetricFiveTupleHash() {
        val offset = 20
        val pktLen = 40
        val fwd = BufferView.allocate(offset + pktLen)
        fwd.put(offset, 0x45.toByte())
        fwd.put(offset + 9, 6.toByte()) // TCP
        fwd.putInt(offset + 12, 0x0A080002) // 10.8.0.2
        fwd.putInt(offset + 16, 0x0A080001) // 10.8.0.1
        fwd.putShort(offset + 20, 54321.toShort())
        fwd.putShort(offset + 22, 443.toShort())

        val rev = BufferView.allocate(offset + pktLen)
        rev.put(offset, 0x45.toByte())
        rev.put(offset + 9, 6.toByte()) // TCP
        rev.putInt(offset + 12, 0x0A080001) // 10.8.0.1 (swapped)
        rev.putInt(offset + 16, 0x0A080002) // 10.8.0.2 (swapped)
        rev.putShort(offset + 20, 443.toShort()) // swapped
        rev.putShort(offset + 22, 54321.toShort())

        val hashFwd = PerFlowSequencer.computeFiveTupleHash(fwd, offset, pktLen)
        val hashRev = PerFlowSequencer.computeFiveTupleHash(rev, offset, pktLen)
        assertTrue(hashFwd != 0)
        assertEquals(hashFwd, hashRev, "5-tuple hash must be symmetric for reverse packets!")
    }

    @Test
    fun testTwoTierClusterAwareSchedulingAndAckPinning() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 24)
        val nowNs = 1_000_000_000L
        val offset = 20
        val pktLen = 1360

        val dataPkt = BufferView.allocate(offset + pktLen)
        dataPkt.put(offset, 0x45.toByte())
        dataPkt.put(offset + 9, 6.toByte()) // TCP
        dataPkt.putInt(offset + 12, 0x0A080002)
        dataPkt.putInt(offset + 16, 0x0A080001)
        dataPkt.putShort(offset + 20, 54321.toShort())
        dataPkt.putShort(offset + 22, 443.toShort())

        // 1. Initial data packet under low load should pick Cluster A (paths 0..11)
        val d1 = scheduler.schedulePacket(dataPkt, offset, pktLen, nowNs)
        assertTrue(d1.pathId in 0..11, "Initial packet should pick low-delay Cluster A (got pathId=${d1.pathId})")

        // 2. Simulate heavy queue backlog (> 45ms) on all Cluster A paths (0..11)
        for (i in 0 until 12) {
            val p = scheduler.getPathState(i)!!
            p.nextEdtNs = nowNs + 50_000_000L // 50ms backlog
            p.tokensBytes = -1000.0 // depleted
        }

        // New parallel stream (different port 54322) when Cluster A is backlogged spills to Cluster B (paths 12..23)
        val dataPkt2 = BufferView.allocate(offset + pktLen)
        dataPkt2.put(offset, 0x45.toByte())
        dataPkt2.put(offset + 9, 6.toByte()) // TCP
        dataPkt2.putInt(offset + 12, 0x0A080002)
        dataPkt2.putInt(offset + 16, 0x0A080001)
        dataPkt2.putShort(offset + 20, 54322.toShort()) // stream 2
        dataPkt2.putShort(offset + 22, 443.toShort())

        val d2 = scheduler.schedulePacket(dataPkt2, offset, pktLen, nowNs)
        assertTrue(d2.pathId in 12..23, "Parallel flow when Cluster A is backlogged should spill to Cluster B (got pathId=${d2.pathId})")

        // 3. Symmetric Reverse-Path ACK Pinning:
        // Pure TCP ACK packet in reverse direction for stream 2 (10.8.0.1:443 -> 10.8.0.2:54322)
        val ackLen = 40
        val ackPkt = BufferView.allocate(offset + ackLen)
        ackPkt.put(offset, 0x45.toByte())
        ackPkt.putShort(offset + 2, 40.toShort()) // total length = 40 (pure ACK)
        ackPkt.put(offset + 9, 6.toByte()) // TCP
        ackPkt.putInt(offset + 12, 0x0A080001)
        ackPkt.putInt(offset + 16, 0x0A080002)
        ackPkt.putShort(offset + 20, 443.toShort())
        ackPkt.putShort(offset + 22, 54322.toShort()) // matching stream 2
        ackPkt.put(offset + 32, (5 shl 4).toByte()) // data offset = 5 (20 bytes TCP header)

        // Since stream 2 was assigned to Cluster B (d2), the pure ACK must be pinned strictly to Cluster B (12..23)!
        val ackDecision = scheduler.schedulePacket(ackPkt, offset, ackLen, nowNs + 1_000_000L)
        assertTrue(
            ackDecision.pathId in 12..23,
            "Pure TCP ACK must be pinned symmetrically to Cluster B (got pathId=${ackDecision.pathId})"
        )
    }

    @Test
    fun testDynamicClusterRebalancingByOwdDivergence() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 16)

        // Case 1: Single unified pool for Balanced profile (SaluteJazz / Coturn)
        scheduler.applyProfile(TransportProfileResolver.BalancedRelayProfile)
        for (i in 0 until 16) {
            val p = scheduler.getPathState(i)!!
            p.smoothedOwdUs = 25_000.0 + (i * 500.0)
        }
        scheduler.rebalanceClusters(nowNs = 10_000_000_000L)
        for (i in 0 until 16) {
            assertEquals(TurnMuxEatScheduler.CLUSTER_A_INDEX, scheduler.getClusterForPath(i), "Balanced profile must keep all channels in unified pool")
        }

        // Case 2: Divergent latency under Constrained profile (8 paths at 60ms, 8 paths at 15ms)
        scheduler.applyProfile(TransportProfileResolver.ConstrainedRelayProfile)
        for (i in 0 until 8) {
            scheduler.getPathState(i)!!.smoothedOwdUs = 60_000.0
        }
        for (i in 8 until 16) {
            scheduler.getPathState(i)!!.smoothedOwdUs = 15_000.0
        }
        scheduler.rebalanceClusters(nowNs = 12_000_000_000L)
        for (i in 0 until 8) {
            assertEquals(TurnMuxEatScheduler.CLUSTER_B_INDEX, scheduler.getClusterForPath(i), "60ms paths must be classified as Slow Cluster B")
        }
        for (i in 8 until 16) {
            assertEquals(TurnMuxEatScheduler.CLUSTER_A_INDEX, scheduler.getClusterForPath(i), "15ms paths must be classified as Fast Cluster A")
        }
    }

    @Test
    fun testDirectWebRtcFlowAffinityAndHealthMigration() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 8)
        scheduler.setDirectWebRtcMode(true)
        scheduler.mimicCodecMode = MimicCodecMode.VP8_ONLY

        val flowA = createDummyIpv4Packet(srcPort = 51001, dstPort = 8089, payloadSize = 1080)
        val flowB = createDummyIpv4Packet(srcPort = 51002, dstPort = 8089, payloadSize = 1080)
        var nowNs = 10_000_000_000L

        val firstPathA = scheduler.schedulePacket(flowA, 0, flowA.capacity(), nowNs).pathId
        val firstPathB = scheduler.schedulePacket(flowB, 0, flowB.capacity(), nowNs + 100_000L).pathId
        assertTrue(firstPathA != firstPathB, "Parallel TCP flows should spread across distinct ports")

        // Send >100 KB of continuous TCP flow A: must stay pinned to firstPathA (zero mid-flight OoO switches)
        for (i in 1..100) {
            nowNs += 200_000L
            val decision = scheduler.schedulePacket(flowA, 0, flowA.capacity(), nowNs)
            assertEquals(firstPathA, decision.pathId, "TCP flow must remain pinned on healthy Direct path at pkt #$i")
        }

        // Degrade firstPathA with heavy packet loss (>3% EWMA) and verify migration
        repeat(5) { step ->
            scheduler.onTelemetryFeedback(
                pathId = firstPathA,
                sampleOwdUs = 50_000L,
                deliveredBps = 2_000_000.0,
                lostPkts = 10,
                totalPkts = 20,
                nowNs = nowNs + (step + 1) * 50_000_000L
            )
        }
        val migratedPathA = scheduler.schedulePacket(flowA, 0, flowA.capacity(), nowNs + 300_000_000L).pathId
        assertTrue(migratedPathA != firstPathA, "Flow should migrate off degraded port when EWMA loss exceeds threshold")
    }

    @Test
    fun testDirectWebRtcCongestionPacingBackoffAndRecovery() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 8)
        scheduler.setDirectWebRtcMode(true)
        var nowNs = 20_000_000_000L

        val initialRateBps = scheduler.directPacer.pacingRateBps
        assertTrue(initialRateBps > 500_000_000L, "Initial Direct pacer rate starts high before congestion")

        // Establish 50ms baseline OWD at 24 Mbps delivered
        scheduler.onTelemetryFeedback(
            pathId = 2,
            sampleOwdUs = 50_000L,
            deliveredBps = 3_000_000.0,
            lostPkts = 0,
            totalPkts = 100,
            nowNs = nowNs
        )

        // Test that stale 0-packet reports do NOT trigger congestion backoff on Direct mode
        scheduler.onTelemetryFeedback(
            pathId = 2,
            sampleOwdUs = 250_000L,
            deliveredBps = 0.0,
            lostPkts = 0,
            totalPkts = 0,
            nowNs = nowNs + 25_000_000L
        )
        assertEquals(initialRateBps, scheduler.directPacer.pacingRateBps, "Zero-packet stale feedback must not throttle Direct pacer")

        // Inject +80ms standing queue spike (> 60ms Direct bufferbloat threshold) with real packets
        nowNs += 50_000_000L
        scheduler.onTelemetryFeedback(
            pathId = 2,
            sampleOwdUs = 130_000L,
            deliveredBps = 3_000_000.0,
            lostPkts = 0,
            totalPkts = 100,
            nowNs = nowNs
        )

        val backedOffRateBps = scheduler.directPacer.pacingRateBps
        assertTrue(
            backedOffRateBps < 100_000_000L,
            "Direct pacer must back off near delivered bottleneck rate on +80ms queue spike (was $backedOffRateBps)"
        )

        // Clean delivery should smoothly probe upward again
        repeat(5) { step ->
            scheduler.onTelemetryFeedback(
                pathId = 2,
                sampleOwdUs = 50_000L,
                deliveredBps = 3_500_000.0,
                lostPkts = 0,
                totalPkts = 100,
                nowNs = nowNs + (step + 1) * 120_000_000L
            )
        }
        assertTrue(
            scheduler.directPacer.pacingRateBps > backedOffRateBps,
            "Clean delivery feedback must probe Direct pacing rate upward"
        )
    }
}

