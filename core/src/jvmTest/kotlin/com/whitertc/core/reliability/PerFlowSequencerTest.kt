package com.whitertc.core.reliability

import com.whitertc.core.buffer.BufferView
import java.util.Collections
import java.util.PriorityQueue
import java.util.Random
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PerFlowSequencerTest {

    private fun createDummyPacket(seqPayload: Long): BufferView {
        val buf = BufferView.allocate(32)
        buf.putLong(0, seqPayload)
        return buf
    }

    @Test
    fun testSequentialInOrderDeliveryWithoutDelay() {
        val sequencer = PerFlowSequencer(passthrough = false)
        val delivered = mutableListOf<Long>()

        for (seq in 1L..10L) {
            val pkt = createDummyPacket(seq)
            sequencer.onPacketReceived(
                flowId = 1001,
                flowSeq = seq,
                packet = pkt
            ) { ready ->
                delivered.add(ready.getLong(0))
            }
        }

        assertEquals((1L..10L).toList(), delivered, "In-order packets must be delivered immediately and consecutively")
    }

    @Test
    fun testOutOfOrderPacketsAreReorderedProperly() {
        val sequencer = PerFlowSequencer(passthrough = false)
        val delivered = mutableListOf<Long>()

        // Send packet 1 -> delivered
        sequencer.onPacketReceived(1001, 1L, createDummyPacket(1L)) { delivered.add(it.getLong(0)) }
        assertEquals(listOf(1L), delivered)

        // Send packets 3, 4, 5 -> must be held in buffer waiting for packet 2
        sequencer.onPacketReceived(1001, 3L, createDummyPacket(3L)) { delivered.add(it.getLong(0)) }
        sequencer.onPacketReceived(1001, 4L, createDummyPacket(4L)) { delivered.add(it.getLong(0)) }
        sequencer.onPacketReceived(1001, 5L, createDummyPacket(5L)) { delivered.add(it.getLong(0)) }
        assertEquals(listOf(1L), delivered, "Packets 3, 4, 5 must be buffered waiting for missing packet 2")

        // Now packet 2 arrives -> must deliver 2 and flush 3, 4, 5
        sequencer.onPacketReceived(1001, 2L, createDummyPacket(2L)) { delivered.add(it.getLong(0)) }
        assertEquals(listOf(1L, 2L, 3L, 4L, 5L), delivered, "Arrival of packet 2 must release entire consecutive sequence")
    }

    @Test
    fun testMultiChannelDelaySkewFlowletSimulation() {
        // Simulates real production scenario:
        // Burst 1 (pkts 1..12) sent on Path 0 (OWD 60ms)
        // Burst 2 (pkts 13..24) sent on Path 1 (OWD 20ms)
        // Path 1 arrives 40ms earlier than Path 0!
        val sequencer = PerFlowSequencer(passthrough = false)
        val delivered = mutableListOf<Long>()

        // Packets 13..24 arrive FIRST
        for (seq in 13L..24L) {
            sequencer.onPacketReceived(1001, seq, createDummyPacket(seq)) {
                delivered.add(it.getLong(0))
            }
        }
        // Initial expected was 1L (since 13 is within window), so all 13..24 are buffered
        assertEquals(emptyList(), delivered, "Burst 2 packets arriving first must be buffered waiting for Burst 1")

        // Now Burst 1 arrives (packets 1..12)
        for (seq in 1L..12L) {
            sequencer.onPacketReceived(1001, seq, createDummyPacket(seq)) {
                delivered.add(it.getLong(0))
            }
        }

        // All 24 packets must be delivered in 100% strict monotonic order: 1..24
        assertEquals((1L..24L).toList(), delivered, "All 24 packets must be delivered in strict sequential order")
    }

    @Test
    fun testLateDuplicatesAreCountedAndDeliveredToTun() {
        val sequencer = PerFlowSequencer(passthrough = false)
        val delivered = mutableListOf<Long>()

        sequencer.onPacketReceived(1001, 1L, createDummyPacket(1L)) { delivered.add(it.getLong(0)) }
        sequencer.onPacketReceived(1001, 2L, createDummyPacket(2L)) { delivered.add(it.getLong(0)) }

        // Duplicate of packet 1 and 2 arrive again: late/stale packets are now delivered too —
        // the inner transport (TCP DSACK / QUIC packet numbers) dedups them, and dropping here
        // used to turn a merely-late delivery into synthetic loss. Counter records them.
        sequencer.onPacketReceived(1001, 1L, createDummyPacket(1L)) { delivered.add(it.getLong(0)) }
        sequencer.onPacketReceived(1001, 2L, createDummyPacket(2L)) { delivered.add(it.getLong(0)) }

        assertEquals(listOf(1L, 2L, 1L, 2L), delivered, "Late duplicates must be delivered to TUN (inner transport dedups)")
        assertEquals(2L, sequencer.totalLateDuplicates.get(), "Late duplicates must be counted for diagnostics")
    }

    @Test
    fun testHoldTimeoutEvictionOnRealPacketLoss() {
        val sequencer = PerFlowSequencer(holdTimeoutNanos = 60_000_000L, passthrough = false) // 60 ms
        val delivered = mutableListOf<Long>()
        var fakeNowNs = 1_000_000_000L

        // Packet 1 delivered
        sequencer.onPacketReceived(1001, 1L, createDummyPacket(1L), fakeNowNs) { delivered.add(it.getLong(0)) }

        // Packet 2 is LOST on the wire
        // Packet 3 arrives at T = 10ms
        fakeNowNs += 10_000_000L
        sequencer.onPacketReceived(1001, 3L, createDummyPacket(3L), fakeNowNs) { delivered.add(it.getLong(0)) }
        assertEquals(listOf(1L), delivered, "Packet 3 must be buffered waiting for missing packet 2")

        // Packet 4 arrives at T = 20ms
        fakeNowNs += 10_000_000L
        sequencer.onPacketReceived(1001, 4L, createDummyPacket(4L), fakeNowNs) { delivered.add(it.getLong(0)) }
        assertEquals(listOf(1L), delivered)

        // Time advances past 60ms hold timeout (T = 80ms, elapsed since packet 3 arrival = 70ms > 60ms)
        fakeNowNs += 60_000_000L
        // Packet 5 arrives after timeout expired
        sequencer.onPacketReceived(1001, 5L, createDummyPacket(5L), fakeNowNs) { delivered.add(it.getLong(0)) }

        // Sequencer must evict missing packet 2 and deliver 3, 4, 5
        assertEquals(listOf(1L, 3L, 4L, 5L), delivered, "Expired gap must be skipped and subsequent packets flushed")
    }

    @Test
    fun testConcurrentNettyWorkersThreadSafety() {
        val sequencer = PerFlowSequencer(holdTimeoutNanos = 1_000_000_000L, passthrough = false) // 1s to prevent premature gap timeout during JVM thread scheduling
        val delivered = Collections.synchronizedList(mutableListOf<Long>())
        val threadCount = 8
        val executor = Executors.newFixedThreadPool(threadCount)
        val latch = CountDownLatch(1)
        val doneLatch = CountDownLatch(threadCount)

        // Generate 200 packets for flow 1001 shuffled randomly across threads
        val packets = (1L..200L).shuffled()
        val chunkSize = packets.size / threadCount

        for (t in 0 until threadCount) {
            val sublist = packets.subList(t * chunkSize, (t + 1) * chunkSize)
            executor.submit {
                latch.await()
                try {
                    for (seq in sublist) {
                        sequencer.onPacketReceived(1001, seq, createDummyPacket(seq)) { ready ->
                            delivered.add(ready.getLong(0))
                        }
                    }
                } finally {
                    doneLatch.countDown()
                }
            }
        }

        latch.countDown()
        assertTrue(doneLatch.await(5, TimeUnit.SECONDS), "Concurrent packet processing must finish within 5s")
        executor.shutdown()

        // Verify that delivered packets are strictly monotonic without duplicates
        assertEquals(200, delivered.size, "All 200 packets must be delivered without loss under concurrency")
        for (i in 0 until delivered.size - 1) {
            assertTrue(delivered[i] < delivered[i + 1], "Delivered packets must be strictly ascending: got ${delivered[i]} followed by ${delivered[i + 1]}")
        }
    }

    private data class SimulatedPacketArrival(
        val seq: Long,
        val arrivalNs: Long
    ) : Comparable<SimulatedPacketArrival> {
        override fun compareTo(other: SimulatedPacketArrival): Int = this.arrivalNs.compareTo(other.arrivalNs)
    }

    @Test
    fun testTenThousandPacketsLteMultipathJitter() {
        val totalPackets = 10_000
        val rng = Random(2026L)
        val sequencer = PerFlowSequencer(passthrough = false) // Baseline sequencer with rigid 3ms timeout
        val delivered = mutableListOf<Long>()

        // 9 paths with base OWD 30ms and static channel spread (+/- 4ms)
        val baseOwdNs = LongArray(9) { p -> 30_000_000L + (p - 4) * 1_000_000L } // 26ms..34ms

        val arrivalQueue = PriorityQueue<SimulatedPacketArrival>()
        var simSendNs = 1_000_000_000L // T = 1.0 s
        val pktIntervalNs = 725_000L // packet send interval ~15 Mbps

        var currentPath = 0
        var flowletPktCount = 0

        for (seq in 1L..totalPackets.toLong()) {
            simSendNs += pktIntervalNs
            flowletPktCount++
            if (flowletPktCount >= 7) { // 7-packet flowlet quantum
                currentPath = (currentPath + 1) % 9
                flowletPktCount = 0
            }

            // Normal cellular jitter (0..3ms) plus periodic LTE HARQ stalls (4..8ms) for ~1.5% packets
            val isHarqStall = rng.nextDouble() < 0.015
            val jitterNs = if (isHarqStall) {
                (4_000_000L + rng.nextInt(4_000_000)).toLong() // 4..8ms radio delay
            } else {
                rng.nextInt(3_000_000).toLong() // 0..3ms normal jitter
            }

            val arrivalNs = simSendNs + baseOwdNs[currentPath] + jitterNs
            arrivalQueue.add(SimulatedPacketArrival(seq, arrivalNs))
        }

        // Deliver packets in strict physical chronological arrival order
        while (arrivalQueue.isNotEmpty()) {
            val arr = arrivalQueue.poll()
            sequencer.onPacketReceived(
                flowId = 1001,
                flowSeq = arr.seq,
                packet = createDummyPacket(arr.seq),
                nowNanos = arr.arrivalNs
            ) { ready ->
                delivered.add(ready.getLong(0))
            }
        }

        val gapTimeouts = sequencer.totalGapTimeoutsTriggered.get()
        val lateDuplicates = sequencer.totalLateDuplicates.get()
        val outOfOrderBuffered = sequencer.totalOutOfOrderBuffered.get()

        println("\n" + "=".repeat(75))
        println("  BENCHMARK 10,000 PACKETS: JITTER REPRODUCTION & SEQUENCER TIMEOUTS")
        println("=".repeat(75))
        println("  Total sent packets:       $totalPackets")
        println("  Delivered packets:        ${delivered.size}")
        println("  Out-of-Order buffered:    $outOfOrderBuffered (${String.format("%.1f%%", outOfOrderBuffered.toDouble() / totalPackets * 100.0)})")
        println("  Premature gap timeouts:   $gapTimeouts (${String.format("%.2f%%", gapTimeouts.toDouble() / totalPackets * 100.0)})")
        println("  Late duplicates:          $lateDuplicates (${String.format("%.2f%%", lateDuplicates.toDouble() / totalPackets * 100.0)})")
        println("=".repeat(75) + "\n")

        assertEquals(0L, gapTimeouts, "Sequencer must not trigger premature timeouts on normal cellular jitter")
        assertEquals(0L, lateDuplicates, "No late packets should degenerate into duplicate deliveries")
        assertEquals((1L..totalPackets.toLong()).toList(), delivered, "All 10,000 packets must be delivered in strict order 1..10000")
    }

    @Test
    fun testDefaultDirectPassthroughWithoutBuffering() {
        val sequencer = PerFlowSequencer() // default passthrough = true
        val delivered = mutableListOf<Long>()

        // Send packets 5, 2, 8 out-of-order -> must all be delivered immediately in received order
        sequencer.onPacketReceived(1001, 5L, createDummyPacket(5L)) { delivered.add(it.getLong(0)) }
        sequencer.onPacketReceived(1001, 2L, createDummyPacket(2L)) { delivered.add(it.getLong(0)) }
        sequencer.onPacketReceived(1001, 8L, createDummyPacket(8L)) { delivered.add(it.getLong(0)) }

        assertEquals(listOf(5L, 2L, 8L), delivered, "Default sequencer must directly pass through packets without buffering")
        assertEquals(0L, sequencer.totalOutOfOrderBuffered.get(), "No packets should be buffered in passthrough mode")
    }
}

