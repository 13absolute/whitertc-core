package com.whitertc.core.dns

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DnsStreamMuxTest {

    @Test
    fun streamPackingHandlesAsymmetricMtuAndOutOfOrderDelivery() {
        val clientSession = DnsStreamSession(sessionIndex = 0x0A080002, defaultRtoNanos = 100_000_000L)
        val serverSession = DnsStreamSession(sessionIndex = 0x0A080002, defaultRtoNanos = 100_000_000L)

        val rng = Random(2026)
        val clientFrames = List(12) { idx ->
            rng.nextBytes(80 + idx * 110) // spans from 80B up to 1290B (>1120 MTU!)
        }
        for (frame in clientFrames) {
            assertTrue(clientSession.enqueueFrame(frame))
        }

        // Slice into small 130B DNS uplink chunks (header 15B + 115B payload)
        val uplinkPackets = ArrayList<ByteArray>()
        var t = 1_000_000L
        while (true) {
            val pkt = clientSession.buildOutboundPacket(maxTotalBytes = 130, allowPoll = false, nowNanos = t)
                ?: break
            uplinkPackets.add(pkt.encodedPayload)
            t += 1_000_000L
        }
        assertTrue(uplinkPackets.size > 20)

        // Deliver in reversed/shuffled order to simulate multi-resolver multipath jitter,
        // and drop packet #3 initially to test Selective-Repeat retransmission
        val dropped = uplinkPackets[3]
        val shuffled = uplinkPackets.toMutableList().apply {
            removeAt(3)
            reverse()
        }

        val assembledAtServer = ArrayList<ByteArray>()
        for (pkt in shuffled) {
            val res = serverSession.ingestInboundPacket(pkt)
            assertNotNull(res)
            assembledAtServer.addAll(res.second)
        }
        // Only packets before gap #3 should be delivered until #3 is retransmitted
        assertTrue(assembledAtServer.size < clientFrames.size)

        // Server replies with ACK (pointing to gap) -> client detects RTO and retransmits gap
        val serverPollAck = serverSession.buildOutboundPacket(maxTotalBytes = 1000, allowPoll = true, pollNonce = 77)
        assertNotNull(serverPollAck)
        clientSession.ingestInboundPacket(serverPollAck.encodedPayload)

        // Advance time past RTO=100ms
        val rtoRetransmit = clientSession.buildOutboundPacket(
            maxTotalBytes = 130,
            allowPoll = false,
            nowNanos = 200_000_000L
        )
        assertNotNull(rtoRetransmit)
        assertEquals(DnsMuxHeader.decode(dropped)?.streamOffset, rtoRetransmit.header.streamOffset)

        val finalRes = serverSession.ingestInboundPacket(rtoRetransmit.encodedPayload)
        assertNotNull(finalRes)
        assembledAtServer.addAll(finalRes.second)

        assertEquals(clientFrames.size, assembledAtServer.size)
        for (i in clientFrames.indices) {
            assertContentEquals(clientFrames[i], assembledAtServer[i], "Frame $i mismatch")
        }
    }

    @Test
    fun downlinkPacksMultipleSmallFramesIntoSingleLargeTxtResponse() {
        val serverSession = DnsStreamSession(sessionIndex = 0x0A080002)
        val clientSession = DnsStreamSession(sessionIndex = 0x0A080002)

        val frames = List(8) { i -> ByteArray(100) { (i + it).toByte() } }
        frames.forEach { assertTrue(serverSession.enqueueFrame(it)) }

        // 8 * (2 + 100) = 816 bytes + 15B header = 831 bytes -> fits inside ONE 950B TXT response!
        val singleTxt = serverSession.buildOutboundPacket(maxTotalBytes = 950, allowPoll = false)
        assertNotNull(singleTxt)
        assertEquals(831, singleTxt.encodedPayload.size)
        assertNull(serverSession.buildOutboundPacket(maxTotalBytes = 950, allowPoll = false))

        val ingested = clientSession.ingestInboundPacket(singleTxt.encodedPayload)
        assertNotNull(ingested)
        assertEquals(frames.size, ingested.second.size)
        for (i in frames.indices) {
            assertContentEquals(frames[i], ingested.second[i])
        }
    }

    @Test
    fun sackPreventsSpuriousRetransmissionOfOutOfOrderSegments() {
        val serverSession = DnsStreamSession(sessionIndex = 0x0A080008, defaultRtoNanos = 200_000_000L)
        val clientSession = DnsStreamSession(sessionIndex = 0x0A080008, defaultRtoNanos = 200_000_000L)

        repeat(6) { idx ->
            assertTrue(serverSession.enqueueFrame(ByteArray(400) { (idx + 1).toByte() }))
        }

        val sent = ArrayList<DnsStreamSession.OutboundMuxPacket>()
        var t = 10_000_000L
        while (true) {
            val pkt = serverSession.buildOutboundPacket(maxTotalBytes = 420, allowPoll = false, nowNanos = t)
                ?: break
            sent.add(pkt)
            t += 1_000_000L
        }
        assertEquals(6, sent.size)

        // Drop packet #0, deliver packets #1..#5 out-of-order to client
        for (i in 1 until sent.size) {
            val res = clientSession.ingestInboundPacket(sent[i].encodedPayload, nowNanos = 50_000_000L + i)
            assertNotNull(res)
            assertTrue(res.second.isEmpty())
        }

        // Client builds a poll carrying SACK for segments #1..#5
        val clientPollWithSack = clientSession.buildOutboundPacket(
            maxTotalBytes = 120,
            allowPoll = true,
            pollNonce = 1,
            nowNanos = 60_000_000L
        )
        assertNotNull(clientPollWithSack)
        assertTrue(clientPollWithSack.header.hasSack)

        serverSession.ingestInboundPacket(clientPollWithSack.encodedPayload, nowNanos = 70_000_000L)
        val diagBeforeRetx = serverSession.diagSnapshot()
        assertEquals(1, diagBeforeRetx.inFlightSegments) // Only dropped segment #0 stays active inFlight!

        // Past RTO, server should ONLY retransmit segment #0, NOT segments #1..#5
        val retx1 = serverSession.buildOutboundPacket(maxTotalBytes = 420, allowPoll = false, nowNanos = 250_000_000L)
        assertNotNull(retx1)
        assertEquals(0, retx1.header.streamOffset)
        assertNull(serverSession.buildOutboundPacket(maxTotalBytes = 420, allowPoll = false, nowNanos = 251_000_000L))
    }

    @Test
    fun perSlotRackDetectsHoleOnSameSlotBeforeGlobalRto() {
        val serverSession = DnsStreamSession(sessionIndex = 0x0A080008, defaultRtoNanos = 500_000_000L)
        val clientSession = DnsStreamSession(sessionIndex = 0x0A080008, defaultRtoNanos = 500_000_000L)

        repeat(4) { idx ->
            assertTrue(serverSession.enqueueFrame(ByteArray(300) { (idx + 1).toByte() }))
        }

        val telemSlot5 = SlotTelemetry(slotId = 5, tier = SlotTelemetry.TIER_A, srttMs = 130, fastAggQps = 400)
        // Send packet #0 on slot 5 at t=10ms, packet #1 on slot 5 at t=180ms (> 4.5*RTTVAR ~ 146ms, < 500ms global RTO)
        val pkt0 = serverSession.buildOutboundPacket(320, allowPoll = false, nowNanos = 10_000_000L, rxSlotTelem = telemSlot5)!!
        val pkt1 = serverSession.buildOutboundPacket(320, allowPoll = false, nowNanos = 180_000_000L, rxSlotTelem = telemSlot5)!!
        assertEquals(0, pkt0.header.streamOffset)

        // Drop pkt0, deliver pkt1 -> client sends SACK for pkt1
        clientSession.ingestInboundPacket(pkt1.encodedPayload, nowNanos = 310_000_000L)
        val sackPoll = clientSession.buildOutboundPacket(120, allowPoll = true, pollNonce = 1, nowNanos = 311_000_000L, txSlotTelem = telemSlot5)!!

        // At t=320ms (only 310ms elapsed, well before 500ms global RTO!), Per-Slot RACK must retransmit pkt0
        val ingested = serverSession.ingestInboundPacketWithTelem(sackPoll.encodedPayload, nowNanos = 320_000_000L)!!
        val retx = serverSession.buildOutboundPacket(320, allowPoll = false, nowNanos = 321_000_000L, rxSlotTelem = ingested.slotTelemetry)
        assertNotNull(retx)
        assertEquals(0, retx.header.streamOffset)
    }
}
