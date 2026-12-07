package com.whitertc.core.dns

import kotlin.math.ceil
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * Discrete-event simulator modeling 24 heterogeneous public DNS resolvers with:
 * - Token-bucket policers (burst + steady QPS cap, silent drop or TC=1 slip when empty)
 * - Queueing-bloat resolvers (queue delay rises linearly above knee QPS)
 * - Mobile LTE/Wi-Fi base RTT jitter (+/-25..55ms) + 0.5-1.5% random loss
 * - Coupled request/response DnsStreamSession (SACK + Karn RTO + txNonce)
 */
class DnsMultiResolverSimTest {

    private enum class PolicerMode { SILENT_DROP, TC_SLIP, QUEUE_BLOAT }

    private data class ResolverProfile(
        val ip: String,
        val baseRttMs: Double,
        val jitterMs: Double,
        val qpsCap: Double,
        val bucketCap: Double,
        val randomLossProb: Double,
        val mode: PolicerMode
    )

    private class SimSlot(
        val index: Int,
        val profile: ResolverProfile,
        startedAtSec: Double
    ) {
        val cc = DnsSlotRateController(index, profile.baseRttMs.toLong(), startedAtSec)
        var tier: Int = SlotTelemetry.TIER_B
        var nextAllowedSendNs: Long = (startedAtSec * 1e9).toLong() + ((index * 1_000_000_000L) / (24L * 24L))
        var tokens: Double = profile.bucketCap
        var lastTokenSec: Double = startedAtSec
        val inFlight = HashMap<Int, Pair<Long, SlotCcState>>()
        var queueDepth: Int = 0
        var totalSent = 0
        var totalOk = 0
        var totalLoss = 0

        fun refillTokens(nowSec: Double) {
            val dt = (nowSec - lastTokenSec).coerceAtLeast(0.0)
            lastTokenSec = nowSec
            tokens = (tokens + dt * profile.qpsCap).coerceAtMost(profile.bucketCap)
        }
    }

    private data class InTransitReply(
        val deliverAtNs: Long,
        val slotIdx: Int,
        val queryId: Int,
        val rcode: Int,
        val tcEmpty: Boolean,
        val payload: ByteArray?
    )

    private data class SimResult(
        val goodputMbps: Double,
        val avgQps: Double,
        val lossPct: Double,
        val retxPct: Double,
        val avgRttMs: Double,
        val drainCountEnd: Int,
        val slotSummary: String
    )

    private fun realisticProfiles(): List<ResolverProfile> = listOf(
        // 6 Tier-A clean high-capacity resolvers (DNS.WATCH, SafeDNS, Verisign, Comodo)
        ResolverProfile("64.6.64.6", 138.0, 28.0, 125.0, 16.0, 0.004, PolicerMode.SILENT_DROP),
        ResolverProfile("64.6.65.6", 142.0, 28.0, 120.0, 16.0, 0.004, PolicerMode.SILENT_DROP),
        ResolverProfile("8.20.247.20", 135.0, 25.0, 115.0, 14.0, 0.005, PolicerMode.SILENT_DROP),
        ResolverProfile("8.26.56.26", 139.0, 25.0, 110.0, 14.0, 0.005, PolicerMode.SILENT_DROP),
        ResolverProfile("156.154.70.5", 145.0, 30.0, 110.0, 14.0, 0.005, PolicerMode.SILENT_DROP),
        ResolverProfile("156.154.71.1", 144.0, 30.0, 105.0, 14.0, 0.005, PolicerMode.SILENT_DROP),
        // 10 Tier-B medium-capacity resolvers (UltraDNS, OpenDNS, Quad9, DNS.SB)
        ResolverProfile("156.154.70.1", 148.0, 30.0, 85.0, 12.0, 0.008, PolicerMode.SILENT_DROP),
        ResolverProfile("156.154.71.5", 149.0, 30.0, 80.0, 12.0, 0.008, PolicerMode.SILENT_DROP),
        ResolverProfile("208.67.222.222", 138.0, 32.0, 75.0, 10.0, 0.012, PolicerMode.SILENT_DROP),
        ResolverProfile("208.67.220.222", 142.0, 32.0, 75.0, 10.0, 0.012, PolicerMode.SILENT_DROP),
        ResolverProfile("208.67.222.220", 140.0, 30.0, 65.0, 10.0, 0.010, PolicerMode.SILENT_DROP),
        ResolverProfile("9.9.9.9", 146.0, 30.0, 65.0, 10.0, 0.010, PolicerMode.SILENT_DROP),
        ResolverProfile("9.9.9.10", 144.0, 30.0, 65.0, 10.0, 0.010, PolicerMode.SILENT_DROP),
        ResolverProfile("149.112.112.10", 148.0, 30.0, 65.0, 10.0, 0.010, PolicerMode.SILENT_DROP),
        ResolverProfile("185.222.222.222", 145.0, 32.0, 60.0, 10.0, 0.012, PolicerMode.SILENT_DROP),
        ResolverProfile("149.112.112.112", 150.0, 30.0, 55.0, 10.0, 0.012, PolicerMode.SILENT_DROP),
        // 6 Tier-C strict limiters / higher jitter
        ResolverProfile("208.67.220.220", 148.0, 35.0, 35.0, 8.0, 0.015, PolicerMode.SILENT_DROP),
        ResolverProfile("185.228.168.168", 155.0, 35.0, 32.0, 8.0, 0.020, PolicerMode.SILENT_DROP),
        ResolverProfile("185.228.168.9", 158.0, 35.0, 28.0, 8.0, 0.025, PolicerMode.SILENT_DROP),
        ResolverProfile("45.11.45.11", 152.0, 35.0, 30.0, 8.0, 0.015, PolicerMode.SILENT_DROP),
        ResolverProfile("4.2.2.2", 165.0, 40.0, 28.0, 8.0, 0.020, PolicerMode.SILENT_DROP),
        ResolverProfile("74.82.42.42", 162.0, 35.0, 22.0, 6.0, 0.025, PolicerMode.SILENT_DROP),
        // 2 problematic slots: strict TC-slip + queue-bloating CenturyLink-like resolver
        ResolverProfile("1.0.0.1", 170.0, 40.0, 20.0, 6.0, 0.030, PolicerMode.TC_SLIP),
        ResolverProfile("205.171.2.65", 150.0, 35.0, 95.0, 25.0, 0.005, PolicerMode.QUEUE_BLOAT)
    )

    private fun runSimulation(durationSec: Double = 12.0, seed: Int = 42): SimResult {
        val rng = Random(seed)
        val serverStream = DnsStreamSession(sessionIndex = 0x0A080008)
        val clientStream = DnsStreamSession(sessionIndex = 0x0A080008)

        val profiles = realisticProfiles()
        val slots = profiles.mapIndexed { idx, p -> SimSlot(idx, p, 0.0) }
        val inTransit = ArrayList<InTransitReply>(512)

        var nextQid = 1
        var nextPollNonce = 1
        var pipelinePolls = 48
        var deliveredBytes = 0L
        var rttSumMs = 0.0
        var rttCount = 0L

        val stepNs = 2_000_000L // 2ms virtual time step
        val totalSteps = (durationSec * 1_000_000_000.0 / stepNs).toInt()
        val serverFrame = ByteArray(1100) { (it and 0xFF).toByte() }
        val clientAckFrame = ByteArray(64) { 0x55 }

        for (step in 0 until totalSteps) {
            val nowNs = step * stepNs
            val nowSec = nowNs / 1e9

            // Keep server stream saturated (bulk download) + periodic small client TCP ACKs
            while (serverStream.pendingSendBytes() < 120_000) {
                if (!serverStream.enqueueFrame(serverFrame)) break
            }
            if (step % 15 == 0 && clientStream.pendingSendBytes() < 8_000) {
                clientStream.enqueueFrame(clientAckFrame)
            }

            // Mobile LTE/Wi-Fi periodic macro-jitter wave (+45ms for 1.5s at t=5s..6.5s)
            val mobileWaveMs = if (nowSec in 5.0..6.5) 45.0 else 0.0

            // 1. Deliver arriving DNS replies
            val iter = inTransit.iterator()
            while (iter.hasNext()) {
                val rep = iter.next()
                if (rep.deliverAtNs <= nowNs) {
                    iter.remove()
                    val slot = slots[rep.slotIdx]
                    if (slot.profile.mode == PolicerMode.QUEUE_BLOAT && slot.queueDepth > 0) {
                        slot.queueDepth--
                    }
                    val tracked = slot.inFlight.remove(rep.queryId) ?: continue
                    val rttSec = ((nowNs - tracked.first) / 1e9).coerceAtLeast(0.005)
                    slot.cc.onResponse(nowSec, rttSec, rep.rcode, rep.tcEmpty, DnsResponseParseResult.NO_EDE, tracked.second)
                    if (!rep.tcEmpty && rep.rcode == DnsResponseCode.NOERROR.wireCode) {
                        slot.totalOk++
                        rttSumMs += rttSec * 1000.0
                        rttCount++
                        if (rep.payload != null) {
                            val ingested = clientStream.ingestInboundPacket(rep.payload, nowNanos = nowNs)
                            if (ingested != null) {
                                val (hdr, frames) = ingested
                                for (f in frames) deliveredBytes += f.size
                                if (hdr.hasMoreData) {
                                    val cap = slots.sumOf {
                                        if (it.cc.state != SlotCcState.QUARANTINE) it.cc.maxInflight() else 0
                                    }.coerceIn(24, 320)
                                    if (pipelinePolls < cap) pipelinePolls = cap
                                } else {
                                    pipelinePolls = 0
                                }
                            }
                        }
                    } else {
                        slot.totalLoss++
                    }
                }
            }

            // 2. Expire timed-out queries (1.2s)
            for (slot in slots) {
                if (slot.inFlight.isEmpty()) continue
                val qIter = slot.inFlight.entries.iterator()
                while (qIter.hasNext()) {
                    val e = qIter.next()
                    if (nowNs - e.value.first >= DnsTunnelTransport.INFLIGHT_TIMEOUT_NS) {
                        qIter.remove()
                        slot.totalLoss++
                        slot.cc.onLoss(nowSec, e.value.second)
                    }
                }
            }

            // Rebalance tiers every 500ms
            if (step % 250 == 0) {
                val ranked = slots.filter { it.cc.state != SlotCcState.QUARANTINE }.sortedBy {
                    (it.cc.srttSec * 1000.0) * (1.0 + 12.0 * it.cc.recentLossRatio()) +
                        if (it.cc.state == SlotCcState.DRAIN) 40.0 else 0.0
                }
                var a = 0; var b = 0
                for (s in ranked) {
                    val srttMs = (s.cc.srttSec * 1000.0).toLong()
                    val loss = s.cc.recentLossRatio()
                    s.tier = when {
                        a < 6 && ((srttMs <= 210L && loss < 0.02) || a < 2) -> { a++; SlotTelemetry.TIER_A }
                        b < 10 && srttMs <= 260L && loss < 0.08 -> { b++; SlotTelemetry.TIER_B }
                        else -> SlotTelemetry.TIER_C
                    }
                }
            }
            val fastAggQps = slots.sumOf {
                if (it.cc.state != SlotCcState.QUARANTINE && it.tier != SlotTelemetry.TIER_C) it.cc.rateQps.toInt() else 0
            }.coerceAtLeast(40)

            // 3. Client dispatch loop (matching DnsTunnelTransport logic)
            var sent = 0
            while (sent < 256) {
                val needData = clientStream.pendingSendBytes() > 0 || clientStream.hasPendingRetransmit(nowNs)
                val needPoll = pipelinePolls > 0
                if (!needData && !needPoll) break

                // Pick best slot
                var bestTierA: SimSlot? = null
                var bestTierAScore = Long.MAX_VALUE
                var bestTierB: SimSlot? = null
                var bestTierBScore = Long.MAX_VALUE
                var bestAny: SimSlot? = null
                var bestAnyScore = Long.MAX_VALUE
                for (slot in slots) {
                    if (!slot.cc.maybeExitQuarantine(nowSec)) continue
                    if (nowNs < slot.nextAllowedSendNs || slot.inFlight.size >= slot.cc.maxInflight()) continue
                    val utilPct = ((slot.inFlight.size + 1L) * 100L) / slot.cc.maxInflight().coerceAtLeast(1)
                    val srttMs = (slot.cc.srttSec * 1000.0).toLong().coerceAtLeast(1L)
                    val drainMult = if (slot.cc.state == SlotCcState.DRAIN) 2L else 1L
                    val lossPct = (slot.cc.recentLossRatio() * 100.0).toLong()
                    val score = ((utilPct + 10L) * srttMs * drainMult) shl (lossPct / 8L).coerceAtMost(6L).toInt()
                    if (score < bestAnyScore) {
                        bestAnyScore = score
                        bestAny = slot
                    }
                    if (needData) {
                        if (slot.tier == SlotTelemetry.TIER_A && score < bestTierAScore) {
                            bestTierAScore = score
                            bestTierA = slot
                        } else if (slot.tier == SlotTelemetry.TIER_B && score < bestTierBScore) {
                            bestTierBScore = score
                            bestTierB = slot
                        }
                    }
                }
                val slot = if (needData) bestTierA ?: bestTierB ?: bestAny else bestAny
                if (slot == null) break

                val allowPoll = !needData && needPoll
                val slotTelem = SlotTelemetry(slot.index, slot.tier, (slot.cc.srttSec * 1000.0).toInt().coerceIn(1, 65535), fastAggQps)
                val uplinkPkt = clientStream.buildOutboundPacket(
                    maxTotalBytes = 120,
                    allowPoll = allowPoll,
                    pollNonce = if (allowPoll) nextPollNonce++ else 0,
                    nowNanos = nowNs,
                    txSlotTelem = slotTelem
                ) ?: break

                val qid = nextQid++ and 0xFFFF
                val sentTag = slot.cc.state
                slot.cc.onDispatched()
                slot.inFlight[qid] = nowNs to sentTag
                slot.nextAllowedSendNs = maxOf(nowNs, slot.nextAllowedSendNs) + slot.cc.nextInterSendNanos(rng)
                slot.totalSent++
                if (allowPoll && pipelinePolls > 0) pipelinePolls--
                sent++

                // Simulate resolver policer + network RTT + server reply
                slot.refillTokens(nowSec)
                if (rng.nextDouble() < slot.profile.randomLossProb) {
                    continue // silent random drop
                }
                if (slot.profile.mode != PolicerMode.QUEUE_BLOAT) {
                    if (slot.tokens >= 1.0) {
                        slot.tokens -= 1.0
                    } else {
                        if (slot.profile.mode == PolicerMode.TC_SLIP && rng.nextBoolean()) {
                            val rttNs = ((slot.profile.baseRttMs * 0.4) * 1_000_000.0).toLong()
                            inTransit.add(InTransitReply(nowNs + rttNs, slot.index, qid, DnsResponseCode.NOERROR.wireCode, true, null))
                        }
                        continue // policer drop
                    }
                } else {
                    if (slot.tokens >= 1.0) {
                        slot.tokens -= 1.0
                    } else {
                        slot.queueDepth++
                        if (slot.queueDepth > 35) continue // tail drop
                    }
                }

                // Server processes uplink & builds downlink TXT (~960B max)
                val ingestedUplink = serverStream.ingestInboundPacketWithTelem(uplinkPkt.encodedPayload, nowNanos = nowNs)
                val downPkt = serverStream.buildOutboundPacket(
                    maxTotalBytes = 960,
                    allowPoll = false,
                    nowNanos = nowNs,
                    rxSlotTelem = ingestedUplink?.slotTelemetry
                )
                val queueDelayMs = if (slot.profile.mode == PolicerMode.QUEUE_BLOAT) slot.queueDepth * 10.0 else 0.0
                val sampleRttMs = (slot.profile.baseRttMs + mobileWaveMs + queueDelayMs + (rng.nextDouble() - 0.5) * slot.profile.jitterMs).coerceAtLeast(30.0)
                inTransit.add(
                    InTransitReply(
                        deliverAtNs = nowNs + (sampleRttMs * 1_000_000.0).toLong(),
                        slotIdx = slot.index,
                        queryId = qid,
                        rcode = DnsResponseCode.NOERROR.wireCode,
                        tcEmpty = false,
                        payload = downPkt?.encodedPayload
                    )
                )
            }
        }

        val totalSent = slots.sumOf { it.totalSent }
        val totalLoss = slots.sumOf { it.totalLoss }
        val srvDiag = serverStream.diagSnapshot()
        val totalDown = srvDiag.freshSent + srvDiag.retxSent
        val drainCount = slots.count { it.cc.state == SlotCcState.DRAIN }
        val summary = slots.take(8).joinToString(" ") {
            "[${it.index}]${it.profile.ip}:${it.cc.state.shortCode}(q=${it.cc.rateQps.toInt()},s=${it.totalSent},l=${it.totalLoss},r=${(it.cc.srttSec * 1000).toInt()})"
        }
        return SimResult(
            goodputMbps = (deliveredBytes * 8.0) / (durationSec * 1_000_000.0),
            avgQps = totalSent / durationSec,
            lossPct = if (totalSent > 0) totalLoss * 100.0 / totalSent else 0.0,
            retxPct = if (totalDown > 0) srvDiag.retxSent * 100.0 / totalDown else 0.0,
            avgRttMs = if (rttCount > 0) rttSumMs / rttCount else 0.0,
            drainCountEnd = drainCount,
            slotSummary = summary
        )
    }

    @Test
    fun simulate24HeterogeneousResolversAndPrintTelemetry() {
        val res = runSimulation(durationSec = 12.0, seed = 2026)
        println(
            "SIM-RESULT: goodput=${((res.goodputMbps * 100).toInt() / 100.0)} Mbps, " +
                "avgQps=${res.avgQps.toInt()}, loss=${((res.lossPct * 100).toInt() / 100.0)}%, " +
                "srvRetx=${((res.retxPct * 100).toInt() / 100.0)}%, avgRtt=${res.avgRttMs.toInt()}ms, " +
                "drainEnd=${res.drainCountEnd}/24"
        )
        println("SIM-SLOTS(0..7): ${res.slotSummary}")
        assertTrue(res.goodputMbps > 4.0, "Expected >4 Mbps in simulator, got ${res.goodputMbps}")
    }
}
