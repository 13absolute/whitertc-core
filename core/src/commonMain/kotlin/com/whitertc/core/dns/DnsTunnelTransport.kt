package com.whitertc.core.dns

import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.math.min
import kotlin.random.Random
import kotlin.time.Clock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.logging.WhiteLogger
import com.whitertc.core.time.monotonicNanos
import com.whitertc.core.transport.MultipathSocketMultiplexer
import com.whitertc.core.transport.SocketEndpoint
import com.whitertc.core.transport.UdpSocketChannel
import com.whitertc.core.transport.UdpSocketFactory
import com.whitertc.core.tun.TunDevice

/**
 * Non-blocking Multi-Resolver Multipath DNS tunnel engine operating on a single
 * [com.whitertc.core.transport.MultipathSocketMultiplexer] loop across up to 24 independent resolvers.
 *
 * Uses [DnsStreamSession] for stream-packing and Selective-Repeat ARQ across resolvers,
 * per-resolver AIMD congestion windows, DPI forged-response filtering, and adaptive polling.
 */
@OptIn(ExperimentalAtomicApi::class)
class DnsTunnelTransport(
    val tunnelDomain: DnsDomain,
    val sessionIndex: Int,
    private val resolverCandidates: List<DnsResolverCandidate>,
    private val socketFactory: UdpSocketFactory,
    private val tunDevice: TunDevice? = null,
    private val labelProfile: DnsLabelProfile = DnsLabelProfile.STANDARD_57,
    private val maxQps: Double = 0.0,
    private val forgedResponseFilter: Boolean = true
) : AutoCloseable {

    companion object {
        const val MAX_RESOLVER_SLOTS = 24
        const val INITIAL_SLOT_CWND = 6
        const val MIN_SLOT_CWND = 1
        const val MAX_SLOT_CWND = 32
        const val INITIAL_POLL_INTERVAL_NS = 15_000_000L // 15 ms
        const val MAX_POLL_INTERVAL_NS = 2_000_000_000L // 2 s idle backoff
        const val INFLIGHT_TIMEOUT_NS = 2_200_000_000L // 2.2 s per-query timeout to avoid tail-RTT false losses
        const val SLOT_COOLDOWN_NS = 2_000_000_000L // 2 s backoff on REFUSED/SERVFAIL/TC=1
        const val MAX_ACTIVE_BURST_POLLS = 8
        const val RECV_SLOT_BUFFER_SIZE = 2048
        const val INBOUND_CHANNEL_CAPACITY = 1024
        private const val SLOT_EVICT_TC1_THRESHOLD = 2
        private const val SLOT_EVICT_COOLDOWN_STRIKES = 3
        private const val SLOT_EVICT_MIN_SAMPLES = 20L
        private const val SLOT_EVICT_MAX_ERROR_PCT = 20L
        private const val SLOT_EVICT_HIGH_RTT_MS = 850L
        private const val SLOT_EVICT_HIGH_RTT_STREAK = 25
        private const val MAX_GLOBAL_INFLIGHT = 480
        private const val SLOW_DATA_CUTOFF_RTT_MS = 430L
    }

    private data class InFlightQuery(
        val sentAtNanos: Long,
        val isData: Boolean,
        val sentTag: SlotCcState
    )

    private class ResolverSlot(
        val index: Int,
        val endpoint: DnsResolverEndpoint,
        val channel: UdpSocketChannel,
        initialRttMs: Long,
        startedAtNanos: Long
    ) {
        val cc = DnsSlotRateController(
            slotId = index,
            initialRttMs = initialRttMs,
            startedAtSec = startedAtNanos / 1_000_000_000.0
        )
        var ewmaRttMs: Long = initialRttMs.coerceIn(5L, 2000L)
        val cwnd: Int get() = cc.maxInflight()
        var tier: Int = SlotTelemetry.TIER_B
        var nextAllowedSendNanos: Long = startedAtNanos + ((index * 1_000_000_000L) / (MAX_RESOLVER_SLOTS * 24L))
        var tcErrors: Int = 0
        var highRttStreak: Int = 0
        var evicted: Boolean = false
        var totalSent: Long = 0L
        var totalSuccess: Long = 0L
        var totalErrors: Long = 0L
        var totalTimeouts: Long = 0L
        val inFlight = LinkedHashMap<Int, InFlightQuery>(64)

        fun scoreForDispatch(nowNanos: Long): Long {
            val nowSec = nowNanos / 1_000_000_000.0
            if (evicted || !cc.maybeExitQuarantine(nowSec)) return Long.MAX_VALUE
            cc.maybeExitDrain(nowSec)
            if (nowNanos < nextAllowedSendNanos || inFlight.size >= cc.maxInflight()) return Long.MAX_VALUE
            val utilPct = ((inFlight.size + 1L) * 100L) / cc.maxInflight().coerceAtLeast(1)
            val base = (utilPct + 10L) * ewmaRttMs
            val drainMult = if (cc.state == SlotCcState.DRAIN) 2L else 1L
            val effectiveLoss = maxOf(cc.recentLossRatio(), cc.persistentLossRatio())
            val lossPct = (effectiveLoss * 100.0).toLong()
            val penaltyShift = (lossPct / 4L).coerceAtMost(7L).toInt()
            return (base * drainMult) shl penaltyShift
        }
    }

    data class Snapshot(
        val activeSlots: Int,
        val healthySlots: Int,
        val averageRttMs: Long,
        val queriesSent: Long,
        val responsesReceived: Long,
        val rcodeErrors: Long = 0L,
        val timeouts: Long = 0L,
        val rxFrames: Long = 0L,
        val lastResponseEpochMs: Long = 0L
    )

    private val running = AtomicBoolean(false)
    private val streamSession = DnsStreamSession(sessionIndex = sessionIndex)
    private val inboundFrames = Channel<ByteArray>(capacity = INBOUND_CHANNEL_CAPACITY)
    private val maxUplinkBytes: Int = Base32Codec.maxUplinkPayloadBytes(
        domain = tunnelDomain,
        labelProfile = labelProfile
    )

    private val slots = ArrayList<ResolverSlot>(MAX_RESOLVER_SLOTS)
    private val reserveQueue = ArrayDeque<DnsResolverCandidate>()
    private val pendingEvictions = ArrayList<ResolverSlot>()
    private val evictionSignals = Channel<Unit>(capacity = Channel.CONFLATED)
    private val slotsLock = Any()
    private var slotsDirty = true
    private var ioJob: Job? = null
    private var replaceJob: Job? = null

    private val nextQueryId = AtomicInt(Random.nextInt(1, 0x7FFF))
    private val nextPollNonce = AtomicInt(Random.nextInt())
    private val queriesSent = AtomicLong(0L)
    private val responsesReceived = AtomicLong(0L)
    private val rcodeErrors = AtomicLong(0L)
    private val timeouts = AtomicLong(0L)
    private val rxFrames = AtomicLong(0L)
    private val lastResponseEpochMs = AtomicLong(0L)
    val bytesIn = AtomicLong(0L)
    val bytesOut = AtomicLong(0L)

    @Volatile
    private var remoteMoreData: Boolean = false
    private var pipelinePollsRemaining: Int = 0
    private var currentPollIntervalNs: Long = INITIAL_POLL_INTERVAL_NS
    private var lastPollSentNanos: Long = 0L
    private var fastAggQps: Int = 300

    // Token bucket for optional QPS cap (maxQps > 0)
    private var qpsTokens: Double = 16.0
    private var lastQpsRefillNanos: Long = monotonicNanos()

    val inboundFrameChannel: Channel<ByteArray> get() = inboundFrames
    val isActive: Boolean get() = running.load()

    suspend fun start(scope: CoroutineScope): Boolean {
        if (running.exchange(true)) return true

        val selected = resolverCandidates.take(MAX_RESOLVER_SLOTS)
        if (selected.isEmpty()) {
            running.store(false)
            return false
        }

        val startedAtNanos = monotonicNanos()
        val opened = ArrayList<ResolverSlot>(selected.size)
        for ((idx, candidate) in selected.withIndex()) {
            try {
                val ep = SocketEndpoint(candidate.endpoint.host, candidate.endpoint.port)
                val ch = socketFactory.createConnectedChannel(ep) { socket ->
                    tunDevice?.protectSocket(socket)
                }.also { socket ->
                    tunDevice?.protectSocket(socket)
                }
                opened.add(ResolverSlot(idx, candidate.endpoint, ch, candidate.rttMs, startedAtNanos))
            } catch (e: Throwable) {
                WhiteLogger.w("DnsTunnelTransport") {
                    "Failed to open DNS slot for ${candidate.endpoint.label}: ${e.message}"
                }
            }
        }

        if (opened.isEmpty()) {
            running.store(false)
            return false
        }

        synchronized(slotsLock) {
            slots.clear()
            slots.addAll(opened)
            reserveQueue.clear()
            resolverCandidates.drop(MAX_RESOLVER_SLOTS).forEach { reserveQueue.addLast(it) }
            pendingEvictions.clear()
            slotsDirty = true
        }

        val sortedInitialRtts = opened.map { it.ewmaRttMs }.sorted()
        val seedRtt = if (sortedInitialRtts.isEmpty()) 120L else sortedInitialRtts[(sortedInitialRtts.size * 3) / 4]
        streamSession.updateRtoFromRttMs(seedRtt)

        WhiteLogger.i("DnsTunnelTransport") {
            "Started multi-resolver DNS transport with ${opened.size} slots " +
                "(domain=${tunnelDomain.normalized}, maxUplink=${maxUplinkBytes}B, maxQps=$maxQps)"
        }

        replaceJob = scope.launch(Dispatchers.IO) {
            runReplacementLoop()
        }
        ioJob = scope.launch(Dispatchers.IO) {
            runIoLoop()
        }
        return true
    }

    /**
     * Enqueues a complete encrypted WhiteRTC frame (TurnMuxFrame + Noise ciphertext) into the DNS stream.
     */
    fun enqueueOutboundFrame(frame: ByteArray, offset: Int = 0, length: Int = frame.size - offset): Boolean {
        if (!running.load()) return false
        val ok = streamSession.enqueueFrame(frame, offset, length)
        if (ok) {
            bytesOut.addAndFetch(length.toLong())
            currentPollIntervalNs = INITIAL_POLL_INTERVAL_NS
        }
        return ok
    }

    fun snapshot(): Snapshot {
        val now = monotonicNanos()
        var total = 0
        var healthy = 0
        var rttSum = 0L
        synchronized(slotsLock) {
            total = slots.size
            for (slot in slots) {
                if (!slot.evicted && slot.cc.state != SlotCcState.QUARANTINE) {
                    healthy++
                    rttSum += slot.ewmaRttMs
                }
            }
        }
        val avgRtt = if (healthy > 0) rttSum / healthy else 0L
        return Snapshot(
            activeSlots = total,
            healthySlots = healthy,
            averageRttMs = avgRtt,
            queriesSent = queriesSent.load(),
            responsesReceived = responsesReceived.load(),
            rcodeErrors = rcodeErrors.load(),
            timeouts = timeouts.load(),
            rxFrames = rxFrames.load(),
            lastResponseEpochMs = lastResponseEpochMs.load()
        )
    }

    private class IoLoopState(
        val recvBuf: BufferView,
        val rawScratch: ByteArray,
        var lastDiagLogNanos: Long,
        var lastSlotsLogNanos: Long,
        var lastTierRebalanceNanos: Long,
        var cachedSnapshot: List<ResolverSlot>,
        var cachedChannels: List<UdpSocketChannel>
    )

    private fun runIoLoop() {
        val multiplexer = socketFactory.createMultiplexer()
        val now = monotonicNanos()
        val state = IoLoopState(
            recvBuf = BufferView.allocateDirect(RECV_SLOT_BUFFER_SIZE),
            rawScratch = ByteArray(RECV_SLOT_BUFFER_SIZE),
            lastDiagLogNanos = now,
            lastSlotsLogNanos = now,
            lastTierRebalanceNanos = 0L,
            cachedSnapshot = emptyList(),
            cachedChannels = emptyList()
        )
        try {
            executeIoLoop(multiplexer, state)
        } finally {
            runCatching { multiplexer.close() }
        }
    }

    private fun executeIoLoop(multiplexer: MultipathSocketMultiplexer, state: IoLoopState) {
        while (running.load() && ioJob?.isActive != false) {
            if (!stepIoIteration(multiplexer, state)) break
        }
    }

    private fun stepIoIteration(multiplexer: MultipathSocketMultiplexer, state: IoLoopState): Boolean {
        if (slotsDirty || state.cachedSnapshot.isEmpty()) {
            synchronized(slotsLock) {
                state.cachedSnapshot = slots.toList()
                state.cachedChannels = state.cachedSnapshot.map { it.channel }
                slotsDirty = false
            }
            state.lastTierRebalanceNanos = 0L
        }
        val snapshotSlots = state.cachedSnapshot
        val channels = state.cachedChannels
        if (channels.isEmpty()) return false

        val nowNanos = monotonicNanos()
        if (nowNanos - state.lastTierRebalanceNanos >= 500_000_000L) {
            state.lastTierRebalanceNanos = nowNanos
            recomputeSlotTiers(snapshotSlots)
        }
        expireTimedOutQueries(snapshotSlots, nowNanos)
        dispatchOutbound(snapshotSlots, nowNanos)

        if (WhiteLogger.isDebugEnabled && nowNanos - state.lastDiagLogNanos >= 2_000_000_000L) {
            state.lastDiagLogNanos = nowNanos
            val emitSlots = nowNanos - state.lastSlotsLogNanos >= 4_000_000_000L
            if (emitSlots) state.lastSlotsLogNanos = nowNanos
            logIoDiagnostics(snapshotSlots, emitSlots)
        }

        val selectTimeoutMs = if (streamSession.pendingSendBytes() > 0 || remoteMoreData || pipelinePollsRemaining > 0) 1L else 5L
        val readableIndices = try {
            multiplexer.selectReadable(channels, selectTimeoutMs)
        } catch (_: Throwable) {
            emptyList()
        }

        if (readableIndices.isNotEmpty()) {
            val rxNow = monotonicNanos()
            for (idx in readableIndices) {
                val slot = snapshotSlots.getOrNull(idx) ?: continue
                drainSlotResponses(slot, snapshotSlots, state.recvBuf, state.rawScratch, rxNow)
            }
        }
        return true
    }

    private fun logIoDiagnostics(snapshotSlots: List<ResolverSlot>, emitSlots: Boolean) {
        val snap = snapshot()
        val mux = streamSession.diagSnapshot()
        WhiteLogger.d("DNS-DIAG") {
            "slots=${snap.healthySlots}/${snap.activeSlots}, rtt=${snap.averageRttMs}ms, " +
                "sent=${snap.queriesSent}, recv=${snap.responsesReceived}, " +
                "rxFrames=${snap.rxFrames}, rcodeErr=${snap.rcodeErrors}, " +
                "timeouts=${snap.timeouts}, pendingOut=${mux.pendingSendBytes}B, " +
                "mux=(fresh=${mux.freshSent}, retx=${mux.retxSent}, poll=${mux.pollsSent}, inFlight=${mux.inFlightSegments})"
        }
        if (!emitSlots) return
        val slotsLine = buildString(512) {
            for (s in snapshotSlots) {
                if (isNotEmpty()) append(' ')
                val st = s.cc.state.shortCode
                val tierChar = when (s.tier) {
                    SlotTelemetry.TIER_A -> 'A'
                    SlotTelemetry.TIER_B -> 'B'
                    else -> 'C'
                }
                append('[')
                append(s.index)
                append(']')
                append(s.endpoint.host)
                append(':').append(st).append('-').append(tierChar)
                append("(s=").append(s.totalSent)
                append(",ok=").append(s.totalSuccess)
                append(",to=").append(s.totalTimeouts)
                append(",e=").append(s.totalErrors)
                append(",q=").append(s.cc.rateQps.toInt())
                append(",c=").append(s.cwnd)
                append(",r=").append(s.ewmaRttMs)
                append(')')
            }
        }
        WhiteLogger.d("DNS-SLOTS") { slotsLine }
    }

    private fun drainSlotResponses(
        slot: ResolverSlot,
        snapshotSlots: List<ResolverSlot>,
        recvBuf: BufferView,
        scratch: ByteArray,
        nowNanos: Long
    ) {
        val nowSec = nowNanos / 1_000_000_000.0
        var reads = 0
        while (reads < 64) {
            val read = try {
                slot.channel.receive(recvBuf)
            } catch (_: Throwable) {
                -1
            }
            if (read <= 0) break
            reads++
            if (read < DnsWireCodec.DNS_HEADER_SIZE) continue

            val copyLen = read.coerceAtMost(scratch.size)
            recvBuf.getBytes(0, scratch, 0, copyLen)
            val parsed = DnsWireCodec.parseTunnelResponse(scratch, 0, copyLen)
            if (parsed !is DnsResponseParseResult.Valid) continue

            val tracked = slot.inFlight[parsed.queryId]
            val sentTag = tracked?.sentTag ?: slot.cc.state
            val trackedRttSec = if (tracked != null) {
                ((nowNanos - tracked.sentAtNanos) / 1_000_000_000.0).coerceAtLeast(0.001)
            } else {
                slot.cc.srttSec
            }

            if (parsed.truncated) {
                slot.inFlight.remove(parsed.queryId)
                slot.totalErrors++
                val tcEmpty = parsed.answerCount == 0
                val outcome = slot.cc.onResponse(nowSec, trackedRttSec, parsed.rcode, tcEmpty, parsed.edeCode, sentTag)
                if (!tcEmpty) {
                    slot.tcErrors++
                    if (slot.tcErrors >= SLOT_EVICT_TC1_THRESHOLD) {
                        markSlotForEviction(slot, "TC=1 truncated x${slot.tcErrors}")
                    }
                } else if (outcome?.replaceSlot == true) {
                    markSlotForEviction(slot, outcome.reason)
                }
                continue
            }

            if (parsed.rcode != DnsResponseCode.NOERROR.wireCode) {
                if (forgedResponseFilter && tracked != null &&
                    (parsed.rcode == DnsResponseCode.NXDOMAIN.wireCode || parsed.rcode == DnsResponseCode.SERVFAIL.wireCode)
                ) {
                    continue
                }
                rcodeErrors.addAndFetch(1L)
                slot.inFlight.remove(parsed.queryId)
                slot.totalErrors++
                val outcome = slot.cc.onResponse(nowSec, trackedRttSec, parsed.rcode, tcEmpty = false, parsed.edeCode, sentTag)
                if (outcome?.replaceSlot == true) {
                    markSlotForEviction(slot, outcome.reason)
                }
                continue
            }

            if (tracked != null) {
                slot.inFlight.remove(parsed.queryId)
                val outcome = slot.cc.onResponse(nowSec, trackedRttSec, parsed.rcode, tcEmpty = false, parsed.edeCode, tracked.sentTag)
                slot.ewmaRttMs = (slot.cc.srttSec * 1000.0).toLong().coerceAtLeast(1L)
                slot.totalSuccess++
                if (slot.ewmaRttMs > SLOT_EVICT_HIGH_RTT_MS) {
                    slot.highRttStreak++
                } else {
                    slot.highRttStreak = 0
                }
                if (outcome?.replaceSlot == true) {
                    markSlotForEviction(slot, outcome.reason)
                } else if (slot.totalSent >= 20L && slot.highRttStreak >= SLOT_EVICT_HIGH_RTT_STREAK && slot.totalSuccess < 300L) {
                    markSlotForEviction(slot, "sustained high rtt ${slot.ewmaRttMs}ms")
                }
            }

            responsesReceived.addAndFetch(1L)
            lastResponseEpochMs.store(Clock.System.now().toEpochMilliseconds())

            if (parsed.txtPayload.isNotEmpty()) {
                val ingested = streamSession.ingestInboundPacket(parsed.txtPayload, nowNanos = nowNanos)
                if (ingested != null) {
                    val (header, frames) = ingested
                    remoteMoreData = header.hasMoreData
                    if (header.hasMoreData) {
                        val targetBurst = snapshotSlots.sumOf {
                            if (!it.evicted && it.cc.state != SlotCcState.QUARANTINE) it.cc.maxInflight() else 0
                        }.coerceIn(24, 320)
                        if (pipelinePollsRemaining < targetBurst) {
                            pipelinePollsRemaining = targetBurst
                        }
                    } else {
                        pipelinePollsRemaining = 0
                    }
                    if (frames.isNotEmpty()) {
                        currentPollIntervalNs = INITIAL_POLL_INTERVAL_NS
                        for (frame in frames) {
                            rxFrames.addAndFetch(1L)
                            bytesIn.addAndFetch(frame.size.toLong())
                            inboundFrames.trySend(frame)
                        }
                    } else if (!header.hasMoreData) {
                        backoffPollInterval()
                    }
                }
            } else {
                remoteMoreData = false
                pipelinePollsRemaining = 0
                backoffPollInterval()
            }
        }
    }

    private fun dispatchOutbound(snapshotSlots: List<ResolverSlot>, nowNanos: Long) {
        if (maxUplinkBytes <= DnsMuxHeader.HEADER_SIZE) return

        var sentBurst = 0
        var totalInFlight = snapshotSlots.sumOf { it.inFlight.size }
        val maxBurst = 64
        while (sentBurst < maxBurst && totalInFlight < MAX_GLOBAL_INFLIGHT) {
            val needData = streamSession.pendingSendBytes() > 0 || streamSession.hasPendingRetransmit(nowNanos)
            val needPipelinePoll = pipelinePollsRemaining > 0
            val needPeriodicPoll = nowNanos - lastPollSentNanos >= currentPollIntervalNs
            val needPoll = needPipelinePoll || needPeriodicPoll
            if (!needData && !needPoll) break

            if (!tryConsumeQpsToken(nowNanos)) break

            val slot = pickBestSlot(snapshotSlots, nowNanos, preferCleanForData = needData) ?: break
            val isRetx = streamSession.hasPendingRetransmit(nowNanos)
            val allowPoll = !needData && needPoll
            val pollNonce = if (allowPoll) nextPollNonce.addAndFetch(1) else 0
            // Reserve 2 bytes on fresh uplink segments so retransmissions always fit FLAG_TX_NONCE without splitting
            val pktBudget = if (isRetx || allowPoll) maxUplinkBytes else (maxUplinkBytes - 2).coerceAtLeast(DnsMuxHeader.HEADER_SIZE + 1)
            val slotTelem = SlotTelemetry(
                slotId = slot.index,
                tier = slot.tier,
                srttMs = slot.ewmaRttMs.toInt().coerceIn(1, 65535),
                fastAggQps = fastAggQps.coerceIn(10, 65535)
            )

            val muxPacket = streamSession.buildOutboundPacket(
                maxTotalBytes = pktBudget,
                allowPoll = allowPoll,
                pollNonce = if (allowPoll) pollNonce else nextPollNonce.addAndFetch(1),
                nowNanos = nowNanos,
                txSlotTelem = slotTelem
            ) ?: (if (!allowPoll && needPoll) {
                streamSession.buildOutboundPacket(
                    maxTotalBytes = pktBudget,
                    allowPoll = true,
                    pollNonce = nextPollNonce.addAndFetch(1),
                    nowNanos = nowNanos,
                    txSlotTelem = slotTelem
                )
            } else {
                null
            }) ?: break
            val sentAsPoll = muxPacket.header.isPoll

            val qid = (nextQueryId.addAndFetch(1)) and 0xFFFF
            val wireQuery = try {
                DnsWireCodec.buildTunnelQuery(
                    queryId = qid,
                    domain = tunnelDomain,
                    payload = muxPacket.encodedPayload,
                    labelProfile = labelProfile
                )
            } catch (e: Throwable) {
                WhiteLogger.w("DnsTunnelTransport") { "Failed to build DNS query: ${e.message}" }
                break
            }

            val sendBuf = BufferView.allocate(wireQuery.size)
            sendBuf.putBytes(0, wireQuery, 0, wireQuery.size)
            try {
                slot.channel.send(sendBuf, 0, wireQuery.size)
                val sentTag = slot.cc.state
                slot.cc.onDispatched()
                slot.inFlight[qid] = InFlightQuery(nowNanos, isData = muxPacket.header.hasData, sentTag = sentTag)
                totalInFlight++
                slot.nextAllowedSendNanos = maxOf(nowNanos, slot.nextAllowedSendNanos) + slot.cc.nextInterSendNanos(Random)
                slot.totalSent++
                queriesSent.addAndFetch(1L)
                if (sentAsPoll) {
                    lastPollSentNanos = nowNanos
                    if (pipelinePollsRemaining > 0) {
                        pipelinePollsRemaining--
                    } else {
                        backoffPollInterval()
                    }
                } else {
                    lastPollSentNanos = nowNanos
                    currentPollIntervalNs = INITIAL_POLL_INTERVAL_NS
                }
                sentBurst++
            } catch (_: Throwable) {
                slot.totalErrors++
                slot.nextAllowedSendNanos = nowNanos + SLOT_COOLDOWN_NS
                break
            }
        }
    }

    private fun recomputeSlotTiers(snapshotSlots: List<ResolverSlot>) {
        val ranked = snapshotSlots
            .filter { !it.evicted && it.cc.state != SlotCcState.QUARANTINE }
            .sortedBy { slot ->
                val lifetimeLoss = if (slot.totalSent >= 20L) slot.totalErrors.toDouble() / slot.totalSent else 0.0
                val loss = maxOf(slot.cc.persistentLossRatio(), lifetimeLoss)
                val lossPenalty = 1.0 + 18.0 * loss
                val drainPenalty = if (slot.cc.state == SlotCcState.DRAIN) 30.0 else 0.0
                slot.ewmaRttMs * lossPenalty + drainPenalty
            }
        val bestRttMs = ranked.firstOrNull { slot ->
            val lifetimeLoss = if (slot.totalSent >= 20L) slot.totalErrors.toDouble() / slot.totalSent else 0.0
            maxOf(slot.cc.persistentLossRatio(), lifetimeLoss) < 0.08
        }?.ewmaRttMs ?: ranked.firstOrNull()?.ewmaRttMs ?: 200L
        val tierARttCap = maxOf(225L, bestRttMs + 50L).coerceAtMost(SLOW_DATA_CUTOFF_RTT_MS)
        val tierBRttCap = maxOf(310L, bestRttMs + 120L).coerceAtMost(SLOW_DATA_CUTOFF_RTT_MS)
        var tierACount = 0
        var tierBCount = 0
        var fastQpsSum = 0
        for (slot in ranked) {
            val lifetimeLoss = if (slot.totalSent >= 20L) slot.totalErrors.toDouble() / slot.totalSent else 0.0
            val loss = maxOf(slot.cc.persistentLossRatio(), lifetimeLoss)
            val assigned = when {
                tierACount < 8 && ((slot.ewmaRttMs <= tierARttCap && loss < 0.08) || (tierACount < 4 && slot.ewmaRttMs <= tierBRttCap)) -> {
                    tierACount++
                    fastQpsSum += slot.cc.rateQps.toInt()
                    SlotTelemetry.TIER_A
                }
                tierBCount < 12 && slot.ewmaRttMs <= tierBRttCap && loss < 0.18 -> {
                    tierBCount++
                    fastQpsSum += slot.cc.rateQps.toInt()
                    SlotTelemetry.TIER_B
                }
                else -> SlotTelemetry.TIER_C
            }
            slot.tier = assigned
        }
        fastAggQps = fastQpsSum.coerceAtLeast(40)
    }

    private fun pickBestSlot(
        snapshotSlots: List<ResolverSlot>,
        nowNanos: Long,
        preferCleanForData: Boolean
    ): ResolverSlot? {
        var bestTierA: ResolverSlot? = null
        var bestTierAScore = Long.MAX_VALUE
        var bestTierB: ResolverSlot? = null
        var bestTierBScore = Long.MAX_VALUE
        var bestCleanFallback: ResolverSlot? = null
        var bestCleanFallbackScore = Long.MAX_VALUE
        var bestAny: ResolverSlot? = null
        var bestAnyScore = Long.MAX_VALUE
        var hasFastPool = false
        for (slot in snapshotSlots) {
            if (!slot.evicted && slot.cc.state != SlotCcState.QUARANTINE &&
                (slot.tier == SlotTelemetry.TIER_A || slot.tier == SlotTelemetry.TIER_B)
            ) {
                hasFastPool = true
            }
            val score = slot.scoreForDispatch(nowNanos)
            if (score == Long.MAX_VALUE) continue
            if (score < bestAnyScore) {
                bestAnyScore = score
                bestAny = slot
            }
            if (preferCleanForData) {
                if (slot.tier == SlotTelemetry.TIER_A && score < bestTierAScore) {
                    bestTierAScore = score
                    bestTierA = slot
                } else if (slot.tier == SlotTelemetry.TIER_B && score < bestTierBScore) {
                    bestTierBScore = score
                    bestTierB = slot
                } else if (slot.ewmaRttMs <= 340L && score < bestCleanFallbackScore) {
                    bestCleanFallbackScore = score
                    bestCleanFallback = slot
                }
            }
        }
        return if (preferCleanForData) {
            bestTierA ?: bestTierB ?: bestCleanFallback ?: if (hasFastPool) null else bestAny
        } else {
            bestAny
        }
    }

    private fun expireTimedOutQueries(snapshotSlots: List<ResolverSlot>, nowNanos: Long) {
        val nowSec = nowNanos / 1_000_000_000.0
        for (slot in snapshotSlots) {
            if (slot.inFlight.isEmpty()) continue
            var expiredCount = 0
            var replaceReason: String? = null
            val iter = slot.inFlight.entries.iterator()
            while (iter.hasNext()) {
                val entry = iter.next()
                if (nowNanos - entry.value.sentAtNanos >= INFLIGHT_TIMEOUT_NS) {
                    iter.remove()
                    expiredCount++
                    val outcome = slot.cc.onLoss(nowSec, entry.value.sentTag)
                    if (outcome?.replaceSlot == true) {
                        replaceReason = outcome.reason
                    }
                }
            }
            if (expiredCount > 0) {
                slot.totalErrors += expiredCount
                slot.totalTimeouts += expiredCount
                timeouts.addAndFetch(expiredCount.toLong())
                if (replaceReason != null) {
                    markSlotForEviction(slot, replaceReason)
                } else if (isLossRatioExceeded(slot)) {
                    markSlotForEviction(slot, "high timeout ratio ${slot.totalErrors}/${slot.totalSent}")
                }
            }
        }
    }

    private fun isLossRatioExceeded(slot: ResolverSlot): Boolean =
        slot.totalSent >= SLOT_EVICT_MIN_SAMPLES &&
            (slot.totalErrors * 100L) / slot.totalSent >= SLOT_EVICT_MAX_ERROR_PCT

    private fun markSlotForEviction(slot: ResolverSlot, reason: String) {
        if (slot.evicted) return
        synchronized(slotsLock) {
            if (pendingEvictions.size >= reserveQueue.size) return
            slot.evicted = true
            pendingEvictions.add(slot)
        }
        evictionSignals.trySend(Unit)
        WhiteLogger.w("DnsTunnelTransport") {
            "Queued slot ${slot.endpoint.label} for replacement ($reason)"
        }
    }

    private suspend fun runReplacementLoop() {
        while (running.load()) {
            evictionSignals.receiveCatching().getOrNull() ?: break
            replaceDegradedSlots()
        }
    }

    private suspend fun replaceDegradedSlots() {
        val toReplace = synchronized(slotsLock) {
            if (pendingEvictions.isEmpty()) return
            pendingEvictions.toList().also { pendingEvictions.clear() }
        }
        for (oldSlot in toReplace) {
            replaceSingleDegradedSlot(oldSlot)
        }
    }

    private suspend fun replaceSingleDegradedSlot(oldSlot: ResolverSlot) {
        var replaced = false
        while (!replaced && running.load()) {
            val nextCand = synchronized(slotsLock) {
                reserveQueue.removeFirstOrNull()
            } ?: break
            val freshSlot = tryOpenReplacementSlot(oldSlot.index, nextCand) ?: continue
            var installed = false
            synchronized(slotsLock) {
                val idx = slots.indexOf(oldSlot)
                if (idx >= 0 && running.load()) {
                    slots[idx] = freshSlot
                    slotsDirty = true
                    installed = true
                }
            }
            if (!installed) {
                runCatching { freshSlot.channel.close() }
                return
            }
            runCatching { oldSlot.channel.close() }
            replaced = true
            WhiteLogger.i("DnsTunnelTransport") {
                "Replaced degraded slot ${oldSlot.endpoint.label} -> ${nextCand.endpoint.label} (rtt=${nextCand.rttMs}ms)"
            }
        }
        if (!replaced) {
            oldSlot.evicted = false
            oldSlot.nextAllowedSendNanos = monotonicNanos() + SLOT_COOLDOWN_NS
        }
    }

    private suspend fun tryOpenReplacementSlot(
        slotIndex: Int,
        candidate: DnsResolverCandidate
    ): ResolverSlot? {
        return try {
            val ep = SocketEndpoint(candidate.endpoint.host, candidate.endpoint.port)
            val ch = socketFactory.createConnectedChannel(ep) { socket ->
                tunDevice?.protectSocket(socket)
            }.also { socket ->
                tunDevice?.protectSocket(socket)
            }
            ResolverSlot(slotIndex, candidate.endpoint, ch, candidate.rttMs, monotonicNanos())
        } catch (_: Throwable) {
            null
        }
    }

    private fun backoffPollInterval() {
        currentPollIntervalNs = min(currentPollIntervalNs * 2L, MAX_POLL_INTERVAL_NS)
    }

    private fun tryConsumeQpsToken(nowNanos: Long): Boolean {
        if (maxQps <= 0.0) return true
        val elapsedSec = ((nowNanos - lastQpsRefillNanos).coerceAtLeast(0L)) / 1_000_000_000.0
        lastQpsRefillNanos = nowNanos
        val maxBurst = maxQps.coerceAtLeast(4.0)
        qpsTokens = (qpsTokens + elapsedSec * maxQps).coerceAtMost(maxBurst)
        if (qpsTokens >= 1.0) {
            qpsTokens -= 1.0
            return true
        }
        return false
    }

    override fun close() {
        if (!running.exchange(false)) return
        ioJob?.cancel()
        ioJob = null
        replaceJob?.cancel()
        replaceJob = null
        runCatching { evictionSignals.close() }
        synchronized(slotsLock) {
            for (slot in slots) {
                runCatching { slot.channel.close() }
            }
            slots.clear()
        }
        runCatching { inboundFrames.close() }
        streamSession.reset()
    }
}
