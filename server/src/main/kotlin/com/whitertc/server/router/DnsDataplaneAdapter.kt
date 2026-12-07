package com.whitertc.server.router

import com.whitertc.core.buffer.BufferView
import com.whitertc.core.crypto.NoiseTunnelSession
import com.whitertc.core.dns.DnsDomain
import com.whitertc.core.dns.DnsMuxHeader
import com.whitertc.core.dns.DnsProbeCodec
import com.whitertc.core.dns.DnsQueryDecodeResult
import com.whitertc.core.dns.DnsResponseCode
import com.whitertc.core.dns.DnsWireCodec
import com.whitertc.core.protocol.TurnMuxFrame
import com.whitertc.core.reliability.TransportTier
import com.whitertc.server.session.ClientSessionManager
import org.slf4j.LoggerFactory
import java.util.concurrent.atomic.AtomicLong

/**
 * Authoritative DNS tunnel adapter bridging UDP/TCP :53 wire queries
 * with [ClientSessionManager] and [TurnDataplaneRouter].
 *
 * Preserves DNS-0x20 case in responses, supports authenticated resolver probing,
 * and maps arbitrary recursive resolver source IPs to the client's [ClientSession]
 * via [DnsMuxHeader.sessionIndex].
 */
class DnsDataplaneAdapter(
    val tunnelDomain: DnsDomain,
    private val sessionManager: ClientSessionManager,
    private val router: TurnDataplaneRouter
) {
    private val logger = LoggerFactory.getLogger(DnsDataplaneAdapter::class.java)
    private val queriesTotal = AtomicLong(0L)
    private val probesOk = AtomicLong(0L)
    private val probesFail = AtomicLong(0L)
    private val sessionMiss = AtomicLong(0L)
    private val decryptFail = AtomicLong(0L)
    private val framesRx = AtomicLong(0L)
    private val downDataPkts = AtomicLong(0L)
    private val downAckPkts = AtomicLong(0L)
    private val downDataBytes = AtomicLong(0L)
    private val lastDevStatMs = AtomicLong(0L)
    @Volatile
    private var lastClientSession: com.whitertc.server.session.ClientSession? = null
    @Volatile
    private var activeDefaultDnsIp: Int = 0

    fun processDnsQuery(rawQuery: ByteArray, length: Int = rawQuery.size): ByteArray? {
        return when (val decoded = DnsWireCodec.decodeTunnelQuery(rawQuery, 0, length, tunnelDomain)) {
            is DnsQueryDecodeResult.Malformed -> null
            is DnsQueryDecodeResult.Error -> DnsWireCodec.buildTunnelResponse(
                queryId = decoded.queryId,
                requestFlags = decoded.flags,
                rawQuestion = decoded.rawQuestion,
                rcode = decoded.rcode
            )
            is DnsQueryDecodeResult.Valid -> handleValidTunnelQuery(decoded)
        }
    }

    private fun handleValidTunnelQuery(query: DnsQueryDecodeResult.Valid): ByteArray {
        val total = queriesTotal.incrementAndGet()
        val payload = query.payload
        val header = DnsMuxHeader.decode(payload, 0, payload.size)
            ?: return DnsWireCodec.buildTunnelResponse(
                queryId = query.queryId,
                requestFlags = query.flags,
                rawQuestion = query.rawQuestion,
                rcode = DnsResponseCode.FORMERR
            )

        if (DnsProbeCodec.isProbeHeader(header)) {
            val probeReply = sessionManager.handleDnsProbe(payload)
            return if (probeReply != null) {
                probesOk.incrementAndGet()
                maybeWriteDevStats(total)
                DnsWireCodec.buildTunnelResponse(
                    queryId = query.queryId,
                    requestFlags = query.flags,
                    rawQuestion = query.rawQuestion,
                    payload = probeReply
                )
            } else {
                probesFail.incrementAndGet()
                maybeWriteDevStats(total)
                DnsWireCodec.buildTunnelResponse(
                    queryId = query.queryId,
                    requestFlags = query.flags,
                    rawQuestion = query.rawQuestion,
                    rcode = DnsResponseCode.NXDOMAIN
                )
            }
        }

        val rawTunnelIp = router.resolveTunnelIp(header.sessionIndex)
        val isDefaultIndex = rawTunnelIp == TurnDataplaneRouter.DEFAULT_CLIENT_IP
        val initialTargetIp = if (isDefaultIndex && activeDefaultDnsIp != 0) activeDefaultDnsIp else rawTunnelIp
        var session = sessionManager.getSession(initialTargetIp)
            ?: sessionManager.getOrCreateSession(initialTargetIp)
            ?: run {
                val miss = sessionMiss.incrementAndGet()
                if (miss <= 5 || miss % 50L == 0L) {
                    router.writeDevLog("DNS-ERR", "Unknown sessionIndex=0x${Integer.toHexString(header.sessionIndex)} resolvedIp=0x${Integer.toHexString(initialTargetIp)} (misses=$miss)")
                }
                return DnsWireCodec.buildTunnelResponse(
                    queryId = query.queryId,
                    requestFlags = query.flags,
                    rawQuestion = query.rawQuestion,
                    rcode = DnsResponseCode.REFUSED
                )
            }

        // Detect fresh client DNS stream (streamOffset=0, ackOffset=0): authenticate key & reset stream
        if (header.hasData && header.streamOffset == 0 && header.ackOffset == 0) {
            val firstFrame = extractFirstFrame(payload)
            if (firstFrame != null) {
                val matched = if (isDefaultIndex) {
                    sessionManager.findMatchingDnsSession(firstFrame)
                } else null
                if (matched != null && matched.tunnelIp != session.tunnelIp) {
                    logger.info("DNS default sessionIndex 0x{} matched key for tunnelIp=0x{}", Integer.toHexString(rawTunnelIp), Integer.toHexString(matched.tunnelIp))
                    activeDefaultDnsIp = matched.tunnelIp
                    session = matched
                }
                val switchedSession = matched != null && matched.tunnelIp != initialTargetIp
                if (session.dnsStream.currentAckOffset() > 0 || switchedSession) {
                    val probeView = BufferView.wrap(firstFrame.copyOf())
                    val plainLen = session.noiseSession.decryptReconnectCandidate(probeView, 0, firstFrame.size)
                    if (plainLen >= TurnMuxFrame.HEADER_SIZE) {
                        logger.info("DNS client session 0x{} reconnected (resetting dnsStream from ackOffset={})", Integer.toHexString(session.tunnelIp), session.dnsStream.currentAckOffset())
                        session.dnsStream.reset()
                        session.noiseSession.resetReplayWindow()
                        session.noiseSession.takeSessionResynced()
                    }
                }
            }
        }
        val tunnelIp = session.tunnelIp

        session.onDnsActivity(System.nanoTime())
        session.onClientTierReported(TransportTier.TIER_DNS_TUNNEL)

        val ingested = session.dnsStream.ingestInboundPacketWithTelem(payload)
        val rxSlotTelem = ingested?.slotTelemetry
        if (ingested != null) {
            val frames = ingested.frames
            for (cipherFrame in frames) {
                if (cipherFrame.size < NoiseTunnelSession.CRYPTO_OVERHEAD) continue
                session.totalBytesIn.addAndGet(cipherFrame.size.toLong())
                session.totalPacketsIn.incrementAndGet()

                val view = BufferView.wrap(cipherFrame)
                val plainLen = session.noiseSession.decryptInPlace(
                    buffer = view,
                    frameOffset = 0,
                    frameLen = cipherFrame.size
                )
                if (plainLen >= TurnMuxFrame.HEADER_SIZE) {
                    framesRx.incrementAndGet()
                    if (session.noiseSession.takeSessionResynced()) {
                        logger.info("DNS client session 0x{} resynced counter", Integer.toHexString(tunnelIp))
                        router.writeDevLog("DNS", "Client session 0x${Integer.toHexString(tunnelIp)} resynced Noise counter")
                        session.dnsStream.reset()
                    }
                    router.dispatchDecryptedFromDns(
                        session = session,
                        buffer = view,
                        plainOffset = NoiseTunnelSession.HEADER_SIZE,
                        plainLen = plainLen
                    )
                } else {
                    val fail = decryptFail.incrementAndGet()
                    if (fail <= 5 || fail % 50L == 0L) {
                        val hdrIdx = if (cipherFrame.size >= 12) BufferView.wrap(cipherFrame).getInt(0) else 0
                        val hdrCtr = if (cipherFrame.size >= 12) BufferView.wrap(cipherFrame).getLong(4) else -1L
                        logger.warn(
                            "DNS decrypt failed for ip=0x{} frameLen={} hdrIdx=0x{} ctr={} err={} (fails={})",
                            Integer.toHexString(tunnelIp),
                            cipherFrame.size,
                            Integer.toHexString(hdrIdx),
                            hdrCtr,
                            session.noiseSession.lastDecryptError,
                            fail
                        )
                        router.writeDevLog("DNS-ERR", "Decrypt failed for ip=0x${Integer.toHexString(tunnelIp)} frameLen=${cipherFrame.size} err=${session.noiseSession.lastDecryptError} (fails=$fail)")
                    }
                }
            }
        }

        val maxDownBytes = DnsWireCodec.maxDownlinkPayloadBytes(
            rawQuestionLen = query.rawQuestion.size,
            ednsPayloadSize = query.clientEdnsPayloadSize.coerceAtMost(DnsWireCodec.EDNS_OPT_PAYLOAD_SIZE)
        )
        val outPacket = session.dnsStream.buildOutboundPacket(
            maxTotalBytes = maxDownBytes,
            allowPoll = false,
            rxSlotTelem = rxSlotTelem
        )
        val finalOutPacket = if (outPacket != null) {
            downDataPkts.incrementAndGet()
            downDataBytes.addAndGet(outPacket.encodedPayload.size.toLong())
            outPacket
        } else if (header.hasData) {
            downAckPkts.incrementAndGet()
            // Send minimal 15B ACK-only payload so client advances its send window promptly
            session.dnsStream.buildOutboundPacket(
                maxTotalBytes = maxDownBytes,
                allowPoll = true,
                pollNonce = query.queryId
            )
        } else {
            null
        }
        lastClientSession = session

        val responsePayload = finalOutPacket?.encodedPayload ?: ByteArray(0)
        if (responsePayload.isNotEmpty()) {
            session.totalBytesOut.addAndGet(responsePayload.size.toLong())
            session.totalPacketsOut.incrementAndGet()
        }
        maybeWriteDevStats(total)

        return DnsWireCodec.buildTunnelResponse(
            queryId = query.queryId,
            requestFlags = query.flags,
            rawQuestion = query.rawQuestion,
            payload = responsePayload
        )
    }

    private fun extractFirstFrame(payload: ByteArray): ByteArray? {
        val payloadOffset = DnsMuxHeader.computePayloadOffset(payload) ?: return null
        if (payload.size < payloadOffset + 2 + NoiseTunnelSession.CRYPTO_OVERHEAD) return null
        val frameLen = ((payload[payloadOffset].toInt() and 0xFF) shl 8) or (payload[payloadOffset + 1].toInt() and 0xFF)
        if (frameLen < NoiseTunnelSession.CRYPTO_OVERHEAD || payload.size < payloadOffset + 2 + frameLen) return null
        return payload.copyOfRange(payloadOffset + 2, payloadOffset + 2 + frameLen)
    }

    private fun maybeWriteDevStats(total: Long) {
        val nowMs = System.currentTimeMillis()
        val prev = lastDevStatMs.get()
        if (nowMs - prev >= 2000L && lastDevStatMs.compareAndSet(prev, nowMs)) {
            val mux = lastClientSession?.dnsStream?.diagSnapshot()
            val downMux = if (mux != null) {
                ", downMux=(fresh=${mux.freshSent},retx=${mux.retxSent},inFlight=${mux.inFlightSegments},pending=${mux.pendingSendBytes}B)"
            } else ""
            val msg = "queries=$total, probesOk=${probesOk.get()}, probesFail=${probesFail.get()}, " +
                "framesRx=${framesRx.get()}, downDataPkts=${downDataPkts.get()}, downKB=${downDataBytes.get() / 1024}, " +
                "downAckPkts=${downAckPkts.get()}, sessionMiss=${sessionMiss.get()}, decryptFail=${decryptFail.get()}$downMux"
            logger.info("[DNS-STAT] {}", msg)
            router.writeDevLog("DNS-STAT", msg)
        }
    }
}
