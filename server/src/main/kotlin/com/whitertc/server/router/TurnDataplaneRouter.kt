package com.whitertc.server.router

import io.netty.buffer.Unpooled
import io.netty.channel.ChannelHandlerContext
import io.netty.channel.socket.DatagramPacket
import java.io.File
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.util.Collections
import java.util.LinkedHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.LockSupport
import kotlin.time.Clock
import kotlin.time.Instant
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.buffer.asBufferView
import com.whitertc.core.crypto.NoiseTunnelSession
import com.whitertc.core.protocol.CovertDtlsEngine
import com.whitertc.core.protocol.PortHandshakeState
import com.whitertc.core.protocol.Rfc7983Demux
import com.whitertc.core.protocol.Rfc7983PacketType
import com.whitertc.core.protocol.RtcpFeedbackEngine
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.protocol.TurnMuxFrame
import com.whitertc.core.protocol.TurnMuxTelemetryCodec
import com.whitertc.core.protocol.MediaTrackProfile
import com.whitertc.core.protocol.NetworkFlowHash
import com.whitertc.core.protocol.WebRtcMediaFramer
import com.whitertc.core.protocol.WebRtcMimicFramer
import com.whitertc.core.protocol.createIceBindingSuccess
import com.whitertc.core.reliability.TarotFecController
import com.whitertc.server.config.ServerConfig
import com.whitertc.server.session.ClientSession
import com.whitertc.server.session.ClientSessionManager
import com.whitertc.server.tun.TunDevice
import org.slf4j.LoggerFactory

class TurnDataplaneRouter(
    val config: ServerConfig,
    val tunDevice: TunDevice,
    val sessionManager: ClientSessionManager
) : AutoCloseable {

    private val logger = LoggerFactory.getLogger(TurnDataplaneRouter::class.java)
    private val isRunning = AtomicBoolean(false)
    private var tunReaderThread: Thread? = null
    private var rtcpTickerThread: Thread? = null

    private val probeFramer = WebRtcMediaFramer()
    private val stunSecretBytes = config.stunSecret.toByteArray(Charsets.UTF_8).copyOf(32)
    private val mimicFramer = WebRtcMimicFramer(noiseAeadKey = stunSecretBytes)

    private data class StunTxId(val hi: Long, val lo: Int) {
        companion object {
            fun fromBytes(bytes: ByteArray): StunTxId {
                var hi = 0L
                val hiLimit = minOf(bytes.size, 8)
                for (i in 0 until hiLimit) {
                    hi = (hi shl 8) or (bytes[i].toLong() and 0xFFL)
                }
                var lo = 0
                val loLimit = minOf(bytes.size, 12)
                for (i in 8 until loLimit) {
                    lo = (lo shl 8) or (bytes[i].toInt() and 0xFF)
                }
                return StunTxId(hi, lo)
            }
        }
    }

    // Bounded STUN transaction ID replay cache (LRU 2048 entries)
    private val recentStunTransactions = Collections.newSetFromMap(
        object : LinkedHashMap<StunTxId, Boolean>(256, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<StunTxId, Boolean>?): Boolean {
                return size > 2048
            }
        }
    )

    val bytesIn = AtomicLong(0)
    val bytesOut = AtomicLong(0)
    val packetsIn = AtomicLong(0)
    val packetsOut = AtomicLong(0)
    // DIAG (Phase 0): per-path downlink send counters, indexed by pathId (max 32).
    private val diagPathDnSends = LongArray(32)
    private val diagPathDnFalls = LongArray(32) // schedulePacket null -> fallback pickEndpoint
    @Volatile private var diagNextLogNanos = 0L
    @Volatile private var diagPrevBytesOut = 0L

    private val devLogFile by lazy {
        if (config.devMode) {
            val file = File(config.devLogPath)
            file.parentFile?.mkdirs()
            file
        } else null
    }
    private val devLogLock = Any()
    private var devLogWriteCounter = 0

    fun writeDevLog(tag: String, msg: String) {
        if (!config.devMode) return
        val file = devLogFile ?: return
        val timestamp = Clock.System.now().toString()
        val line = "[$timestamp] [$tag] $msg\n"
        synchronized(devLogLock) {
            try {
                FileOutputStream(file, true).use { fos ->
                    fos.write(line.toByteArray(Charsets.UTF_8))
                }
                if (++devLogWriteCounter % 200 == 0) {
                    rotateDevLogIfNeeded(file)
                }
            } catch (_: Throwable) {
                // Ignore log write exceptions to protect dataplane latency
            }
        }
    }

    private fun rotateDevLogIfNeeded(file: File) {
        try {
            if (file.exists() && file.length() > 10 * 1024 * 1024L) { // 10 MB limit
                val backup = File("${file.absolutePath}.1")
                backup.delete()
                file.renameTo(backup)
            }
        } catch (_: Throwable) {}
    }

    companion object {
        const val BUFFER_HEADROOM = 80
        const val IP_PAYLOAD_OFFSET = BUFFER_HEADROOM + TurnMuxFrame.HEADER_SIZE
        const val DEFAULT_CLIENT_IP: Int = 0x0A080002 // 10.8.0.2
        const val NOMINAL_RTCP_INTERVAL_MS = 1000L

        /**
         * Calculates the next RTCP feedback loop delay according to RFC 3550 Section 6.2/6.3
         * and libwebrtc rtcp_sender.cc: varied randomly over [0.5, 1.5] times the nominal interval
         * to eliminate deterministic periodicity and avoid unintended synchronization.
         */
        fun calculateNextRtcpIntervalMs(nominalMs: Long = NOMINAL_RTCP_INTERVAL_MS): Long {
            val minInterval = nominalMs.coerceAtLeast(5L)
            val low = (minInterval / 2L).coerceAtLeast(5L)
            val high = (minInterval * 3L) / 2L
            return low + kotlin.random.Random.nextLong(0, (high - low + 1L).coerceAtLeast(1L))
        }
    }

    fun start() {
        if (isRunning.getAndSet(true)) return
        logger.info("Starting TurnDataplaneRouter on interface ${tunDevice.interfaceName}")
        if (config.devMode) {
            writeDevLog("STARTUP", "TurnDataplaneRouter started (devMode=true, devLogPath=${config.devLogPath}, tun=${tunDevice.interfaceName}, ports=${config.listenPorts.size})")
        }

        tunReaderThread = Thread({
            runTunToNettyLoop()
        }, "tun-reader-worker").apply {
            isDaemon = true
            start()
        }
        rtcpTickerThread = Thread({
            while (isRunning.get()) {
                try {
                    Thread.sleep(calculateNextRtcpIntervalMs())
                    val nowWallMs = System.currentTimeMillis()
                    val nowMonoNanos = System.nanoTime()
                    sessionManager.cleanupStaleSessions(60_000_000_000L)
                    for (session in sessionManager.allSessions) {
                        val primaryEndpoint = session.endpoints.firstOrNull {
                            it.isWebRtcMimic && it.dtlsEngine.state.get() == PortHandshakeState.SRTP_ACTIVE
                        } ?: continue
                        val rtcp = primaryEndpoint.rtcpEngine ?: continue
                        val framer = session.mimicFramerForPort(primaryEndpoint.portIndex)
                        val compoundSrtcp = rtcp.buildCompoundSrtcpPacket(
                            nowWallMs = nowWallMs,
                            nowMonoNanos = nowMonoNanos,
                            currentRtpTimestamp = framer.currentRtpTimestamp
                        )
                        if (compoundSrtcp != null && primaryEndpoint.ctx.channel().isActive) {
                            bytesOut.addAndGet(compoundSrtcp.size.toLong())
                            packetsOut.incrementAndGet()
                            primaryEndpoint.ctx.writeAndFlush(DatagramPacket(Unpooled.wrappedBuffer(compoundSrtcp), primaryEndpoint.address))
                        }
                    }
                } catch (_: InterruptedException) {
                    break
                } catch (e: Exception) {
                    logger.debug("Error in rtcp ticker: {}", e.message)
                }
            }
        }, "rtcp-ticker").apply {
            isDaemon = true
            start()
        }
    }

    fun processInboundPacket(ctx: ChannelHandlerContext, msg: DatagramPacket) {
        val buf = msg.content()
        val readable = buf.readableBytes()
        if (readable < 1) return

        val nioBuf = buf.nioBuffer()
        val b0 = nioBuf.get(nioBuf.position()).toInt() and 0xFF

        // RFC 7983 First-Octet Demultiplexing:
        // 0..3: STUN (RFC 5389 / RFC 8489 ICE-Lite)
        // 20..25: DTLS (RFC 6347 Covert-DTLS 1.2 handshake)
        // 128..191 with PT 192..223: SRTCP (RFC 7714 compound SR + TWCC feedback)
        // 128..191 with PT < 192: SRTP (RFC 7714 WebRTC VP8 / Opus mimicry)
        // 64..127: TURN ChannelData (legacy fallback)
        when (Rfc7983Demux.classify(nioBuf.asBufferView(), nioBuf.position(), readable)) {
            Rfc7983PacketType.STUN -> {
                handleInboundStun(ctx, msg, nioBuf, readable)
            }
            Rfc7983PacketType.DTLS -> {
                handleInboundDtls(ctx, msg, nioBuf, readable)
            }
            Rfc7983PacketType.SRTCP -> {
                handleInboundSrtcp(ctx, msg, nioBuf, readable)
            }
            Rfc7983PacketType.SRTP -> {
                handleInboundRtpOrMimic(ctx, msg, nioBuf, readable)
            }
            Rfc7983PacketType.UNKNOWN -> {
                if (b0 in 64..127) {
                    handleInboundLegacy(ctx, msg, nioBuf, readable)
                }
            }
        }
    }

    private fun handleInboundDtls(
        ctx: ChannelHandlerContext,
        msg: DatagramPacket,
        nioBuf: ByteBuffer,
        readable: Int
    ) {
        bytesIn.addAndGet(readable.toLong())
        packetsIn.incrementAndGet()

        val session = sessionManager.getSessionByEndpoint(msg.sender())
            ?: return
        session.registerOrUpdateEndpoint(ctx, msg.sender(), hasChannelData = false, isWebRtcMimic = true)
        val endpoint = session.endpoints.firstOrNull { it.address == msg.sender() } ?: return

        val arr = ByteArray(readable)
        val pos = nioBuf.position()
        nioBuf.get(arr, 0, readable)
        nioBuf.position(pos)

        val responseFlight = endpoint.dtlsEngine.processInboundDtlsPacket(arr, 0, readable)
        if (responseFlight != null) {
            bytesOut.addAndGet(responseFlight.size.toLong())
            packetsOut.incrementAndGet()
            ctx.writeAndFlush(DatagramPacket(Unpooled.wrappedBuffer(responseFlight), msg.sender()))
            logger.debug("[DTLS] Sent response flight (len={}) to {} on local port {}",
                responseFlight.size, msg.sender(), (ctx.channel().localAddress() as? InetSocketAddress)?.port)
        }

        if (endpoint.dtlsEngine.state.get() == PortHandshakeState.SRTP_ACTIVE && endpoint.rtcpEngine == null) {
            val keys = endpoint.dtlsEngine.exportedKeys
            if (keys != null) {
                val framer = session.mimicFramerForPort(endpoint.portIndex)
                val profile = session.resolveCodecProfile(endpoint.portIndex)
                val isAudio = !profile.isVideoVp8
                val ssrc = if (isAudio) framer.audioSsrc else framer.videoSsrc
                val clockRate = profile.clockRateHz

                endpoint.rtcpEngine = RtcpFeedbackEngine(
                    localSsrc = ssrc,
                    remoteSsrc = 0,
                    rtpClockRateHz = clockRate,
                    srtpKey = keys.serverWriteKey,
                    srtpSalt = keys.serverWriteSalt,
                    cname = "wp-server-${(ssrc.toLong() and 0xFFFFFFFFL).toString(16)}",
                    inboundSrtpKey = keys.clientWriteKey,
                    inboundSrtpSalt = keys.clientWriteSalt
                ).apply {
                    if (!isAudio) {
                        onPliReceived = {
                            framer.requestKeyFrame()
                        }
                    }
                    onNackReceived = { lostPacketIds ->
                        session.scheduler.onTelemetryFeedback(
                            pathId = endpoint.portIndex,
                            sampleOwdUs = 0L,
                            deliveredBps = 0.0,
                            lostPkts = lostPacketIds.size,
                            totalPkts = lostPacketIds.size + 1
                        )
                    }
                }
                logger.info("[DTLS] Port handshake complete for {}: state=SRTP_ACTIVE (isAudio={}, ssrc=0x{}, clockRate={})",
                    msg.sender(), isAudio, Integer.toHexString(ssrc), clockRate)
            }
        } else if (endpoint.dtlsEngine.state.get() == PortHandshakeState.FAILED) {
            logger.warn("[DTLS] Port handshake failed for {}: engine state=FAILED", msg.sender())
        }
    }

    private fun handleInboundSrtcp(
        ctx: ChannelHandlerContext,
        msg: DatagramPacket,
        nioBuf: ByteBuffer,
        readable: Int
    ) {
        bytesIn.addAndGet(readable.toLong())
        packetsIn.incrementAndGet()

        val session = sessionManager.getSessionByEndpoint(msg.sender()) ?: return
        val endpoint = session.endpoints.firstOrNull { it.address == msg.sender() } ?: return
        val rtcp = endpoint.rtcpEngine ?: return

        rtcp.processInboundSrtcpPacket(nioBuf.asBufferView(), nioBuf.position(), readable, System.nanoTime())
    }

    private fun handleInboundStun(
        ctx: ChannelHandlerContext,
        msg: DatagramPacket,
        nioBuf: ByteBuffer,
        readable: Int
    ) {
        if (readable < 20) return
        val pos = nioBuf.position()

        // 1. Check Magic Cookie (0x2112A442) at offset 4..7
        val magicCookie = nioBuf.getInt(pos + 4)
        if (magicCookie != StunCodec.MAGIC_COOKIE) {
            return // Not standard RFC 5389 STUN -> silent drop
        }

        val bufView = nioBuf.asBufferView()

        // 2. Parse STUN message
        val stunMsg = try {
            StunCodec.decodeMessage(bufView, pos, readable)
        } catch (_: Exception) {
            null
        } ?: return

        // 3. Verify STUN Binding Request (0x0001)
        if (stunMsg.messageType != StunCodec.BINDING_REQUEST) {
            return // Only ICE Binding Requests allowed
        }

        // 4. Verify MESSAGE-INTEGRITY (HMAC-SHA1) with known endpoint secret, shared server secret, or registered client secret
        val matchedClient = sessionManager.verifyStunClient(
            sender = msg.sender(),
            bufView = bufView,
            pos = pos,
            readable = readable,
            defaultStunSecret = stunSecretBytes,
            defaultClientIp = DEFAULT_CLIENT_IP
        )

        if (matchedClient == null) {
            if (logger.isWarnEnabled) {
                val miAttr = stunMsg.getAttribute(StunCodec.ATTR_MESSAGE_INTEGRITY) as? StunCodec.StunAttribute.MessageIntegrity
                logger.warn("STUN Binding Request failed MESSAGE-INTEGRITY from {}: keyLen={}, miHex={}",
                    msg.sender(), stunSecretBytes.size, miAttr?.hmac?.joinToString("") { "%02x".format(it) })
            }
            return // Silent drop (anti-probing)
        }

        val (tunnelIp, effectiveSecret) = matchedClient

        // 5. Verify FINGERPRINT (CRC32) if present
        if (stunMsg.getAttribute(StunCodec.ATTR_FINGERPRINT) != null) {
            if (!StunCodec.verifyFingerprint(bufView, pos, readable)) {
                logger.debug("STUN Binding Request failed FINGERPRINT from {}", msg.sender())
                return // Silent drop
            }
        }

        // 6. Anti-replay check on 96-bit Transaction ID (defeat TSPU replay probes)
        val txId = StunTxId.fromBytes(stunMsg.transactionId)
        val isNew = synchronized(recentStunTransactions) {
            recentStunTransactions.add(txId)
        }
        if (!isNew) {
            logger.debug("Replayed STUN Binding Request {} from {} silently dropped", txId, msg.sender())
            return // Silent drop (anti-replay)
        }

        // 7. Legitimate client handshake: authorize 5-tuple
        bytesIn.addAndGet(readable.toLong())
        packetsIn.incrementAndGet()

        val session = sessionManager.getOrCreateSession(tunnelIp) ?: return
        val isNewEndpoint = session.registerOrUpdateEndpoint(ctx, msg.sender(), hasChannelData = false, isWebRtcMimic = true)
        val endpoint = session.endpoints.firstOrNull { it.address == msg.sender() }
        endpoint?.dtlsEngine?.onStunBindingValidated()

        // 8. Reply with STUN Binding Success Response containing XOR-MAPPED-ADDRESS
        val respBytes = StunCodec.createIceBindingSuccess(
            transactionId = stunMsg.transactionId,
            clientAddress = msg.sender(),
            serverIcePwd = effectiveSecret
        )
        ctx.writeAndFlush(DatagramPacket(Unpooled.wrappedBuffer(respBytes), msg.sender()), ctx.voidPromise())
        val localPort = (ctx.channel().localAddress() as? InetSocketAddress)?.port
        val clientIpStr = ClientSessionManager.intToIp(tunnelIp)
        if (config.devMode) {
            logger.info("[STUN] ICE-Lite handshake success for {} (tunnelIp={}) on local port {}",
                msg.sender(), clientIpStr, localPort)
            writeDevLog("STUN", "ICE-Lite handshake success for ${msg.sender()} (tunnelIp=$clientIpStr) on local port $localPort")
        } else if (isNewEndpoint) {
            logger.info("[STUN] ICE-Lite handshake success for {} (tunnelIp={}) on local port {}",
                msg.sender(), clientIpStr, localPort)
        } else {
            logger.debug("[STUN] ICE-Lite keepalive success for {} (tunnelIp={}) on local port {}",
                msg.sender(), clientIpStr, localPort)
        }
    }

    private fun tryHandleBalancedSrtpChunk(
        msg: DatagramPacket,
        bufView: BufferView,
        offset: Int,
        readable: Int
    ): Boolean {
        val chunk = mimicFramer.unframeSrtpPacket(bufView, offset, readable) ?: return false
        bytesIn.addAndGet(readable.toLong())
        packetsIn.incrementAndGet()

        val session = sessionManager.getSessionByEndpoint(msg.sender())
            ?: sessionManager.getSession(DEFAULT_CLIENT_IP)
        val endpoint = session?.endpoints?.firstOrNull { it.address == msg.sender() }
        endpoint?.rtcpEngine?.onRtpPacketReceived(
            senderSsrc = chunk.senderSsrc,
            rtpSeq = chunk.rtpSeq,
            rtpTimestamp = chunk.rtpTimestamp,
            twccSeq = chunk.twccSeq,
            arrivalNanos = System.nanoTime()
        )

        val payload = chunk.slicePayload
        var readPos = 0
        while (readPos + 2 <= payload.size) {
            val pktLen = ((payload[readPos].toInt() and 0xFF) shl 8) or (payload[readPos + 1].toInt() and 0xFF)
            if (pktLen <= 0 || readPos + 2 + pktLen > payload.size) break
            val innerPkt = payload.copyOfRange(readPos + 2, readPos + 2 + pktLen)
            if (session != null && session.tunnelIp != DEFAULT_CLIENT_IP) {
                StatelessNat44.translateSourceIp(
                    buffer = BufferView.wrap(innerPkt),
                    ipOffset = 0,
                    totalPacketLen = innerPkt.size,
                    oldIp = DEFAULT_CLIENT_IP,
                    newIp = session.tunnelIp
                )
            }
            tunDevice.writePacket(ByteBuffer.wrap(innerPkt), innerPkt.size)
            readPos += 2 + pktLen
        }
        return true
    }

    private fun handleInboundRtpOrMimic(
        ctx: ChannelHandlerContext,
        msg: DatagramPacket,
        nioBuf: ByteBuffer,
        readable: Int
    ) {
        val bufView = nioBuf.asBufferView()
        val startPos = nioBuf.position()

        // 1. Direct WebRTC VP8/Opus cleartext framing + NoiseTunnelSession (fast path: zero trial crypto)
        val mimicDeframed = mimicFramer.deframePacket(bufView, startPos, readable)
        if (mimicDeframed != null) {
            val cipherSlice = mimicDeframed.payload
            if (cipherSlice.capacity() < 1) return

            val aadOffset = startPos
            val aadLen = mimicDeframed.headerLen
            val cipherOffset = startPos + aadLen

            if (TarotFecController.isParityPacket(cipherSlice)) {
                bytesIn.addAndGet(readable.toLong())
                packetsIn.incrementAndGet()
                val session = sessionManager.getSessionByEndpoint(msg.sender())
                    ?: sessionManager.getSession(DEFAULT_CLIENT_IP)
                    ?: return
                session.registerOrUpdateEndpoint(ctx, msg.sender(), hasChannelData = false, isWebRtcMimic = true)

                val recoveredList = session.fecController.onIncomingParityPacket(cipherSlice)
                for (recovered in recoveredList) {
                    val recoveredCipher = recovered.bufferView
                    val plainLen = session.noiseSession.decryptInPlace(
                        buffer = recoveredCipher,
                        frameOffset = 0,
                        frameLen = recoveredCipher.capacity()
                    )
                    if (plainLen > 0) {
                        dispatchDecryptedFromDns(
                            session = session,
                            buffer = recoveredCipher,
                            plainOffset = NoiseTunnelSession.HEADER_SIZE,
                            plainLen = plainLen
                        )
                    }
                }
                return
            }

            if (cipherSlice.capacity() >= NoiseTunnelSession.CRYPTO_OVERHEAD) {
                val sessionIndex = cipherSlice.getInt(0)
                val tunnelIp = resolveTunnelIp(sessionIndex)

                val session = sessionManager.getSessionByEndpoint(msg.sender())
                    ?: sessionManager.getSession(tunnelIp)
                    ?: sessionManager.getOrCreateSession(tunnelIp)

                if (session != null) {
                    val seq = cipherSlice.getLong(4)

                    val plainLen = session.noiseSession.decryptInPlace(
                        buffer = bufView,
                        frameOffset = cipherOffset,
                        frameLen = cipherSlice.capacity(),
                        aadOffset = aadOffset,
                        aadLen = aadLen
                    )

                    if (plainLen > 0) {
                        session.fecController.onIncomingDataPacket(seq, cipherSlice)
                        bytesIn.addAndGet(readable.toLong())
                        packetsIn.incrementAndGet()
                        if (session.noiseSession.takeSessionResynced()) {
                            logger.info("Client session 0x${Integer.toHexString(tunnelIp)} resynchronized counter to $seq. Resetting FEC state and purging stale endpoints.")
                            session.fecController.reset()
                            session.resetObservedCodecMode()
                            session.retainSessionEndpointsOnResync(msg.sender())
                        }
                        val endpoint = session.endpoints.firstOrNull { it.address == msg.sender() }
                        endpoint?.let { session.onMimicCodecObserved(it.portIndex, mimicDeframed.isAudio) }
                        endpoint?.rtcpEngine?.onRtpPacketReceived(
                            senderSsrc = mimicDeframed.ssrc,
                            rtpSeq = mimicDeframed.rtpSeq,
                            rtpTimestamp = mimicDeframed.rtpTimestamp,
                            twccSeq = if (mimicDeframed.twccSeq >= 0) mimicDeframed.twccSeq else mimicDeframed.rtpSeq,
                            arrivalNanos = System.nanoTime()
                        )
                        session.registerOrUpdateEndpoint(ctx, msg.sender(), hasChannelData = false, isWebRtcMimic = true)
                        session.totalBytesIn.addAndGet(readable.toLong())
                        session.totalPacketsIn.incrementAndGet()

                        dispatchDecryptedFromDns(
                            session = session,
                            buffer = bufView,
                            plainOffset = cipherOffset + NoiseTunnelSession.HEADER_SIZE,
                            plainLen = plainLen
                        )
                        return
                    } else if (tryHandleBalancedSrtpChunk(msg, bufView, startPos, readable)) {
                        return
                    } else if (plainLen == NoiseTunnelSession.ERR_REPLAY) {
                        bytesIn.addAndGet(readable.toLong())
                        packetsIn.incrementAndGet()
                        logger.debug("Anti-replay duplicate drop: seq={} from {}", seq, msg.sender())
                        return
                    } else {
                        logger.debug(
                            "Server decrypt failed: code={}, error='{}', seq={}, cipherLen={} from {}",
                            plainLen,
                            session.noiseSession.lastDecryptError,
                            seq,
                            cipherSlice.capacity(),
                            msg.sender()
                        )
                        if (config.devMode) {
                            writeDevLog("CIPHER-WARN", "Decrypt failed: code=$plainLen error='${session.noiseSession.lastDecryptError}' seq=$seq cipherLen=${cipherSlice.capacity()} from ${msg.sender()}")
                        }
                        return
                    }
                }
            }
        }

        // 2. Fallback to single-pass balanced video batch SRTP deframing
        if (tryHandleBalancedSrtpChunk(msg, bufView, startPos, readable)) {
            return
        }

        // 3. Fallback to legacy framing if packet was not VP8/Opus mimicry
        handleInboundLegacy(ctx, msg, nioBuf, readable)
    }

    private fun handleInboundLegacy(
        ctx: ChannelHandlerContext,
        msg: DatagramPacket,
        nioBuf: ByteBuffer,
        readable: Int
    ) {
        val deframed = probeFramer.deframePacket(nioBuf.asBufferView()) ?: return

        bytesIn.addAndGet(readable.toLong())
        packetsIn.incrementAndGet()

        val cipherSlice = deframed.payloadView
        if (cipherSlice.capacity() < 1) return

        if (TarotFecController.isParityPacket(cipherSlice)) {
            val session = sessionManager.getSessionByEndpoint(msg.sender())
                ?: sessionManager.getSession(DEFAULT_CLIENT_IP)
                ?: return
            session.registerOrUpdateEndpoint(ctx, msg.sender(), deframed.hasChannelData, isWebRtcMimic = false)

            val recoveredList = session.fecController.onIncomingParityPacket(cipherSlice)
            for (recovered in recoveredList) {
                val recoveredCipher = recovered.bufferView
                val plainLen = session.noiseSession.decryptInPlace(
                    buffer = recoveredCipher,
                    frameOffset = 0,
                    frameLen = recoveredCipher.capacity()
                )
                if (plainLen > 0) {
                    dispatchDecryptedFromDns(
                        session = session,
                        buffer = recoveredCipher,
                        plainOffset = NoiseTunnelSession.HEADER_SIZE,
                        plainLen = plainLen
                    )
                } else {
                    logger.warn("Server FEC recovered decrypt failed: code={}, error='{}'", plainLen, session.noiseSession.lastDecryptError)
                }
            }
            return
        }

        if (cipherSlice.capacity() < NoiseTunnelSession.CRYPTO_OVERHEAD) return

        val sessionIndex = cipherSlice.getInt(0)
        val tunnelIp = resolveTunnelIp(sessionIndex)

        val session = sessionManager.getSessionByEndpoint(msg.sender())
            ?: sessionManager.getSession(tunnelIp)
            ?: sessionManager.getOrCreateSession(tunnelIp)
            ?: return

        val seq = cipherSlice.getLong(4)
        session.fecController.onIncomingDataPacket(seq, cipherSlice)

        val plainLen = session.noiseSession.decryptInPlace(
            buffer = cipherSlice,
            frameOffset = 0,
            frameLen = cipherSlice.capacity()
        )

        if (plainLen > 0) {
            session.registerOrUpdateEndpoint(ctx, msg.sender(), deframed.hasChannelData, isWebRtcMimic = false)
            session.totalBytesIn.addAndGet(readable.toLong())
            session.totalPacketsIn.incrementAndGet()

            if (session.noiseSession.takeSessionResynced()) {
                logger.info("Client session 0x${Integer.toHexString(tunnelIp)} resynchronized counter to $seq. Resetting FEC state and purging stale endpoints.")
                session.fecController.reset()
                session.retainOnlyEndpoint(msg.sender())
            }
            dispatchDecryptedFromDns(
                session = session,
                buffer = cipherSlice,
                plainOffset = NoiseTunnelSession.HEADER_SIZE,
                plainLen = plainLen
            )
        } else if (plainLen == NoiseTunnelSession.ERR_REPLAY) {
            logger.debug(
                "Anti-replay duplicate drop: seq={} from {}",
                seq,
                msg.sender()
            )
        } else {
            logger.debug(
                "Server decrypt failed: code={}, error='{}', seq={}, cipherLen={} from {}",
                plainLen,
                session.noiseSession.lastDecryptError,
                seq,
                cipherSlice.capacity(),
                msg.sender()
            )
        }
    }

    internal fun dispatchDecryptedFromDns(
        session: ClientSession,
        buffer: BufferView,
        plainOffset: Int,
        plainLen: Int
    ) {
        if (plainLen < TurnMuxFrame.HEADER_SIZE) return
        val header = TurnMuxFrame.readHeader(buffer, plainOffset)
        header.transportTier?.let { session.onClientTierReported(it) }

        session.subpathTracker.onPacketReceived(
            pathId = header.pathId,
            pathSeqNum = header.pathSeqNum,
            timestamp100us = header.timestamp100us.toShort(),
            bytes = plainLen
        )

        when (header.frameType) {
            TurnMuxFrame.TYPE_L3_DATAGRAM -> {
                val ipPayloadLen = plainLen - TurnMuxFrame.HEADER_SIZE
                val ipSlice = buffer.slice(plainOffset + TurnMuxFrame.HEADER_SIZE, ipPayloadLen)
                session.scheduler.recordIncomingPacket(ipSlice, 0, ipPayloadLen, header.pathId)

                if (isAntiSpoofingValid(ipSlice, ipPayloadLen, session.tunnelIp)) {
                    val isIpv4 = ipPayloadLen >= 20 && ((ipSlice.get(0).toInt() ushr 4) and 0x0F) == 4
                    if (isIpv4) {
                        val srcIp = ipSlice.getInt(12)
                        if (srcIp != session.tunnelIp) {
                            StatelessNat44.translateSourceIp(
                                buffer = ipSlice,
                                ipOffset = 0,
                                totalPacketLen = ipPayloadLen,
                                oldIp = srcIp,
                                newIp = session.tunnelIp
                            )
                        }
                    }
                    try {
                        tunDevice.writePacket(ipSlice.nioBuffer, ipPayloadLen)
                    } catch (e: Exception) {
                        logger.warn("Failed to write packet to TUN: {}", e.message)
                    }
                }
            }
            TurnMuxFrame.TYPE_TELEM_FEEDBACK -> {
                val telemLen = plainLen - TurnMuxFrame.HEADER_SIZE
                val reports = TurnMuxTelemetryCodec.decode(buffer, plainOffset + TurnMuxFrame.HEADER_SIZE, telemLen)
                for (r in reports) {
                    session.scheduler.onTelemetryFeedback(
                        pathId = r.pathId,
                        sampleOwdUs = r.sampleOwdUs,
                        deliveredBps = r.deliveredBps,
                        lostPkts = r.lostPkts,
                        totalPkts = r.totalPkts
                    )
                }
            }
            TurnMuxFrame.TYPE_CHAFF_HEARTBEAT -> {
                enqueueDnsHeartbeatReply(session)
                if (config.devMode) {
                    writeDevLog("DNS-HB", "Received DNS heartbeat from tunnelIp=0x${Integer.toHexString(session.tunnelIp)}, queued reply")
                }
            }
            TurnMuxFrame.TYPE_STREAM_DATA, TurnMuxFrame.TYPE_STREAM_CTRL -> {}
        }
    }

    private fun enqueueDnsHeartbeatReply(session: ClientSession) {
        val buf = BufferView.allocate(BUFFER_HEADROOM + TurnMuxFrame.HEADER_SIZE + 16)
        TurnMuxFrame.writeHeader(
            buffer = buf,
            offset = BUFFER_HEADROOM,
            frameType = TurnMuxFrame.TYPE_CHAFF_HEARTBEAT,
            pathId = 0,
            timestamp100us = TurnMuxFrame.nowTimestamp100us(),
            pathSeqNum = 0L,
            streamOrFlowId = 0,
            flagsOrReserved = TurnMuxFrame.encodeFlags(session.activeTier),
            seqOrOffset = 0L
        )
        val cipherLen = session.noiseSession.encryptInPlace(
            buffer = buf,
            payloadOffset = BUFFER_HEADROOM,
            payloadLen = TurnMuxFrame.HEADER_SIZE
        )
        val cipherOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE
        val cipherBytes = ByteArray(cipherLen)
        buf.getBytes(cipherOffset, cipherBytes, 0, cipherLen)
        session.dnsStream.enqueueFrame(cipherBytes)
    }

    internal fun resolveTunnelIp(sessionIndex: Int): Int {
        val subnetPrefix = 0x0A080000
        val isSubnet10_8 = (sessionIndex and 0xFFFFFF00.toInt()) == subnetPrefix
        val host = sessionIndex and 0xFF
        if (isSubnet10_8 && host in 2..254) {
            return sessionIndex
        }
        if (sessionIndex in 2..254) {
            return subnetPrefix or sessionIndex
        }
        return DEFAULT_CLIENT_IP
    }

    private fun isAntiSpoofingValid(plainSlice: BufferView, plainLen: Int, tunnelIp: Int): Boolean {
        if (plainLen >= 20) {
            val version = (plainSlice.get(0).toInt() ushr 4) and 0x0F
            if (version == 4) {
                val srcIp = plainSlice.getInt(12)
                // Legitimate client packet using assigned tunnel IP or standard default client IP (translated by StatelessNat44)
                if (srcIp == tunnelIp || srcIp == DEFAULT_CLIENT_IP) {
                    return true
                }
                val isTunnelSubnet = (srcIp and 0xFFFFFF00.toInt()) == (tunnelIp and 0xFFFFFF00.toInt())
                if (isTunnelSubnet) {
                    logger.warn(
                        "Anti-spoofing drop: packet src IP 0x{} impersonates tunnel subnet but does not match session tunnel IP 0x{}",
                        Integer.toHexString(srcIp),
                        Integer.toHexString(tunnelIp)
                    )
                    return false
                }
                val isPrivate = ((srcIp ushr 24) and 0xFF) == 10 || // 10.0.0.0/8
                        (((srcIp ushr 20) and 0xFFF) == 0xAC1) || // 172.16.0.0/12
                        (((srcIp ushr 16) and 0xFFFF) == 0xC0A8) || // 192.168.0.0/16
                        (((srcIp ushr 22) and 0x3FF) == 0x190) // 100.64.0.0/10 (CGNAT)
                if (!isPrivate) {
                    logger.warn(
                        "Anti-spoofing drop: packet src IP 0x{} does not match session tunnel IP 0x{}",
                        Integer.toHexString(srcIp),
                        Integer.toHexString(tunnelIp)
                    )
                    return false
                }
            }
        }
        return true
    }

    private fun sendUdpPacket(
        ctx: ChannelHandlerContext,
        address: InetSocketAddress,
        slice: ByteBuffer
    ) {
        val byteBuf = ctx.alloc().ioBuffer(slice.remaining())
        byteBuf.writeBytes(slice)
        ctx.writeAndFlush(DatagramPacket(byteBuf, address), ctx.voidPromise())
    }

    private fun runTunToNettyLoop() {
        val tunBuffer = ByteBuffer.allocateDirect(config.mtu + 1024)
        val telemBuffer = ByteBuffer.allocateDirect(4096)

        while (isRunning.get()) {
            tunBuffer.clear()
            tunBuffer.position(IP_PAYLOAD_OFFSET)
            tunBuffer.limit(IP_PAYLOAD_OFFSET + config.mtu)

            val readBytes = try {
                tunDevice.readPacket(tunBuffer)
            } catch (e: Exception) {
                if (isRunning.get()) {
                    logger.error("Error reading from TUN device", e)
                }
                -1
            }

            if (readBytes <= 0) {
                if (!isRunning.get() || readBytes < 0) break
                tunDevice.awaitReadable(100)
                continue
            }
            tunBuffer.limit(tunBuffer.capacity())

            bytesOut.addAndGet(readBytes.toLong())
            packetsOut.incrementAndGet()

            try {
            val dstIp = if (readBytes >= 20) {
                tunBuffer.getInt(IP_PAYLOAD_OFFSET + 16)
            } else {
                DEFAULT_CLIENT_IP
            }

            val session = sessionManager.getSession(dstIp) ?: sessionManager.getSession(DEFAULT_CLIENT_IP)
            if (session != null && session.isDnsActive) {
                if (readBytes >= 20 && session.tunnelIp != DEFAULT_CLIENT_IP && dstIp == session.tunnelIp) {
                    StatelessNat44.translateDestIp(
                        buffer = tunBuffer.asBufferView(),
                        ipOffset = IP_PAYLOAD_OFFSET,
                        totalPacketLen = readBytes,
                        oldIp = session.tunnelIp,
                        newIp = DEFAULT_CLIENT_IP
                    )
                }
                val flowHash = NetworkFlowHash.computeFiveTupleHash(
                    tunBuffer.asBufferView(),
                    IP_PAYLOAD_OFFSET,
                    readBytes
                )
                TurnMuxFrame.writeHeader(
                    buffer = tunBuffer.asBufferView(),
                    offset = BUFFER_HEADROOM,
                    frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                    pathId = 0,
                    timestamp100us = TurnMuxFrame.nowTimestamp100us(),
                    pathSeqNum = 0L,
                    streamOrFlowId = flowHash,
                    flagsOrReserved = TurnMuxFrame.encodeFlags(session.activeTier),
                    seqOrOffset = 0L
                )
                val totalPlainLen = TurnMuxFrame.HEADER_SIZE + readBytes
                val tunView = tunBuffer.asBufferView()
                val cipherLen = session.noiseSession.encryptInPlace(
                    buffer = tunView,
                    payloadOffset = BUFFER_HEADROOM,
                    payloadLen = totalPlainLen
                )
                val cipherOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE
                val cipherBytes = ByteArray(cipherLen)
                tunView.getBytes(cipherOffset, cipherBytes, 0, cipherLen)
                session.dnsStream.enqueueFrame(cipherBytes)
                session.totalBytesOut.addAndGet(cipherLen.toLong())
                session.totalPacketsOut.incrementAndGet()
                continue
            }

            if (session != null && session.endpoints.isNotEmpty()) {

                if (readBytes >= 20 && session.tunnelIp != DEFAULT_CLIENT_IP && dstIp == session.tunnelIp) {
                    StatelessNat44.translateDestIp(
                        buffer = tunBuffer.asBufferView(),
                        ipOffset = IP_PAYLOAD_OFFSET,
                        totalPacketLen = readBytes,
                        oldIp = session.tunnelIp,
                        newIp = DEFAULT_CLIENT_IP
                    )
                }

                while (true) {
                    val pacingWaitNs = session.scheduler.getPacingWaitNanos(System.nanoTime(), readBytes)
                    if (pacingWaitNs <= 0L) break
                    val boundedWaitNs = pacingWaitNs.coerceAtMost(10_000_000L)
                    LockSupport.parkNanos(boundedWaitNs)
                    session.scheduler.recordPacingSleep(boundedWaitNs)
                }

                val scheduled = session.schedulePacket(
                    buf = tunBuffer,
                    offset = IP_PAYLOAD_OFFSET,
                    pktLenBytes = readBytes
                )

                val endpoint = scheduled?.first ?: session.pickEndpoint(readBytes)
                val decision = scheduled?.second

                if (scheduled == null && endpoint != null) {
                    val fallbackPathId = session.endpoints.indexOf(endpoint).coerceIn(0, diagPathDnFalls.size - 1)
                    diagPathDnFalls[fallbackPathId]++
                }

                if (endpoint != null && endpoint.ctx.channel().isActive) {
                    val pathId = decision?.pathId ?: 0
                    val pathSeq = decision?.pathSeq ?: 0L
                    val tseq = decision?.tseq ?: 0L
                    val flowHash = decision?.flowHash ?: 0
                    val ts = TurnMuxFrame.nowTimestamp100us()

                    TurnMuxFrame.writeHeader(
                        buffer = tunBuffer.asBufferView(),
                        offset = BUFFER_HEADROOM,
                        frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                        pathId = pathId,
                        timestamp100us = ts,
                        pathSeqNum = pathSeq,
                        streamOrFlowId = flowHash,
                        flagsOrReserved = TurnMuxFrame.encodeFlags(session.activeTier),
                        seqOrOffset = tseq
                    )

                    val totalPlainLen = TurnMuxFrame.HEADER_SIZE + readBytes

                    if (endpoint.isWebRtcMimic) {
                        val framer = session.mimicFramerForPort(pathId)
                        val profile = session.resolveCodecProfile(pathId)
                        val isAudio = !profile.isVideoVp8
                        val headerLen = if (isAudio) WebRtcMimicFramer.OPUS_HEADER_LEN else WebRtcMimicFramer.VP8_HEADER_LEN
                        val outerHeaderOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE - headerLen

                        if (isAudio) {
                            framer.writeOpusSrtpHeader(tunBuffer.asBufferView(), outerHeaderOffset)
                        } else {
                            framer.writeVp8SrtpHeader(tunBuffer.asBufferView(), outerHeaderOffset)
                        }

                        val cipherLen = session.noiseSession.encryptInPlace(
                            buffer = tunBuffer.asBufferView(),
                            payloadOffset = BUFFER_HEADROOM,
                            payloadLen = totalPlainLen,
                            aadOffset = outerHeaderOffset,
                            aadLen = headerLen
                        )

                        val cipherOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE
                        val tunView = tunBuffer.asBufferView()
                        val seq = tunView.getLong(cipherOffset + 4)
                        val cipherSlice = tunView.slice(cipherOffset, cipherLen)

                        val parities = session.fecController.onOutgoingDataPacket(
                            seq = seq,
                            data = cipherSlice,
                            bufferHeadroom = BUFFER_HEADROOM
                        )

                        if (decision != null && pathId in diagPathDnSends.indices) {
                            diagPathDnSends[pathId]++
                        }
                        val packetSlice = tunBuffer.duplicate().apply {
                            position(outerHeaderOffset)
                            limit(outerHeaderOffset + headerLen + cipherLen)
                        }
                        sendUdpPacket(endpoint.ctx, endpoint.address, packetSlice)
                        session.totalBytesOut.addAndGet((headerLen + cipherLen).toLong())
                        session.totalPacketsOut.incrementAndGet()
                        val mediaOctets = (headerLen + cipherLen - WebRtcMimicFramer.RTP_CLEAR_HEADER_LEN).coerceAtLeast(0)
                        endpoint.rtcpEngine?.onRtpPacketSent(mediaOctets)

                        for (parityBuf in parities) {
                            val parityScheduled = session.schedulePacket(
                                buf = parityBuf,
                                offset = BUFFER_HEADROOM,
                                pktLenBytes = TarotFecController.getParityPacketLength(parityBuf, BUFFER_HEADROOM)
                            )
                            val parityEndpoint = parityScheduled?.first ?: endpoint
                            val parityDataLen = TarotFecController.getParityPacketLength(parityBuf, BUFFER_HEADROOM)
                            val parityPathId = parityScheduled?.second?.pathId ?: pathId
                            val parityFramer = session.mimicFramerForPort(parityPathId)
                            val parityProfile = session.resolveCodecProfile(parityPathId)
                            val parityIsAudio = !parityProfile.isVideoVp8
                            val parityHeaderLen = if (parityIsAudio) WebRtcMimicFramer.OPUS_HEADER_LEN else WebRtcMimicFramer.VP8_HEADER_LEN
                            val parityHeaderOffset = BUFFER_HEADROOM - parityHeaderLen
                            if (parityIsAudio) {
                                parityFramer.writeOpusSrtpHeader(parityBuf, parityHeaderOffset)
                            } else {
                                parityFramer.writeVp8SrtpHeader(parityBuf, parityHeaderOffset)
                            }
                            val paritySlice = parityBuf.nioBuffer.duplicate().apply {
                                position(parityHeaderOffset)
                                limit(BUFFER_HEADROOM + parityDataLen)
                            }
                            sendUdpPacket(parityEndpoint.ctx, parityEndpoint.address, paritySlice)
                            val parityOctets = (parityHeaderLen + parityDataLen - WebRtcMimicFramer.RTP_CLEAR_HEADER_LEN).coerceAtLeast(0)
                            parityEndpoint.rtcpEngine?.onRtpPacketSent(parityOctets)
                        }
                    } else {
                        val tunView = tunBuffer.asBufferView()
                        val cipherLen = session.noiseSession.encryptInPlace(
                            buffer = tunView,
                            payloadOffset = BUFFER_HEADROOM,
                            payloadLen = totalPlainLen
                        )

                        val cipherOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE
                        val seq = tunView.getLong(cipherOffset + 4)
                        val cipherSlice = tunView.slice(cipherOffset, cipherLen)

                        val parities = session.fecController.onOutgoingDataPacket(
                            seq = seq,
                            data = cipherSlice,
                            bufferHeadroom = BUFFER_HEADROOM
                        )

                        val framed = session.mediaFramer.framePacket(
                            buffer = tunBuffer.asBufferView(),
                            payloadOffset = cipherOffset,
                            payloadLen = cipherLen,
                            includeChannelData = endpoint.hasChannelData
                        )

                        if (decision != null && pathId in diagPathDnSends.indices) {
                            diagPathDnSends[pathId]++
                        }
                        sendUdpPacket(endpoint.ctx, endpoint.address, framed.nioBuffer)
                        session.totalBytesOut.addAndGet(framed.capacity().toLong())
                        session.totalPacketsOut.incrementAndGet()

                        for (parityBuf in parities) {
                            val parityScheduled = session.schedulePacket(
                                buf = parityBuf,
                                offset = BUFFER_HEADROOM,
                                pktLenBytes = TarotFecController.getParityPacketLength(parityBuf, BUFFER_HEADROOM)
                            )
                            val parityEndpoint = parityScheduled?.first ?: endpoint
                            val framedParity = session.fecController.frameParityPacket(
                                parityBuf = parityBuf,
                                framer = session.mediaFramer,
                                bufferHeadroom = BUFFER_HEADROOM,
                                includeChannelData = parityEndpoint.hasChannelData
                            )

                            sendUdpPacket(parityEndpoint.ctx, parityEndpoint.address, framedParity.nioBuffer)
                        }
                    }

                    maybeSendServerTelemetry(session, telemBuffer)
                    emitServerDiagLine(session)
                }
            }
            } catch (t: Throwable) {
                logger.error("Error dispatching TUN packet (len={}): {}", readBytes, t.message, t)
            }
        }
    }

    /**
     * Phase 0 diagnostics (server side): once per second logs aggregate downlink throughput,
     * per-path send counts and scheduler state. Goes to journald as INFO under [TURN-DIAG].
     */
    private fun emitServerDiagLine(session: ClientSession) {
        val nowNs = System.nanoTime()
        if (diagNextLogNanos == 0L) {
            diagNextLogNanos = nowNs + 1_000_000_000L
            return
        }
        if (nowNs < diagNextLogNanos) return
        diagNextLogNanos = nowNs + 1_000_000_000L

        val sb = StringBuilder(512)
        sb.append("epoch=").append(System.currentTimeMillis()).append(' ')
        sb.append("dn=")
        sb.append("%.2f".format((bytesOut.get() - diagPrevBytesOut) * 8.0 / 1_000_000.0))
        sb.append("Mbps")
        diagPrevBytesOut = bytesOut.get()
        sb.append(" outPkts=").append(packetsOut.get())
        for (i in diagPathDnSends.indices) {
            val s = diagPathDnSends[i]
            val f = diagPathDnFalls[i]
            if (s > 0 || f > 0) {
                sb.append("|p").append(i).append(':').append(s)
                if (f > 0) sb.append("(fb=$f)")
                diagPathDnSends[i] = 0
                diagPathDnFalls[i] = 0
            }
        }
        sb.append(" sched=").append(session.scheduler.snapshotDiag(nowNs))
        sb.append(" subpath=").append(session.subpathTracker.snapshotDiag(nowNs))
        val diagStr = sb.toString()
        if (config.devMode) {
            logger.info("[TURN-DIAG] sb-srv {}", diagStr)
            val clientIpStr = ClientSessionManager.intToIp(session.tunnelIp)
            val modeStr = if (session.isDirectWebRtc) "DIRECT" else "RELAY"
            writeDevLog("TURN-DIAG", "client=$clientIpStr mode=$modeStr $diagStr")
        } else {
            logger.debug("[TURN-DIAG] sb-srv {}", diagStr)
        }
    }

    private fun maybeSendServerTelemetry(
        session: ClientSession,
        buffer: ByteBuffer
    ) {
        if (!session.subpathTracker.isFeedbackDue(intervalNs = 40_000_000L)) return
        val reports = session.subpathTracker.generateFeedbackReports()
        if (reports.isEmpty()) return
        val endpoint = session.endpoints.firstOrNull() ?: return
        if (!endpoint.ctx.channel().isActive) return

        buffer.clear()
        val bufView = buffer.asBufferView()
        val telemOffset = BUFFER_HEADROOM + TurnMuxFrame.HEADER_SIZE
        val writtenBytes = TurnMuxTelemetryCodec.encode(bufView, telemOffset, reports)

        TurnMuxFrame.writeHeader(
            buffer = bufView,
            offset = BUFFER_HEADROOM,
            frameType = TurnMuxFrame.TYPE_TELEM_FEEDBACK,
            pathId = 0,
            timestamp100us = TurnMuxFrame.nowTimestamp100us(),
            pathSeqNum = 0L,
            streamOrFlowId = 0,
            flagsOrReserved = TurnMuxFrame.encodeFlags(session.activeTier),
            seqOrOffset = 0L
        )

        val totalPlainLen = TurnMuxFrame.HEADER_SIZE + writtenBytes

        if (endpoint.isWebRtcMimic) {
            val framer = session.mimicFramerForPort(endpoint.portIndex)
            val profile = session.resolveCodecProfile(endpoint.portIndex)
            val isVideo = profile.isVideoVp8
            val headerLen = if (isVideo) WebRtcMimicFramer.VP8_HEADER_LEN else WebRtcMimicFramer.OPUS_HEADER_LEN
            val outerHeaderOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE - headerLen
            if (isVideo) {
                framer.writeVp8SrtpHeader(bufView, outerHeaderOffset)
            } else {
                framer.writeOpusSrtpHeader(bufView, outerHeaderOffset)
            }
            val cipherLen = session.noiseSession.encryptInPlace(
                buffer = bufView,
                payloadOffset = BUFFER_HEADROOM,
                payloadLen = totalPlainLen,
                aadOffset = outerHeaderOffset,
                aadLen = headerLen
            )
            val packetSlice = buffer.duplicate().apply {
                position(outerHeaderOffset)
                limit(outerHeaderOffset + headerLen + cipherLen)
            }
            sendUdpPacket(endpoint.ctx, endpoint.address, packetSlice)
            val telemOctets = (headerLen + cipherLen - WebRtcMimicFramer.RTP_CLEAR_HEADER_LEN).coerceAtLeast(0)
            endpoint.rtcpEngine?.onRtpPacketSent(telemOctets)
        } else {
            val cipherLen = session.noiseSession.encryptInPlace(
                buffer = bufView,
                payloadOffset = BUFFER_HEADROOM,
                payloadLen = totalPlainLen
            )

            val cipherOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE
            val framed = session.mediaFramer.framePacket(
                buffer = bufView,
                payloadOffset = cipherOffset,
                payloadLen = cipherLen,
                includeChannelData = endpoint.hasChannelData
            )

            sendUdpPacket(endpoint.ctx, endpoint.address, framed.nioBuffer)
        }
    }

    override fun close() {
        if (!isRunning.getAndSet(false)) return
        tunReaderThread?.interrupt()
        rtcpTickerThread?.interrupt()
        try { rtcpTickerThread?.join(500) } catch (_: Exception) {}
        tunDevice.close()
    }
}
