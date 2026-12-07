package com.whitertc.core.engine

import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.Clock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.config.WhiteRtcConfig
import com.whitertc.core.crypto.CryptoProvider
import com.whitertc.core.crypto.NoiseTunnelSession
import com.whitertc.core.protocol.CovertDtlsEngine
import com.whitertc.core.protocol.MediaTrackProfile
import com.whitertc.core.protocol.NetworkFlowHash
import com.whitertc.core.protocol.PortHandshakeState
import com.whitertc.core.protocol.Rfc7983Demux
import com.whitertc.core.protocol.Rfc7983PacketType
import com.whitertc.core.protocol.RtcpFeedbackEngine
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.protocol.TurnMuxFrame
import com.whitertc.core.protocol.TurnMuxSubpathTracker
import com.whitertc.core.protocol.TurnMuxTelemetryCodec
import com.whitertc.core.protocol.WebRtcMediaFramer
import com.whitertc.core.protocol.WebRtcMimicFramer
import com.whitertc.core.reliability.PerFlowSequencer
import com.whitertc.core.reliability.TarotFecController
import com.whitertc.core.reliability.TarotFecMode
import com.whitertc.core.reliability.TransportProfileConfig
import com.whitertc.core.reliability.TransportProfileResolver
import com.whitertc.core.reliability.TransportTier
import com.whitertc.core.reliability.TurnMuxEatScheduler
import com.whitertc.core.time.monotonicNanos
import com.whitertc.core.time.parkNanos
import com.whitertc.core.transport.SocketEndpoint
import com.whitertc.core.transport.TurnRelayedSocketChannel
import com.whitertc.core.transport.UdpSocketChannel
import com.whitertc.core.transport.UdpSocketFactory
import com.whitertc.core.connectivity.ConnectivityAssessment
import com.whitertc.core.connectivity.DefaultNetworkConnectivityProber
import com.whitertc.core.connectivity.NetworkConnectivityProber
import com.whitertc.core.dns.DefaultDnsResolvers
import com.whitertc.core.dns.DnsDomain
import com.whitertc.core.dns.DnsLabelProfile
import com.whitertc.core.dns.DnsResolverCache
import com.whitertc.core.dns.DnsResolverCandidate
import com.whitertc.core.dns.DnsResolverEndpoint
import com.whitertc.core.dns.DnsResolverScanner
import com.whitertc.core.dns.DnsResolverStatus
import com.whitertc.core.dns.DnsResolverSync
import com.whitertc.core.dns.DnsTunnelTransport
import com.whitertc.core.dns.InMemoryDnsResolverCache
import com.whitertc.core.transport.defaultUdpSocketFactory
import com.whitertc.core.provider.RelayPacingProfile
import com.whitertc.core.provider.RelayProviderRegistry
import com.whitertc.core.tun.TunDevice
import com.whitertc.core.turn.DefaultSignalingResolver
import com.whitertc.core.turn.ResolvedTurnSession
import com.whitertc.core.turn.SignalingResolver
import com.whitertc.core.logging.WhiteLogger
import com.whitertc.core.turn.SocketChannelTurnTransport
import com.whitertc.core.turn.TurnAllocationClient
import com.whitertc.core.turn.TurnCredentials

/**
 * Pure Kotlin Multiplatform Multi-Path WebRTC/TURN Tunnel Engine.
 * Operates identically on Android, Desktop, Linux Native, and Apple platforms.
 */
@OptIn(ExperimentalAtomicApi::class)
class WhiteTunnelEngine(
    val tunDevice: TunDevice? = null,
    val config: WhiteRtcConfig,
    val sessions: List<ResolvedTurnSession> = emptyList(),
    private val socketFactory: UdpSocketFactory = defaultUdpSocketFactory(),
    val signalingResolver: SignalingResolver = DefaultSignalingResolver,
    val connectivityProber: NetworkConnectivityProber = DefaultNetworkConnectivityProber(socketFactory, tunDevice),
    private val dnsResolverCache: DnsResolverCache = InMemoryDnsResolverCache,
    private val externalScope: CoroutineScope? = null
) {
    private val currentSessions = sessions.toMutableList()
    private val scope = externalScope ?: CoroutineScope(Dispatchers.IO + SupervisorJob())

    private val isRunning = AtomicBoolean(false)
    private val isStopped = AtomicBoolean(false)
    private val channelMigrationMutex = Mutex()

    private val _status = MutableStateFlow<TunnelStatus>(TunnelStatus.Disconnected)
    val status: StateFlow<TunnelStatus> = _status.asStateFlow()

    private val _stats = MutableStateFlow(TunnelStats())
    val stats: StateFlow<TunnelStats> = _stats.asStateFlow()

    private val bytesIn = AtomicLong(0L)
    private val bytesOut = AtomicLong(0L)
    private val packetsIn = AtomicLong(0L)
    private val packetsOut = AtomicLong(0L)
    private val lastPingMs = AtomicLong(0L)

    private class ByteArrayKey(val bytes: ByteArray) {
        override fun equals(other: Any?): Boolean = other is ByteArrayKey && bytes.contentEquals(other.bytes)
        override fun hashCode(): Int = bytes.contentHashCode()
    }
    private val pendingStunProbes = mutableMapOf<ByteArrayKey, Long>()

    private val channelBytesIn = Array(64) { AtomicLong(0L) }
    private val channelBytesOut = Array(64) { AtomicLong(0L) }
    private val channelRttMs = Array(64) { AtomicLong(0L) }
    private val channelLastOutboundTimeMs = Array(64) { AtomicLong(0L) }
    private val channelLastConsentSuccessMs = Array(64) { AtomicLong(0L) }
    private val channelReconnecting = Array(64) { AtomicBoolean(false) }

    private val lastInboundPacketTimeMs = AtomicLong(Clock.System.now().toEpochMilliseconds())
    private val isReconnecting = AtomicBoolean(false)
    private val isAutoReconnecting = AtomicBoolean(false)
    private val consecutiveWriteFailures = AtomicInt(0)

    var activeChannels: List<UdpSocketChannel> = emptyList()
        private set

    @Volatile
    private var activeDnsTransport: DnsTunnelTransport? = null
    private val isDnsTunnelMode: Boolean get() = activeDnsTransport?.isActive == true
    private val hasActiveTransportPath: Boolean get() = activeChannels.isNotEmpty() || isDnsTunnelMode

    private var keepaliveJobs = listOf<Job>()
    private var activeTurnClients = listOf<TurnAllocationClient>()
    private var activeRtcpEngines = listOf<RtcpFeedbackEngine>()
    val activeDtlsEngines: List<CovertDtlsEngine> get() = _activeDtlsEngines
    private val _activeDtlsEngines = mutableListOf<CovertDtlsEngine>()
    private val workerJobs = mutableListOf<Job>()
    private var progressiveExpansionJob: Job? = null
    private var currentUsedDirect: Boolean = !config.connectionMode.equals(WhiteRtcConfig.MODE_TURN, ignoreCase = true)

    private val flowSequencer = PerFlowSequencer()
    private val mediaFramer = WebRtcMediaFramer()
    private val mimicFramer = WebRtcMimicFramer()
    private val perPortMimicFramers = Array(64) { portIdx ->
        if (portIdx == 0) mimicFramer else WebRtcMimicFramer(portIndex = portIdx, profile = MediaTrackProfile.forPortIndex(portIdx))
    }
    fun mimicFramerForPort(portIndex: Int): WebRtcMimicFramer =
        perPortMimicFramers[portIndex.coerceIn(0, 63)]
    private val eatScheduler = TurnMuxEatScheduler(initialChannelCount = maxOf(1, config.parallelChannels))
    private val subpathTracker = TurnMuxSubpathTracker(maxPaths = 64)
    private val fecController = TarotFecController(
        initialMode = TarotFecMode.DISABLED,
        autoLengthPrefix = true,
        autoAdapt = false
    )

    private val isWebRtcMimic: Boolean = true
    private val isDirectWebRtc: Boolean get() = currentUsedDirect
    @Volatile
    var activeTier: TransportTier = TransportTier.TIER_CONSTRAINED
        private set

    private val secretKeyBytes = config.sharedSecret.encodeToByteArray().copyOf(32)
    private val noiseSession = NoiseTunnelSession.createClient(
        sharedSecret = secretKeyBytes,
        sessionIndex = parseTunnelIp(config.tunnelSubnet)
    )

    private fun buildChannelTelemetryList(
        targetCount: Int,
        ports: List<Int>,
        speeds: Map<Int, Pair<Long, Long>>? = null
    ): List<ChannelTelemetry> {
        val curChannels = activeChannels
        return (0 until targetCount).map { i ->
            val isChannelActive = i < curChannels.size && curChannels[i].isOpen && curChannels[i].isConnected
            val mediaType = MediaTrackProfile.forPortIndex(i).mediaType
            val port = ports[i % ports.size]
            val rtt = channelRttMs[i].load().takeIf { it > 0 } ?: lastPingMs.load()
            val existing = _stats.value.channels.getOrNull(i)
            val speedPair = speeds?.get(i)

            ChannelTelemetry(
                index = i,
                port = port,
                mediaType = mediaType,
                downlinkBps = maxOf(0L, speedPair?.first ?: existing?.downlinkBps ?: 0L),
                uplinkBps = maxOf(0L, speedPair?.second ?: existing?.uplinkBps ?: 0L),
                rttMs = rtt,
                isActive = isChannelActive,
                lostPackets = subpathTracker.getLostPackets(i),
                mtu = config.mtu
            )
        }
    }

    private fun createInitialChannels(): List<ChannelTelemetry> {
        val targetCount = config.targetChannelCount(currentUsedDirect)
        val ports = if (config.serverPorts.isNotEmpty()) config.serverPorts else listOf(config.serverPort)
        return buildChannelTelemetryList(targetCount, ports)
    }

    init {
        val initialCount = config.targetChannelCount(currentUsedDirect)
        _stats.value = TunnelStats(totalChannels = initialCount, channels = createInitialChannels())
    }

    companion object {
        private const val BUFFER_HEADROOM = 64
        private const val IP_PAYLOAD_OFFSET = BUFFER_HEADROOM + TurnMuxFrame.HEADER_SIZE

        fun parseTunnelIp(subnet: String): Int {
            return try {
                val ip = subnet.substringBefore("/").trim()
                val parts = ip.split('.').map { it.trim().toInt() }
                if (parts.size == 4) {
                    ((parts[0] and 0xFF) shl 24) or
                    ((parts[1] and 0xFF) shl 16) or
                    ((parts[2] and 0xFF) shl 8) or
                    (parts[3] and 0xFF)
                } else {
                    0x0A080002
                }
            } catch (_: Throwable) {
                0x0A080002
            }
        }
    }

    suspend fun start() {
        if (!isRunning.compareAndSet(false, true)) return
        isStopped.store(false)

        val ports = if (config.serverPorts.isNotEmpty()) config.serverPorts else listOf(config.serverPort)
        val targetChannels = config.targetChannelCount(currentUsedDirect)
        WhiteLogger.i("WhiteTunnelEngine") {
            "[Tunnel Startup] Starting tunnel -> Mode: ${config.connectionMode}, Host: ${config.serverHost}, Ports: ${ports.joinToString(",")}, Streams: $targetChannels (direct=${ports.size}, relay=${config.parallelChannels}), FallbackOnAny: ${config.fallbackOnAnyFailure}, Template: [unreachable=${config.unreachableHosts}, reachable=${config.reachableHosts}]"
        }

        _status.value = TunnelStatus.Connecting("Establishing network channels...")
        val provider = RelayProviderRegistry.get(config.providerType) ?: RelayProviderRegistry.findProvider(config.signalingSource)
        val transportTier = when {
            isDirectWebRtc -> TransportTier.TIER_DIRECT
            provider != null -> provider.transportTier
            config.providerType == WhiteRtcConfig.PROVIDER_VK_CALLS -> TransportTier.TIER_CONSTRAINED
            else -> TransportTier.TIER_BALANCED
        }
        activeTier = transportTier
        val profile = TransportProfileResolver.resolve(transportTier)
        eatScheduler.applyProfile(profile)
        fecController.setMode(profile.defaultFecMode)
        fecController.autoAdapt = profile.autoAdaptFec

        val connected = establishChannels()
        if (!connected || !hasActiveTransportPath) {
            _status.value = TunnelStatus.Error("Failed to connect channels to ${config.serverHost}")
            stop()
            return
        }

        val tunReady = tunDevice?.onUnderlayReady() ?: true
        if (!tunReady) {
            _status.value = TunnelStatus.Error("Failed to initialize TUN interface")
            stop()
            return
        }

        val dnsSnap = activeDnsTransport?.snapshot()
        val targetCount = if (isDnsTunnelMode) {
            (dnsSnap?.activeSlots ?: config.parallelChannels).coerceAtLeast(1)
        } else {
            config.targetChannelCount(currentUsedDirect)
        }
        val activeCount = dnsSnap?.healthySlots ?: activeChannels.size
        val initialConnectedStats = TunnelStats(
            pingMs = dnsSnap?.averageRttMs ?: lastPingMs.load(),
            activeChannels = activeCount,
            totalChannels = targetCount,
            channels = buildChannelTelemetryList(targetCount, ports)
        )
        _stats.value = initialConnectedStats
        _status.value = TunnelStatus.Connected(initialConnectedStats)

        val workers = mutableListOf(
            scope.launch { runTunToUdpWorker() },
            if (isDnsTunnelMode) {
                scope.launch { runDnsInboundToTunWorker() }
            } else {
                scope.launch { runUdpToTunWorker() }
            },
            scope.launch { runTelemetryReporter() },
            scope.launch { runStatsTicker() },
            scope.launch { runUnderlayWatchdog() }
        )

        if (!isDnsTunnelMode) {
            workers.add(scope.launch { runChaffHeartbeatWorker() })
        }

        if (isDirectWebRtc && !isDnsTunnelMode) {
            workers.add(scope.launch { runConsentKeepalive() })
            workers.add(scope.launch { runRtcpFeedbackLoop() })
        }

        workerJobs.clear()
        workerJobs.addAll(workers)

        if (config.hasDnsTunnelConfig && config.dnsSyncUrl.isNotBlank()) {
            scope.launch(Dispatchers.IO) {
                runCatching {
                    val domain = DnsDomain(config.dnsDomain)
                    DnsResolverSync.syncOnce(config.dnsSyncUrl, domain, dnsResolverCache)
                }
            }
        }

        startProgressiveExpansion()
    }

    fun stop() {
        isStopped.store(true)
        if (!isRunning.compareAndSet(true, false)) return

        _status.value = TunnelStatus.Disconnected
        _stats.value = TunnelStats(channels = createInitialChannels())
        lastPingMs.store(0L)
        synchronized(pendingStunProbes) {
            pendingStunProbes.clear()
        }
        subpathTracker.reset()
        noiseSession.resetReplayWindow()
        isReconnecting.store(false)
        isAutoReconnecting.store(false)
        consecutiveWriteFailures.store(0)
        for (i in 0 until 64) {
            channelBytesIn[i].store(0L)
            channelBytesOut[i].store(0L)
            channelRttMs[i].store(0L)
            channelLastOutboundTimeMs[i].store(0L)
            channelLastConsentSuccessMs[i].store(0L)
            channelReconnecting[i].store(false)
        }

        progressiveExpansionJob?.cancel()
        progressiveExpansionJob = null

        workerJobs.forEach { it.cancel() }
        workerJobs.clear()

        keepaliveJobs.forEach { it.cancel() }
        keepaliveJobs = emptyList()

        val dnsToClose = activeDnsTransport
        activeDnsTransport = null
        runCatching { dnsToClose?.close() }

        val clientsToClose = activeTurnClients
        val channelsToClose = activeChannels
        val rtcpToClose = activeRtcpEngines
        activeTurnClients = emptyList()
        activeChannels = emptyList()
        activeRtcpEngines = emptyList()
        _activeDtlsEngines.clear()

        val nowWall = Clock.System.now().toEpochMilliseconds()
        val nowMono = monotonicNanos()
        for (i in channelsToClose.indices) {
            val rtcp = rtcpToClose.getOrNull(i) ?: continue
            val ch = channelsToClose[i]
            val byePkt = rtcp.buildByeCompoundSrtcpPacket(
                nowWallMs = nowWall,
                nowMonoNanos = nowMono,
                currentRtpTimestamp = mimicFramerForPort(i).currentRtpTimestamp,
                reason = "Session closed"
            )
            if (byePkt != null) {
                runCatching {
                    val buf = BufferView.allocate(byePkt.size)
                    for (b in byePkt.indices) buf.put(b, byePkt[b])
                    ch.send(buf, 0, byePkt.size)
                }
            }
        }
        channelsToClose.forEach { runCatching { it.close() } }

        if (clientsToClose.isNotEmpty()) {
            scope.launch {
                clientsToClose.forEach { runCatching { it.deallocate() } }
            }
        }

        runCatching { tunDevice?.close() }
    }

    suspend fun reconnect(): Boolean {
        if (isStopped.load()) return false
        if (!isReconnecting.compareAndSet(false, true)) {
            WhiteLogger.w("WhiteTunnelEngine") { "reconnect() skipped: already reconnecting" }
            return false
        }
        isRunning.store(true)
        try {
            progressiveExpansionJob?.cancel()
            val success = establishChannels()
            if (success && hasActiveTransportPath) {
                val tunReady = tunDevice?.onUnderlayReady() ?: true
                if (!tunReady) {
                    return false
                }
                lastInboundPacketTimeMs.store(Clock.System.now().toEpochMilliseconds())
                consecutiveWriteFailures.store(0)
                val ports = if (config.serverPorts.isNotEmpty()) config.serverPorts else listOf(config.serverPort)
                val dnsSnap = activeDnsTransport?.snapshot()
                val targetCount = if (isDnsTunnelMode) {
                    (dnsSnap?.activeSlots ?: config.parallelChannels).coerceAtLeast(1)
                } else {
                    config.targetChannelCount(currentUsedDirect)
                }
                val reconnectedStats = TunnelStats(
                    pingMs = dnsSnap?.averageRttMs ?: lastPingMs.load(),
                    activeChannels = dnsSnap?.healthySlots ?: activeChannels.size,
                    totalChannels = targetCount,
                    channels = buildChannelTelemetryList(targetCount, ports)
                )
                _stats.value = reconnectedStats
                _status.value = TunnelStatus.Connected(reconnectedStats)
                startProgressiveExpansion()
            }
            return success
        } finally {
            isReconnecting.store(false)
        }
    }

    private class ChannelSetupResult(
        val channel: UdpSocketChannel,
        val keepalive: Job? = null,
        val turnClient: TurnAllocationClient? = null,
        val rtcpEngine: RtcpFeedbackEngine? = null,
        val dtlsEngine: CovertDtlsEngine? = null
    )

    private suspend fun isDirectServerReachable(timeoutMs: Long = 1500L): Boolean {
        val start = Clock.System.now().toEpochMilliseconds()
        return try {
            val endpoint = SocketEndpoint(config.serverHost, config.serverPort)
            val channel = socketFactory.createConnectedChannel(endpoint) { ch ->
                tunDevice?.protectSocket(ch)
            }
            tunDevice?.protectSocket(channel)
            try {
                val ok = performStunHandshake(channel, 0, timeoutMs)
                val rtt = Clock.System.now().toEpochMilliseconds() - start
                WhiteLogger.d("WhiteTunnelEngine") {
                    "[Direct VPS Probe] ${config.serverHost}:${config.serverPort} -> ${if (ok) "SUCCESS (${rtt}ms)" else "NO_RESPONSE (${rtt}ms)"}"
                }
                ok
            } finally {
                runCatching { channel.close() }
            }
        } catch (e: Exception) {
            val rtt = Clock.System.now().toEpochMilliseconds() - start
            WhiteLogger.d("WhiteTunnelEngine") {
                "[Direct VPS Probe] ${config.serverHost}:${config.serverPort} -> FAILED: ${e.message} (${rtt}ms)"
            }
            false
        }
    }

    private fun canResolveRelay(): Boolean {
        if (config.providerType == WhiteRtcConfig.PROVIDER_DIRECT_WEBRTC) return false
        if (config.signalingSource.isNotBlank()) return true
        val provider = RelayProviderRegistry.get(config.providerType)
        return provider != null && provider.canHandle(config.signalingSource)
    }

    private fun getTurnEndpointAndCredentials(index: Int): Pair<SocketEndpoint, TurnCredentials>? {
        if (currentSessions.isNotEmpty()) {
            // Distribute all resolved relay sessions evenly across channels
            val sessionIdx = index % currentSessions.size
            val s = currentSessions[sessionIdx]
            val ep = if (s.turnAddresses.isNotEmpty()) {
                val (host, port) = s.turnAddresses[index % s.turnAddresses.size]
                SocketEndpoint(host, port)
            } else {
                s.primaryTurnAddress?.let { (host, port) -> SocketEndpoint(host, port) }
            } ?: SocketEndpoint(config.serverHost, config.serverPort)
            return ep to TurnCredentials(username = s.username, password = s.password)
        }
        val host = config.turnHost
        if (!host.isNullOrBlank()) {
            return SocketEndpoint(host, config.turnPort) to TurnCredentials(
                username = config.turnUsername ?: "",
                password = config.turnPassword ?: ""
            )
        }
        return null
    }

    private suspend fun setupSingleChannel(
        i: Int,
        useDirect: Boolean,
        ports: List<Int>
    ): ChannelSetupResult? {
        val port = ports[i % ports.size]
        WhiteLogger.d("WhiteTunnelEngine") { "Channel #$i: starting channel setup (direct=$useDirect, targetPort=$port)" }
        val (channel, turnKeepalive, turnClient) = if (useDirect) {
            val ep = SocketEndpoint(config.serverHost, port)
            val ch = try {
                val c = socketFactory.createConnectedChannel(ep) { ch ->
                    tunDevice?.protectSocket(ch)
                }
                tunDevice?.protectSocket(c)
                c
            } catch (e: Exception) {
                WhiteLogger.w("WhiteTunnelEngine") { "Channel #$i: failed to connect direct socket to $ep: ${e.message}" }
                return null
            }
            Triple(ch, null, null)
        } else {
            val (turnEp, turnCreds) = getTurnEndpointAndCredentials(i) ?: run {
                WhiteLogger.w("WhiteTunnelEngine") { "Channel #$i: missing TURN credentials/endpoint" }
                return null
            }
            val underlying = try {
                val c = socketFactory.createConnectedChannel(turnEp) { ch ->
                    tunDevice?.protectSocket(ch)
                }
                tunDevice?.protectSocket(c)
                c
            } catch (e: Exception) {
                WhiteLogger.w("WhiteTunnelEngine") { "Channel #$i: failed to connect to TURN server $turnEp: ${e.message}" }
                return null
            }
            val chanNumber = (0x4001 + i).toShort()
            val relayedCh = TurnRelayedSocketChannel(underlying, chanNumber)
            val transport = SocketChannelTurnTransport(relayedCh)
            val client = TurnAllocationClient(
                transport = transport,
                credentials = turnCreds,
                vpsPeerAddress = SocketEndpoint(config.serverHost, port),
                channelNumber = chanNumber
            )
            try {
                WhiteLogger.d("WhiteTunnelEngine") { "Channel #$i: sending TURN ALLOCATE & CHANNEL_BIND to $turnEp (peer=${config.serverHost}:$port)" }
                client.allocateAndBind()
                val keepalive = client.startKeepalive(scope)
                WhiteLogger.d("WhiteTunnelEngine") { "Channel #$i: TURN allocation established (relay channel=0x${chanNumber.toString(16)})" }
                Triple(relayedCh, keepalive, client)
            } catch (e: Exception) {
                WhiteLogger.w("WhiteTunnelEngine") { "Channel #$i: TURN allocation failed: ${e.message}" }
                runCatching { relayedCh.close() }
                return null
            }
        }

        try {
            WhiteLogger.d("WhiteTunnelEngine") { "Channel #$i: performing STUN ICE binding probe..." }
            val authed = performStunHandshake(channel, i)
            if (authed) {
                WhiteLogger.d("WhiteTunnelEngine") { "Channel #$i: STUN handshake succeeded (rtt=${channelRttMs[i].load()}ms), initiating DTLS..." }
                val dtls = CovertDtlsEngine(isClient = true, portIndex = i)
                val dtlsOk = performDtlsHandshake(channel, dtls)
                if (dtlsOk) {
                    WhiteLogger.i("WhiteTunnelEngine") { "Channel #$i: connected & authenticated via SRTP (direct=$useDirect, port=$port)" }
                    val keys = dtls.exportedKeys
                    val framer = mimicFramerForPort(i)
                    val profile = MediaTrackProfile.forPortIndex(i)
                    val isAudio = !profile.isVideoVp8
                    val ssrc = if (isAudio) framer.audioSsrc else framer.videoSsrc
                    val clockRate = profile.clockRateHz

                    val rtcp = RtcpFeedbackEngine(
                        localSsrc = ssrc,
                        remoteSsrc = ssrc,
                        rtpClockRateHz = clockRate,
                        srtpKey = keys?.clientWriteKey ?: secretKeyBytes.copyOf(16),
                        srtpSalt = keys?.clientWriteSalt ?: secretKeyBytes.copyOfRange(16, 28),
                        cname = "wp-client-${(ssrc.toLong() and 0xFFFFFFFFL).toString(16)}",
                        inboundSrtpKey = keys?.serverWriteKey ?: secretKeyBytes.copyOf(16),
                        inboundSrtpSalt = keys?.serverWriteSalt ?: secretKeyBytes.copyOfRange(16, 28)
                    ).apply {
                        onPliReceived = {
                            framer.requestKeyFrame()
                        }
                        onNackReceived = { lostPacketIds ->
                            eatScheduler.onTelemetryFeedback(
                                pathId = i,
                                sampleOwdUs = channelRttMs[i].load() * 1000L,
                                deliveredBps = 0.0,
                                lostPkts = lostPacketIds.size,
                                totalPkts = lostPacketIds.size + 1
                            )
                        }
                        if (!isAudio) {
                            requestPli()
                        }
                    }
                    return ChannelSetupResult(
                        channel = channel,
                        keepalive = turnKeepalive,
                        turnClient = turnClient,
                        rtcpEngine = rtcp,
                        dtlsEngine = dtls
                    )
                } else {
                    WhiteLogger.w("WhiteTunnelEngine") { "Channel #$i: DTLS handshake failed" }
                    runCatching { channel.close() }
                    return null
                }
            } else {
                WhiteLogger.w("WhiteTunnelEngine") { "Channel #$i: STUN binding handshake failed or timed out" }
                runCatching { channel.close() }
                return null
            }
        } catch (e: Exception) {
            WhiteLogger.w("WhiteTunnelEngine") { "Channel #$i: channel setup exception: ${e.message}" }
            runCatching { channel.close() }
            return null
        }
    }

    private suspend fun establishChannels(): Boolean = channelMigrationMutex.withLock {
        noiseSession.resetReplayWindow()
        for (i in 0 until 64) {
            channelReconnecting[i].store(false)
        }

        val explicitDnsMode = config.connectionMode.equals(WhiteRtcConfig.MODE_DNS, ignoreCase = true) ||
            config.providerType.equals(WhiteRtcConfig.PROVIDER_DNS_TUNNEL, ignoreCase = true)
        if (explicitDnsMode) {
            return@withLock establishDnsTunnelLocked()
        }

        val ports = if (config.serverPorts.isNotEmpty()) config.serverPorts else listOf(config.serverPort)

        val shouldTryDirect = !config.connectionMode.equals(WhiteRtcConfig.MODE_TURN, ignoreCase = true)
        val hasTurnConfig = !config.connectionMode.equals(WhiteRtcConfig.MODE_DIRECT, ignoreCase = true) &&
                (currentSessions.isNotEmpty() || !config.turnHost.isNullOrBlank() || canResolveRelay())

        var useDirect = if (shouldTryDirect) {
            if (config.connectionMode.equals(WhiteRtcConfig.MODE_AUTO, ignoreCase = true) && hasTurnConfig) {
                // Happy Eyeballs Concurrent Probe: Race Direct STUN against Connectivity Evaluation
                var directOk = false
                var assessment = ConnectivityAssessment.NO_INTERNET
                val startRace = Clock.System.now().toEpochMilliseconds()

                coroutineScope {
                    val probeTimeout = if (config.directProbeIntervalMs < 1500L) config.directProbeIntervalMs else 1500L
                    WhiteLogger.d("WhiteTunnelEngine") {
                        "[Happy Eyeballs] Concurrent race started: Direct VPS STUN (${config.serverHost}:${config.serverPort}) vs Prober Assessment (timeout=${probeTimeout}ms)..."
                    }
                    val directJob = async {
                        isDirectServerReachable(timeoutMs = probeTimeout)
                    }
                    val assessJob = async {
                        connectivityProber.evaluateTemplateAssessment(
                            unreachableHosts = config.unreachableHosts,
                            reachableHosts = config.reachableHosts,
                            timeoutMs = probeTimeout
                        )
                    }

                    directOk = directJob.await()
                    if (directOk) {
                        assessJob.cancel()
                    } else {
                        assessment = assessJob.await()
                    }
                }
                val raceElapsed = Clock.System.now().toEpochMilliseconds() - startRace

                if (directOk) {
                    WhiteLogger.i("WhiteTunnelEngine") {
                        "[Happy Eyeballs] Winner: Direct VPS reachable in ${raceElapsed}ms -> Decision: USE_DIRECT"
                    }
                    true
                } else {
                    WhiteLogger.w("WhiteTunnelEngine") {
                        "[Happy Eyeballs] Direct VPS unreachable after ${raceElapsed}ms. Connectivity assessment: $assessment"
                    }
                    when (assessment) {
                        ConnectivityAssessment.GLOBAL_NET_SERVER_DOWN -> {
                            if (config.fallbackOnAnyFailure) {
                                WhiteLogger.i("WhiteTunnelEngine") {
                                    "[Happy Eyeballs] Decision: TRIGGER_FALLBACK_RELAY (fallbackOnAnyFailure enabled)"
                                }
                                _status.value = TunnelStatus.Connecting("Direct VPS unreachable: switching to backup relay...")
                                false
                            } else {
                                WhiteLogger.w("WhiteTunnelEngine") {
                                    "[Happy Eyeballs] Decision: SKIP_FALLBACK (Global Internet operational, direct server down)"
                                }
                                _status.value = TunnelStatus.Error("Direct server is unreachable (server is down)")
                                return@withLock false
                            }
                        }
                        ConnectivityAssessment.NO_INTERNET -> {
                            WhiteLogger.w("WhiteTunnelEngine") {
                                "[Happy Eyeballs] Decision: SKIP_FALLBACK (No Internet connection detected)"
                            }
                            _status.value = TunnelStatus.Connecting("No Internet connection detected")
                            return@withLock false
                        }
                        ConnectivityAssessment.WHITELIST_MODE_ACTIVE -> {
                            WhiteLogger.i("WhiteTunnelEngine") {
                                "[Happy Eyeballs] Decision: TRIGGER_FALLBACK_RELAY (Whitelist mode active: foreign traffic blocked, domestic alive)"
                            }
                            _status.value = TunnelStatus.Connecting("Whitelist mode active: switching to backup relay...")
                            false
                        }
                    }
                }
            } else {
                WhiteLogger.i("WhiteTunnelEngine") {
                    "[Routing Decision] Mode: ${config.connectionMode} -> Selected path: DIRECT"
                }
                true
            }
        } else {
            WhiteLogger.i("WhiteTunnelEngine") {
                "[Routing Decision] Mode: ${config.connectionMode} -> Selected path: FALLBACK_RELAY"
            }
            false
        }

        // Fast-Start: Resolve 1 initial session if fallback to backup relay is needed
        if (!useDirect && currentSessions.isEmpty() && config.turnHost.isNullOrBlank() && canResolveRelay()) {
            try {
                _status.value = TunnelStatus.Connecting("Resolving ${config.providerType} relay credentials...")
                val resolved = signalingResolver.resolve(
                    providerType = config.providerType,
                    source = config.signalingSource.trim(),
                    count = 1
                )
                currentSessions.clear()
                currentSessions.addAll(resolved)
                WhiteLogger.i("WhiteTunnelEngine") { "Successfully resolved fast-start session for ${config.providerType}" }
            } catch (e: Exception) {
                WhiteLogger.e("WhiteTunnelEngine", "Failed to resolve signaling sessions: ${e.message}", e)
                _status.value = TunnelStatus.Error("Failed to resolve relay credentials: ${e.message}")
                return@withLock false
            }
        }

        try {
            // Fast-Start: Connect Channel #0 immediately for instant network availability
            var res0 = setupSingleChannel(0, useDirect, ports)

            if (res0 == null && useDirect && hasTurnConfig) {
                val assessment = connectivityProber.evaluateConnectivity(1200L)
                WhiteLogger.w("WhiteTunnelEngine") { "Direct channel #0 failed to connect. Assessment: $assessment" }
                if (assessment == ConnectivityAssessment.WHITELIST_MODE_ACTIVE) {
                    useDirect = false
                    if (currentSessions.isEmpty() && config.turnHost.isNullOrBlank() && canResolveRelay()) {
                        try {
                            _status.value = TunnelStatus.Connecting("Resolving ${config.providerType} relay credentials...")
                            val resolved = signalingResolver.resolve(
                                providerType = config.providerType,
                                source = config.signalingSource.trim(),
                                count = 1
                            )
                            currentSessions.clear()
                            currentSessions.addAll(resolved)
                        } catch (e: Exception) {
                            WhiteLogger.e("WhiteTunnelEngine", "Failed to resolve fallback sessions: ${e.message}", e)
                        }
                    }
                    res0 = setupSingleChannel(0, false, ports)
                }
            }

            if (res0 == null) {
                if (config.connectionMode.equals(WhiteRtcConfig.MODE_AUTO, ignoreCase = true) && config.hasDnsTunnelConfig) {
                    WhiteLogger.w("WhiteTunnelEngine") {
                        "[Routing Decision] Direct and TURN channels unavailable; falling back to Multi-Resolver DNS tunnel..."
                    }
                    return@withLock establishDnsTunnelLocked()
                }
                return@withLock false
            }

            // Ensure any previous DNS transport is closed when operating over Direct/TURN
            activeDnsTransport?.let { oldDns ->
                activeDnsTransport = null
                runCatching { oldDns.close() }
            }

            currentUsedDirect = useDirect

            val provider = RelayProviderRegistry.get(config.providerType) ?: RelayProviderRegistry.findProvider(config.signalingSource)
            val transportTier = when {
                useDirect -> TransportTier.TIER_DIRECT
                provider != null -> provider.transportTier
                config.providerType == WhiteRtcConfig.PROVIDER_VK_CALLS -> TransportTier.TIER_CONSTRAINED
                else -> TransportTier.TIER_BALANCED
            }
            activeTier = transportTier
            val profile = TransportProfileResolver.resolve(transportTier)
            eatScheduler.applyProfile(profile)
            fecController.setMode(profile.defaultFecMode)
            fecController.autoAdapt = profile.autoAdaptFec

            val newChannels = listOf(res0.channel)
            val newKeepalives = listOfNotNull(res0.keepalive)
            val newTurnClients = listOfNotNull(res0.turnClient)
            val newRtcpEngines = listOfNotNull(res0.rtcpEngine)
            val newDtlsEngines = listOfNotNull(res0.dtlsEngine)

            val oldChannels = activeChannels
            val oldJobs = keepaliveJobs
            val oldClients = activeTurnClients
            val oldRtcp = activeRtcpEngines

            keepaliveJobs = newKeepalives
            activeTurnClients = newTurnClients
            activeRtcpEngines = newRtcpEngines
            _activeDtlsEngines.clear()
            _activeDtlsEngines.addAll(newDtlsEngines)
            activeChannels = newChannels

            val nowConnectMs = Clock.System.now().toEpochMilliseconds()
            channelLastOutboundTimeMs[0].store(nowConnectMs)
            channelLastConsentSuccessMs[0].store(nowConnectMs)

            eatScheduler.updateChannelCount(newChannels.size)
            sendWarmupProbes(newChannels)

            oldJobs.forEach { it.cancel() }
            val nowWall = Clock.System.now().toEpochMilliseconds()
            val nowMono = monotonicNanos()
            for (i in oldChannels.indices) {
                val rtcp = oldRtcp.getOrNull(i) ?: continue
                val ch = oldChannels[i]
                val byePkt = rtcp.buildByeCompoundSrtcpPacket(
                    nowWallMs = nowWall,
                    nowMonoNanos = nowMono,
                    currentRtpTimestamp = mimicFramerForPort(i).currentRtpTimestamp,
                    reason = "Channel reconnect"
                )
                if (byePkt != null) {
                    runCatching {
                        val buf = BufferView.allocate(byePkt.size)
                        for (b in byePkt.indices) buf.put(b, byePkt[b])
                        ch.send(buf, 0, byePkt.size)
                    }
                }
            }
            oldChannels.forEach { runCatching { it.close() } }
            if (oldClients.isNotEmpty()) {
                scope.launch {
                    oldClients.forEach { runCatching { it.deallocate() } }
                }
            }

            return true
        } catch (e: Exception) {
            WhiteLogger.e("WhiteTunnelEngine", "Failed to establish fast-start channel #0: ${e.message}", e)
            return false
        }
    }

    private suspend fun establishDnsTunnelLocked(): Boolean {
        if (config.dnsDomain.isBlank()) {
            _status.value = TunnelStatus.Error("DNS tunnel domain is not configured")
            return false
        }
        val domain = try {
            DnsDomain(config.dnsDomain)
        } catch (e: IllegalArgumentException) {
            _status.value = TunnelStatus.Error("Invalid DNS tunnel domain: ${e.message}")
            return false
        }

        val deadSet = dnsResolverCache.deadEndpoints(domain.normalized)
        val configuredEndpoints = config.dnsResolvers.mapNotNull { DnsResolverEndpoint.parse(it) }
            .filterNot { it in deadSet }
        val cachedEndpoints = dnsResolverCache.load(domain.normalized)
        val candidates = DefaultDnsResolvers.mergeCandidates(
            configured = configuredEndpoints,
            cached = cachedEndpoints,
            systemResolvers = emptyList(),
            includeSeedFallback = config.dnsAutoScan || (configuredEndpoints.isEmpty() && cachedEndpoints.isEmpty())
        ).filterNot { it in deadSet }
        val maxSlots = config.parallelChannels.coerceIn(1, DnsTunnelTransport.MAX_RESOLVER_SLOTS)
        val scanLimit = (maxSlots * 2).coerceAtLeast(DnsResolverScanner.DEFAULT_MAX_RESULTS)

        val verifiedCandidates = if (config.dnsAutoScan) {
            _status.value = TunnelStatus.Connecting("Scanning ${candidates.size} DNS resolvers for ${domain.normalized}...")
            val scanner = DnsResolverScanner(socketFactory = socketFactory, tunDevice = tunDevice)
            scanner.scan(
                candidates = candidates,
                tunnelDomain = domain,
                sharedSecret = secretKeyBytes,
                checkHijack = true,
                maxVerified = scanLimit
            ).also { found ->
                val foundSet = found.map { it.endpoint }.toSet()
                val failed = candidates.filterNot { it in foundSet }
                dnsResolverCache.recordProbeResults(
                    domain = domain.normalized,
                    successes = found,
                    failures = failed,
                    nowEpochMs = Clock.System.now().toEpochMilliseconds()
                )
            }
        } else {
            candidates.take(scanLimit).map { ep ->
                DnsResolverCandidate(
                    endpoint = ep,
                    status = DnsResolverStatus.VERIFIED,
                    rttMs = 40L,
                    ednsPayloadSize = 1232
                )
            }
        }

        if (verifiedCandidates.isEmpty()) {
            WhiteLogger.w("WhiteTunnelEngine") { "No working DNS resolvers found for ${domain.normalized}" }
            return false
        }

        val labelProfile = if (config.dnsStealthLabels) {
            DnsLabelProfile.STEALTH_VARIABLE
        } else {
            DnsLabelProfile.STANDARD_57
        }
        val transport = DnsTunnelTransport(
            tunnelDomain = domain,
            sessionIndex = parseTunnelIp(config.tunnelSubnet),
            resolverCandidates = verifiedCandidates,
            socketFactory = socketFactory,
            tunDevice = tunDevice,
            labelProfile = labelProfile,
            maxQps = config.dnsMaxQps
        )
        if (!transport.start(scope)) {
            runCatching { transport.close() }
            return false
        }

        val oldDns = activeDnsTransport
        val oldChannels = activeChannels
        val oldJobs = keepaliveJobs
        val oldClients = activeTurnClients

        val verifiedSet = verifiedCandidates.map { it.endpoint }.toSet()
        val bgProbePool = candidates.filterNot { it in verifiedSet }.toMutableList()
        val bgProbeJob = scope.launch {
            val scanner = DnsResolverScanner(socketFactory = socketFactory, tunDevice = tunDevice)
            var cursor = 0
            while (isActive && activeDnsTransport === transport && bgProbePool.isNotEmpty()) {
                delay(45_000L)
                if (!isActive || activeDnsTransport !== transport) break
                val deadNow = dnsResolverCache.deadEndpoints(domain.normalized)
                val nextEp = bgProbePool.getOrNull(cursor % bgProbePool.size)
                cursor++
                if (nextEp == null || nextEp in deadNow) continue
                val res = runCatching {
                    scanner.scan(
                        candidates = listOf(nextEp),
                        tunnelDomain = domain,
                        sharedSecret = secretKeyBytes,
                        checkHijack = true,
                        maxVerified = 1
                    )
                }.getOrDefault(emptyList())
                dnsResolverCache.recordProbeResults(
                    domain = domain.normalized,
                    successes = res,
                    failures = if (res.isEmpty()) listOf(nextEp) else emptyList(),
                    nowEpochMs = Clock.System.now().toEpochMilliseconds()
                )
            }
        }

        activeDnsTransport = transport
        activeChannels = emptyList()
        keepaliveJobs = listOf(bgProbeJob)
        activeTurnClients = emptyList()
        activeRtcpEngines = emptyList()
        _activeDtlsEngines.clear()
        currentUsedDirect = false
        activeTier = TransportTier.TIER_DNS_TUNNEL

        val profile = TransportProfileResolver.resolve(TransportTier.TIER_DNS_TUNNEL)
        eatScheduler.applyProfile(profile)
        eatScheduler.updateChannelCount(verifiedCandidates.size)
        fecController.setMode(profile.defaultFecMode)
        fecController.autoAdapt = profile.autoAdaptFec

        // Send an initial encrypted heartbeat frame so the server registers this ClientSession immediately
        val initBuf = BufferView.allocate(BUFFER_HEADROOM + TurnMuxFrame.HEADER_SIZE + 64)
        TurnMuxFrame.writeHeader(
            buffer = initBuf,
            offset = BUFFER_HEADROOM,
            frameType = TurnMuxFrame.TYPE_CHAFF_HEARTBEAT,
            pathId = 0,
            timestamp100us = TurnMuxFrame.nowTimestamp100us(),
            pathSeqNum = 0L,
            streamOrFlowId = 0,
            flagsOrReserved = TurnMuxFrame.encodeFlags(TransportTier.TIER_DNS_TUNNEL),
            seqOrOffset = 0L
        )
        val cipherLen = noiseSession.encryptInPlace(
            buffer = initBuf,
            payloadOffset = BUFFER_HEADROOM,
            payloadLen = TurnMuxFrame.HEADER_SIZE
        )
        val cipherOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE
        val cipherBytes = ByteArray(cipherLen)
        initBuf.getBytes(cipherOffset, cipherBytes, 0, cipherLen)
        transport.enqueueOutboundFrame(cipherBytes)

        val snap = transport.snapshot()
        lastPingMs.store(snap.averageRttMs)

        runCatching { oldDns?.close() }
        oldJobs.forEach { it.cancel() }
        oldChannels.forEach { runCatching { it.close() } }
        if (oldClients.isNotEmpty()) {
            scope.launch {
                oldClients.forEach { runCatching { it.deallocate() } }
            }
        }
        return true
    }

    private fun startProgressiveExpansion() {
        if (isDnsTunnelMode) return
        progressiveExpansionJob?.cancel()
        val ports = if (config.serverPorts.isNotEmpty()) config.serverPorts else listOf(config.serverPort)
        val targetCount = config.targetChannelCount(currentUsedDirect)
        if (targetCount <= 1) return

        progressiveExpansionJob = scope.launch(Dispatchers.IO) {
            try {
                runProgressiveExpansion(currentUsedDirect, ports, targetCount)
            } catch (t: Throwable) {
                WhiteLogger.e("WhiteTunnelEngine", "Progressive channel expansion encountered an unexpected error: ${t.message}", t)
            }
        }
    }

    private suspend fun runProgressiveExpansion(
        useDirect: Boolean,
        ports: List<Int>,
        targetCount: Int
    ) {
        WhiteLogger.i("WhiteTunnelEngine") { "Starting progressive channel expansion (1 -> $targetCount streams, direct=$useDirect)..." }

        if (useDirect) {
            WhiteLogger.i("WhiteTunnelEngine") { "Starting parallel channel expansion for Direct WebRTC (1 -> $targetCount streams)..." }
            coroutineScope {
                val deferreds = (1 until targetCount).map { i ->
                    async(Dispatchers.IO) {
                        if (!isRunning.load() || !scope.isActive) return@async (i to null)
                        val res = setupSingleChannel(i, true, ports)
                        i to res
                    }
                }
                val results = deferreds.awaitAll()
                channelMigrationMutex.withLock {
                    if (!isRunning.load() || !scope.isActive) {
                        results.forEach { (_, res) ->
                            res?.channel?.close()
                            res?.keepalive?.cancel()
                            res?.turnClient?.let { scope.launch { it.deallocate() } }
                        }
                        return@withLock
                    }
                    for ((i, res) in results) {
                        if (res != null) {
                            activeChannels = activeChannels + res.channel
                            res.rtcpEngine?.let { activeRtcpEngines = activeRtcpEngines + it }
                            res.dtlsEngine?.let { _activeDtlsEngines.add(it) }
                            res.keepalive?.let { keepaliveJobs = keepaliveJobs + it }
                            res.turnClient?.let { activeTurnClients = activeTurnClients + it }

                            val nowConnectMs = Clock.System.now().toEpochMilliseconds()
                            channelLastOutboundTimeMs[i].store(nowConnectMs)
                            channelLastConsentSuccessMs[i].store(nowConnectMs)
                            WhiteLogger.i("WhiteTunnelEngine") { "Parallel expansion: Channel #$i online (${activeChannels.size}/$targetCount streams)" }
                        } else {
                            WhiteLogger.w("WhiteTunnelEngine") { "Parallel expansion: Channel #$i failed to connect" }
                        }
                    }
                    eatScheduler.updateChannelCount(activeChannels.size)
                    val updatedStats = _stats.value.copy(
                        activeChannels = activeChannels.size,
                        totalChannels = targetCount,
                        channels = buildChannelTelemetryList(targetCount, ports)
                    )
                    _stats.value = updatedStats
                    _status.value = TunnelStatus.Connected(updatedStats)
                }
            }
            WhiteLogger.i("WhiteTunnelEngine") { "Parallel channel expansion completed: ${activeChannels.size}/$targetCount active" }
        } else {
            for (i in 1 until targetCount) {
                if (!isRunning.load() || !scope.isActive) break

                // In relay mode: resolve additional dedicated relay sessions for multi-IP TURN diversity
                if (config.signalingSource.isNotBlank() && currentSessions.size < targetCount && currentSessions.size <= i) {
                    try {
                        WhiteLogger.d("WhiteTunnelEngine") { "Progressive expansion: resolving dedicated relay session for Channel #$i..." }
                        val extra = signalingResolver.resolve(
                            providerType = config.providerType,
                            source = config.signalingSource.trim(),
                            count = 1
                        )
                        if (extra.isNotEmpty()) {
                            val newSession = extra.first()
                            currentSessions.add(newSession)
                            WhiteLogger.i("WhiteTunnelEngine") { "Progressive expansion: dedicated session acquired for Channel #$i (${newSession.username})" }
                        }
                    } catch (t: Throwable) {
                        WhiteLogger.w("WhiteTunnelEngine") { "Progressive expansion: session resolution for Channel #$i skipped (${t.message})" }
                    }
                }

                // Natural pacing between channel connections
                delay(40L)

                try {
                    var res = setupSingleChannel(i, false, ports)
                    // Quick retry if transient UDP packet loss occurred
                    if (res == null && isRunning.load() && scope.isActive) {
                        delay(100L)
                        WhiteLogger.d("WhiteTunnelEngine") { "Progressive expansion: Retrying Channel #$i setup..." }
                        res = setupSingleChannel(i, false, ports)
                    }

                    if (res != null) {
                        channelMigrationMutex.withLock {
                            if (!isRunning.load() || !scope.isActive) {
                                runCatching { res.channel.close() }
                                res.keepalive?.cancel()
                                res.turnClient?.let { scope.launch { it.deallocate() } }
                                return@withLock
                            }

                            activeChannels = activeChannels + res.channel
                            res.rtcpEngine?.let { activeRtcpEngines = activeRtcpEngines + it }
                            res.dtlsEngine?.let { _activeDtlsEngines.add(it) }
                            res.keepalive?.let { keepaliveJobs = keepaliveJobs + it }
                            res.turnClient?.let { activeTurnClients = activeTurnClients + it }

                            val nowConnectMs = Clock.System.now().toEpochMilliseconds()
                            channelLastOutboundTimeMs[i].store(nowConnectMs)
                            channelLastConsentSuccessMs[i].store(nowConnectMs)

                            eatScheduler.updateChannelCount(activeChannels.size)
                            val updatedStats = _stats.value.copy(
                                activeChannels = activeChannels.size,
                                totalChannels = targetCount,
                                channels = buildChannelTelemetryList(targetCount, ports)
                            )
                            _stats.value = updatedStats
                            _status.value = TunnelStatus.Connected(updatedStats)
                        }
                        WhiteLogger.i("WhiteTunnelEngine") { "Progressive expansion: Channel #$i online (${activeChannels.size}/$targetCount streams)" }
                    } else {
                        WhiteLogger.w("WhiteTunnelEngine") { "Progressive expansion: Channel #$i failed to connect, continuing" }
                    }
                } catch (e: Exception) {
                    WhiteLogger.w("WhiteTunnelEngine") { "Progressive expansion: Channel #$i error: ${e.message}" }
                }
            }
            WhiteLogger.i("WhiteTunnelEngine") { "Progressive channel expansion completed: ${activeChannels.size}/$targetCount active" }
        }
    }

    private suspend fun performStunHandshake(
        channel: UdpSocketChannel,
        channelIdx: Int,
        timeoutMs: Long = 1500L
    ): Boolean {
        val reqBuf = BufferView.allocate(512)
        val respBuf = BufferView.allocate(512)
        val sharedSecret = secretKeyBytes

        val attempts = if (timeoutMs > 500L) 2 else 1
        val perAttemptTimeout = timeoutMs / attempts

        for (attempt in 1..attempts) {
            val txId = ByteArray(12).apply {
                CryptoProvider.secureRandomBytes(this)
            }
            val reqLen = StunCodec.createIceBindingRequest(
                serverUfrag = "whitertc-client",
                clientUfrag = "whitertc-server",
                serverIcePwd = sharedSecret,
                transactionId = txId,
                priority = 0x6e0000ffL,
                tieBreaker = 0x1122334455667788L,
                targetBuffer = reqBuf
            )

            val startTime = Clock.System.now().toEpochMilliseconds()
            try {
                channel.send(reqBuf, offset = 0, length = reqLen)
            } catch (_: Exception) {}

            val deadline = Clock.System.now().toEpochMilliseconds() + perAttemptTimeout
            while (Clock.System.now().toEpochMilliseconds() < deadline) {
                val n = try { channel.receive(respBuf) } catch (_: Exception) { -1 }
                if (n > 0) {
                    val decoded = StunCodec.decodeMessage(respBuf, 0, n)
                    if (decoded != null && decoded.messageType == StunCodec.BINDING_SUCCESS && decoded.transactionId.contentEquals(txId)) {
                        val handshakeRtt = (Clock.System.now().toEpochMilliseconds() - startTime).coerceAtLeast(1L)
                        lastPingMs.store(handshakeRtt)
                        channelRttMs.getOrNull(channelIdx)?.store(handshakeRtt)
                        return true
                    }
                }
                delay(10)
            }
        }
        return false
    }

    private suspend fun performDtlsHandshake(
        channel: UdpSocketChannel,
        dtls: CovertDtlsEngine
    ): Boolean {
        val flight1 = dtls.onStunBindingValidated() ?: return false
        val sendBuf = BufferView.allocate(2048)
        sendBuf.putBytes(0, flight1)
        try {
            channel.send(sendBuf, offset = 0, length = flight1.size)
        } catch (_: Exception) {
            return false
        }

        val recvBuf = BufferView.allocate(2048)
        val arr = ByteArray(2048)
        val deadline = Clock.System.now().toEpochMilliseconds() + 3000L
        var lastSendTime = Clock.System.now().toEpochMilliseconds()

        while (Clock.System.now().toEpochMilliseconds() < deadline) {
            val n = try { channel.receive(recvBuf) } catch (_: Exception) { -1 }
            if (n > 0) {
                recvBuf.getBytes(0, arr, 0, n)
                val b0 = arr[0].toInt() and 0xFF
                if (b0 in 20..25) {
                    val nextFlight = dtls.processInboundDtlsPacket(arr, 0, n)
                    if (nextFlight != null) {
                        sendBuf.putBytes(0, nextFlight)
                        try {
                            channel.send(sendBuf, offset = 0, length = nextFlight.size)
                            lastSendTime = Clock.System.now().toEpochMilliseconds()
                        } catch (_: Exception) {
                            return false
                        }
                    }
                    if (dtls.state.get() == PortHandshakeState.SRTP_ACTIVE) {
                        return true
                    }
                }
            } else {
                val now = Clock.System.now().toEpochMilliseconds()
                if (now - lastSendTime > 800L) {
                    val retransmit = if (dtls.state.get() == PortHandshakeState.DTLS_HANDSHAKING) {
                        dtls.buildClientHelloFlight1()
                    } else null
                    if (retransmit != null) {
                        sendBuf.putBytes(0, retransmit)
                        try {
                            channel.send(sendBuf, offset = 0, length = retransmit.size)
                            lastSendTime = now
                        } catch (_: Exception) {}
                    }
                }
            }
            delay(10)
        }
        return dtls.state.get() == PortHandshakeState.SRTP_ACTIVE
    }

    private fun sendWarmupProbes(channels: List<UdpSocketChannel>) {
        if (channels.isEmpty() || isDirectWebRtc) return
        scope.launch {
            for (idx in channels.indices) {
                val ch = channels[idx]
                if (!ch.isOpen) continue
                try {
                    val pingBytes = buildWarmupPingPacket(idx)
                    val buf = BufferView.allocateDirect(BUFFER_HEADROOM + TurnMuxFrame.HEADER_SIZE + pingBytes.size + 256)
                    buf.putBytes(BUFFER_HEADROOM + TurnMuxFrame.HEADER_SIZE, pingBytes)

                    TurnMuxFrame.writeHeader(
                        buffer = buf,
                        offset = BUFFER_HEADROOM,
                        frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                        pathId = idx,
                        timestamp100us = TurnMuxFrame.nowTimestamp100us(),
                        pathSeqNum = 1L,
                        streamOrFlowId = 0,
                        flagsOrReserved = TurnMuxFrame.encodeFlags(activeTier),
                        seqOrOffset = 0L
                    )

                    val totalPlainLen = TurnMuxFrame.HEADER_SIZE + pingBytes.size
                    val cipherLen = noiseSession.encryptInPlace(
                        buffer = buf,
                        payloadOffset = BUFFER_HEADROOM,
                        payloadLen = totalPlainLen
                    )
                    val cipherOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE
                    val framed = mediaFramer.framePacket(
                        buffer = buf,
                        payloadOffset = cipherOffset,
                        payloadLen = cipherLen
                    )
                    ch.send(framed, offset = 0, length = framed.capacity())
                } catch (_: Exception) {}
            }
        }
    }

    private fun buildWarmupPingPacket(channelIdx: Int): ByteArray {
        val pkt = ByteArray(28)
        pkt[0] = 0x45.toByte()
        pkt[1] = 0x00.toByte()
        pkt[2] = 0x00.toByte(); pkt[3] = 0x1C.toByte()
        pkt[4] = 0x57.toByte(); pkt[5] = 0x50.toByte()
        pkt[6] = 0x40.toByte(); pkt[7] = 0x00.toByte()
        pkt[8] = 64.toByte()
        pkt[9] = 1.toByte()
        pkt[12] = 10.toByte(); pkt[13] = 8.toByte(); pkt[14] = 0.toByte(); pkt[15] = 2.toByte()
        pkt[16] = 10.toByte(); pkt[17] = 8.toByte(); pkt[18] = 0.toByte(); pkt[19] = 1.toByte()

        var ipSum = 0
        for (i in 0 until 20 step 2) {
            if (i != 10) {
                ipSum += ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
            }
        }
        while ((ipSum ushr 16) > 0) {
            ipSum = (ipSum and 0xFFFF) + (ipSum ushr 16)
        }
        val ipChecksum = (ipSum.inv()) and 0xFFFF
        pkt[10] = (ipChecksum ushr 8).toByte()
        pkt[11] = (ipChecksum and 0xFF).toByte()

        pkt[20] = 8.toByte()
        pkt[21] = 0.toByte()
        pkt[24] = 0x12.toByte(); pkt[25] = 0x34.toByte()
        pkt[26] = (channelIdx shr 8).toByte(); pkt[27] = (channelIdx and 0xFF).toByte()

        var icmpSum = 0
        for (i in 20 until 28 step 2) {
            if (i != 22) {
                icmpSum += ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
            }
        }
        while ((icmpSum ushr 16) > 0) {
            icmpSum = (icmpSum and 0xFFFF) + (icmpSum ushr 16)
        }
        val icmpChecksum = (icmpSum.inv()) and 0xFFFF
        pkt[22] = (icmpChecksum ushr 8).toByte()
        pkt[23] = (icmpChecksum and 0xFF).toByte()
        return pkt
    }

    private suspend fun runConsentKeepalive() {
        val reqBuf = BufferView.allocate(512)
        val sharedSecret = secretKeyBytes
        while (isRunning.load() && scope.isActive) {
            // libwebrtc p2p_constants.h: kStrongAndStableWritableConnectionPingInterval = 2500ms
            // ICE connectivity checks on active stable pair: 2500ms +/- 10% jitter (2250..2750ms).
            // When custom consentTimeoutMs is configured (< 2000ms in unit tests), adapt check cadence accordingly.
            val jitteredDelayMs = if (config.consentTimeoutMs < 2000L) {
                (config.consentTimeoutMs / 4).coerceAtLeast(30L)
            } else {
                2250L + (0..500).random()
            }
            delay(jitteredDelayMs)
            val channels = activeChannels
            val nowMs = Clock.System.now().toEpochMilliseconds()
            for (i in channels.indices) {
                val ch = channels[i]
                if (!ch.isOpen || !ch.isConnected) continue

                // RFC 7675 Section 5.1: Consent Expiry
                // If 30 seconds have passed without receiving a valid STUN Binding Response to a Consent Check,
                // the endpoint MUST consider consent to have expired and MUST cease sending data on that candidate pair.
                val lastSuccess = channelLastConsentSuccessMs[i].load()
                if (lastSuccess > 0L && (nowMs - lastSuccess) >= config.consentTimeoutMs) {
                    WhiteLogger.w("WhiteTunnelEngine") { "RFC 7675 Consent expired on channel $i (${nowMs - lastSuccess}ms >= ${config.consentTimeoutMs}ms)" }
                    runCatching { ch.close() }
                    channelLastConsentSuccessMs[i].store(0L)
                    eatScheduler.setPathActive(i, false)

                    val anyOtherAlive = channels.indices.any { idx ->
                        if (idx == i) false
                        else {
                            val s = channelLastConsentSuccessMs[idx].load()
                            s > 0L && (nowMs - s) < config.consentTimeoutMs && channels[idx].isOpen && channels[idx].isConnected
                        }
                    }

                    if (!anyOtherAlive) {
                        WhiteLogger.w("WhiteTunnelEngine") { "All channels lost consent. Triggering full auto-reconnect..." }
                        triggerAutoReconnect("RFC 7675 Consent expired on all channels")
                    } else {
                        WhiteLogger.i("WhiteTunnelEngine") { "Triggering self-healing for channel #$i while remaining channels handle traffic..." }
                        val ports = if (config.serverPorts.isNotEmpty()) config.serverPorts else listOf(config.serverPort)
                        reconnectSingleChannel(i, currentUsedDirect, ports)
                    }
                    continue
                }

                val txId = ByteArray(12).apply {
                    CryptoProvider.secureRandomBytes(this)
                }
                val reqLen = StunCodec.createIceBindingRequest(
                    serverUfrag = "whitertc-client",
                    clientUfrag = "whitertc-server",
                    serverIcePwd = sharedSecret,
                    transactionId = txId,
                    priority = 0x6e0000ffL,
                    tieBreaker = 0x1122334455667788L,
                    useCandidate = false,
                    targetBuffer = reqBuf
                )
                val probeKey = ByteArrayKey(txId)
                synchronized(pendingStunProbes) {
                    pendingStunProbes[probeKey] = nowMs
                }
                try {
                    ch.send(reqBuf, offset = 0, length = reqLen)
                } catch (_: Exception) {
                    synchronized(pendingStunProbes) {
                        pendingStunProbes.remove(probeKey)
                    }
                }
            }
            synchronized(pendingStunProbes) {
                if (pendingStunProbes.size > 64) {
                    val cutoff = Clock.System.now().toEpochMilliseconds() - 8000L
                    val it = pendingStunProbes.entries.iterator()
                    while (it.hasNext()) {
                        if (it.next().value < cutoff) it.remove()
                    }
                }
            }
        }
    }

    private suspend fun runUnderlayWatchdog() {
        var lastDirectProbeTimeMs = Clock.System.now().toEpochMilliseconds()
        while (isRunning.load() && scope.isActive) {
            val checkInterval = if (config.consentTimeoutMs < 2000L) {
                (config.consentTimeoutMs / 4).coerceAtLeast(30L)
            } else {
                1000L
            }
            delay(checkInterval)
            if (!isRunning.load() || isReconnecting.load()) continue
            val nowMs = Clock.System.now().toEpochMilliseconds()
            val dnsLastRespMs = if (isDnsTunnelMode) {
                activeDnsTransport?.snapshot()?.lastResponseEpochMs ?: 0L
            } else 0L
            val effectiveInboundMs = maxOf(lastInboundPacketTimeMs.load(), dnsLastRespMs)
            val silenceDuration = nowMs - effectiveInboundMs
            val maxSilenceMs = config.consentTimeoutMs
            if (silenceDuration > maxSilenceMs) {
                triggerAutoReconnect("Inbound silence ${silenceDuration}ms (threshold=${maxSilenceMs}ms)", seamless = false)
                continue
            }

            // If operating on TURN fallback in AUTO mode, periodically probe Direct path
            val isOperatingOnTurn = activeTurnClients.isNotEmpty() || activeChannels.any { it is TurnRelayedSocketChannel }
            if (isOperatingOnTurn && config.connectionMode == WhiteRtcConfig.MODE_AUTO && config.seamlessMigrationEnabled) {
                val probeInterval = if (config.directProbeIntervalMs != WhiteRtcConfig.DEFAULT_DIRECT_PROBE_INTERVAL_MS) {
                    config.directProbeIntervalMs
                } else if (config.consentTimeoutMs < 2000L) {
                    config.consentTimeoutMs.coerceAtLeast(100L)
                } else {
                    WhiteRtcConfig.DEFAULT_DIRECT_PROBE_INTERVAL_MS
                }
                if (nowMs - lastDirectProbeTimeMs >= probeInterval) {
                    lastDirectProbeTimeMs = nowMs
                    val probeTimeout = minOf(1200L, maxOf(50L, probeInterval / 2))
                    val templateStillActive = if (config.unreachableHosts.isNotEmpty() || config.reachableHosts.isNotEmpty()) {
                        connectivityProber.evaluateTemplate(
                            unreachableHosts = config.unreachableHosts,
                            reachableHosts = config.reachableHosts,
                            timeoutMs = probeTimeout
                        )
                    } else false

                    val directReachable = isDirectServerReachable(timeoutMs = probeTimeout)
                    WhiteLogger.d("WhiteTunnelEngine") {
                        "[Migration Monitor] Pulse check -> Direct VPS reachable=$directReachable, templateStillActive=$templateStillActive"
                    }

                    if (!templateStillActive && directReachable) {
                        WhiteLogger.i("WhiteTunnelEngine") {
                            "[Migration Monitor] Direct VPS reachable and template condition cleared! Triggering seamless migration from fallback relay to Direct WebRTC..."
                        }
                        triggerAutoReconnect("Direct connectivity restored from TURN fallback", seamless = true)
                    }
                }
            }
        }
    }

    private fun reconnectSingleChannel(channelIndex: Int, useDirect: Boolean, ports: List<Int>) {
        if (!channelReconnecting[channelIndex].compareAndSet(false, true)) {
            return
        }
        scope.launch(Dispatchers.IO) {
            try {
                WhiteLogger.i("WhiteTunnelEngine") { "Self-healing: attempting reconnect for channel #$channelIndex..." }
                var res: ChannelSetupResult? = null
                val maxRetries = 4
                for (attempt in 1..maxRetries) {
                    if (!isRunning.load() || !scope.isActive) break
                    res = setupSingleChannel(channelIndex, useDirect, ports)
                    if (res != null) break
                    if (attempt < maxRetries) {
                        val backoffMs = 1500L * attempt
                        WhiteLogger.w("WhiteTunnelEngine") {
                            "Self-healing: Channel #$channelIndex attempt $attempt/$maxRetries failed, retrying in ${backoffMs}ms..."
                        }
                        delay(backoffMs)
                    }
                }
                if (res != null) {
                    channelMigrationMutex.withLock {
                        if (!isRunning.load() || !scope.isActive) {
                            runCatching { res.channel.close() }
                            res.keepalive?.cancel()
                            res.turnClient?.let { scope.launch { it.deallocate() } }
                            return@withLock
                        }

                        if (channelIndex < activeChannels.size) {
                            val oldCh = activeChannels[channelIndex]
                            runCatching { oldCh.close() }
                            val newChannels = activeChannels.toMutableList()
                            newChannels[channelIndex] = res.channel
                            activeChannels = newChannels
                        } else {
                            activeChannels = activeChannels + res.channel
                        }

                        res.rtcpEngine?.let { rtcp ->
                            val newRtcp = activeRtcpEngines.toMutableList()
                            if (channelIndex < newRtcp.size) newRtcp[channelIndex] = rtcp else newRtcp.add(rtcp)
                            activeRtcpEngines = newRtcp
                        }
                        res.dtlsEngine?.let { dtls ->
                            if (channelIndex < _activeDtlsEngines.size) _activeDtlsEngines[channelIndex] = dtls else _activeDtlsEngines.add(dtls)
                        }
                        res.keepalive?.let { k ->
                            val newKeep = keepaliveJobs.toMutableList()
                            if (channelIndex < newKeep.size) newKeep[channelIndex] = k else newKeep.add(k)
                            keepaliveJobs = newKeep
                        }
                        res.turnClient?.let { tc ->
                            val newClients = activeTurnClients.toMutableList()
                            if (channelIndex < newClients.size) newClients[channelIndex] = tc else newClients.add(tc)
                            activeTurnClients = newClients
                        }

                        val nowConnectMs = Clock.System.now().toEpochMilliseconds()
                        channelLastOutboundTimeMs[channelIndex].store(nowConnectMs)
                        channelLastConsentSuccessMs[channelIndex].store(nowConnectMs)
                        eatScheduler.setPathActive(channelIndex, true)
                        eatScheduler.updateChannelCount(activeChannels.size)
                    }
                    WhiteLogger.i("WhiteTunnelEngine") { "Self-healing: Channel #$channelIndex restored and online!" }
                } else {
                    WhiteLogger.w("WhiteTunnelEngine") { "Self-healing: Channel #$channelIndex failed to reconnect" }
                }
            } catch (e: Exception) {
                WhiteLogger.e("WhiteTunnelEngine", "Self-healing: Error restoring channel #$channelIndex: ${e.message}", e)
            } finally {
                channelReconnecting[channelIndex].store(false)
            }
        }
    }

    private fun triggerAutoReconnect(reason: String, seamless: Boolean = false) {
        if (!isAutoReconnecting.compareAndSet(false, true)) return
        WhiteLogger.i("WhiteTunnelEngine") { "Triggering auto-reconnect: $reason (seamless=$seamless)" }
        scope.launch {
            try {
                if (!seamless) {
                    _status.value = TunnelStatus.Connecting("Network roaming: reconnecting ($reason)...")
                }
                var attempts = 0
                while (isRunning.load() && scope.isActive) {
                    attempts++
                    val reconnected = reconnect()
                    if (reconnected && hasActiveTransportPath) {
                        val activeCount = activeDnsTransport?.snapshot()?.healthySlots ?: activeChannels.size
                        WhiteLogger.i("WhiteTunnelEngine") { "Successfully reconnected ($activeCount channels active)" }
                        break
                    }
                    val backoff = (300L * attempts).coerceAtMost(2000L)
                    delay(backoff)
                }
            } catch (e: Throwable) {
                WhiteLogger.e("WhiteTunnelEngine", "Auto-reconnect failed: ${e.message}", e)
            } finally {
                isAutoReconnecting.store(false)
            }
        }
    }

    private suspend fun runRtcpFeedbackLoop() {
        while (isRunning.load() && scope.isActive) {
            // Chromium rtcp_sender.cc: interval varied randomly over [1/2, 3/2] * base 1000ms (500..1500ms)
            delay(500L + (0..1000).random().toLong())
            val nowWall = Clock.System.now().toEpochMilliseconds()
            val nowMono = monotonicNanos()
            val channels = activeChannels

            val primaryChannel = channels.firstOrNull() ?: continue
            val rtcp = activeRtcpEngines.firstOrNull() ?: continue
            if (isDirectWebRtc) {
                val lastSuccess = channelLastConsentSuccessMs.getOrNull(0)?.load() ?: 0L
                if (lastSuccess > 0L && (nowWall - lastSuccess) >= config.consentTimeoutMs) {
                    continue
                }
            }
            val primaryFramer = mimicFramerForPort(0)
            val compound = rtcp.buildCompoundSrtcpPacket(
                nowWallMs = nowWall,
                nowMonoNanos = nowMono,
                currentRtpTimestamp = primaryFramer.currentRtpTimestamp
            )
            if (compound != null) {
                try {
                    val view = BufferView.wrap(compound)
                    primaryChannel.send(view, offset = 0, length = compound.size)
                    channelBytesOut.getOrNull(0)?.addAndFetch(compound.size.toLong())
                    bytesOut.addAndFetch(compound.size.toLong())
                    packetsOut.addAndFetch(1L)
                } catch (_: Exception) {}
            }
        }
    }

    private suspend fun runTunToUdpWorker() {
        val tun = tunDevice ?: return
        val buffer = BufferView.allocateDirect(config.mtu + 1024)

        while (isRunning.load() && scope.isActive) {
            val payloadSlice = buffer.slice(IP_PAYLOAD_OFFSET, config.mtu)
            val bytesRead = tun.read(payloadSlice)
            if (bytesRead <= 0) {
                delay(1)
                continue
            }

            bytesOut.addAndFetch(bytesRead.toLong())
            packetsOut.addAndFetch(1L)

            val dnsTransport = activeDnsTransport
            if (dnsTransport != null && dnsTransport.isActive) {
                val flowHash = NetworkFlowHash.computeFiveTupleHash(buffer, IP_PAYLOAD_OFFSET, bytesRead)
                val ts = TurnMuxFrame.nowTimestamp100us()
                TurnMuxFrame.writeHeader(
                    buffer = buffer,
                    offset = BUFFER_HEADROOM,
                    frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                    pathId = 0,
                    timestamp100us = ts,
                    pathSeqNum = 0L,
                    streamOrFlowId = flowHash,
                    flagsOrReserved = TurnMuxFrame.encodeFlags(TransportTier.TIER_DNS_TUNNEL),
                    seqOrOffset = 0L
                )
                val totalPlainLen = TurnMuxFrame.HEADER_SIZE + bytesRead
                val cipherLen = noiseSession.encryptInPlace(
                    buffer = buffer,
                    payloadOffset = BUFFER_HEADROOM,
                    payloadLen = totalPlainLen
                )
                val cipherOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE
                val cipherBytes = ByteArray(cipherLen)
                buffer.getBytes(cipherOffset, cipherBytes, 0, cipherLen)
                var enqueued = dnsTransport.enqueueOutboundFrame(cipherBytes)
                var backpressureSpins = 0
                while (!enqueued && isRunning.load() && dnsTransport.isActive && backpressureSpins < 200) {
                    delay(1)
                    enqueued = dnsTransport.enqueueOutboundFrame(cipherBytes)
                    backpressureSpins++
                }
                continue
            }

            val currentChannels = activeChannels
            if (currentChannels.isEmpty()) continue

            if (eatScheduler.channelCount != currentChannels.size) {
                eatScheduler.updateChannelCount(currentChannels.size)
            }


            while (true) {
                val pacingWaitNs = eatScheduler.getPacingWaitNanos(monotonicNanos(), bytesRead)
                if (pacingWaitNs <= 0L) break
                parkNanos(pacingWaitNs.coerceAtMost(10_000_000L))
            }

            val decision = eatScheduler.schedulePacket(
                buf = buffer,
                offset = IP_PAYLOAD_OFFSET,
                pktLenBytes = bytesRead
            )

            val targetChannel = currentChannels.getOrNull(decision.pathId) ?: currentChannels.firstOrNull() ?: continue
            if (isDirectWebRtc) {
                val lastSuccess = channelLastConsentSuccessMs.getOrNull(decision.pathId)?.load() ?: 0L
                if (lastSuccess > 0L && (Clock.System.now().toEpochMilliseconds() - lastSuccess) >= config.consentTimeoutMs) {
                    continue
                }
            }
            val ts = TurnMuxFrame.nowTimestamp100us()
            TurnMuxFrame.writeHeader(
                buffer = buffer,
                offset = BUFFER_HEADROOM,
                frameType = TurnMuxFrame.TYPE_L3_DATAGRAM,
                pathId = decision.pathId,
                timestamp100us = ts,
                pathSeqNum = decision.pathSeq,
                streamOrFlowId = decision.flowHash,
                flagsOrReserved = TurnMuxFrame.encodeFlags(activeTier),
                seqOrOffset = decision.tseq
            )

            val totalPlainLen = TurnMuxFrame.HEADER_SIZE + bytesRead

            val parities: List<BufferView>
            val (sentOffset, sentLen) = if (isWebRtcMimic) {
                val framer = mimicFramerForPort(decision.pathId)
                val profile = MediaTrackProfile.forPortIndex(decision.pathId)
                val isAudio = !profile.isVideoVp8
                val headerLen = if (isAudio) WebRtcMimicFramer.OPUS_HEADER_LEN else WebRtcMimicFramer.VP8_HEADER_LEN
                val outerHeaderOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE - headerLen

                if (isAudio) {
                    framer.writeOpusSrtpHeader(buffer, outerHeaderOffset)
                } else {
                    framer.writeVp8SrtpHeader(buffer, outerHeaderOffset)
                }

                val cipherLen = noiseSession.encryptInPlace(
                    buffer = buffer,
                    payloadOffset = BUFFER_HEADROOM,
                    payloadLen = totalPlainLen,
                    aadOffset = outerHeaderOffset,
                    aadLen = headerLen
                )

                parities = emptyList()
                outerHeaderOffset to (headerLen + cipherLen)
            } else {
                val cipherLen = noiseSession.encryptInPlace(
                    buffer = buffer,
                    payloadOffset = BUFFER_HEADROOM,
                    payloadLen = totalPlainLen
                )
                val cipherOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE
                val cipherSlice = buffer.slice(cipherOffset, cipherLen)
                val seq = buffer.getLong(cipherOffset + 4)
                parities = fecController.onOutgoingDataPacket(
                    seq = seq,
                    data = cipherSlice,
                    bufferHeadroom = BUFFER_HEADROOM
                )
                val framed = mediaFramer.framePacket(
                    buffer = buffer,
                    payloadOffset = cipherOffset,
                    payloadLen = cipherLen
                )
                0 to framed.capacity()
            }

            try {
                targetChannel.send(buffer, offset = sentOffset, length = sentLen)
                consecutiveWriteFailures.store(0)
                channelBytesOut.getOrNull(decision.pathId)?.addAndFetch(sentLen.toLong())
                channelLastOutboundTimeMs.getOrNull(decision.pathId)?.store(Clock.System.now().toEpochMilliseconds())
                if (isWebRtcMimic) {
                    activeRtcpEngines.getOrNull(decision.pathId)?.onRtpPacketSent(
                        (sentLen - WebRtcMimicFramer.RTP_CLEAR_HEADER_LEN).coerceAtLeast(0)
                    )
                }
            } catch (e: Exception) {
                val fails = consecutiveWriteFailures.addAndFetch(1)
                if (fails >= 3 && !isReconnecting.load()) {
                    triggerAutoReconnect("Outbound write errors (${e.message})")
                }
            }

            for (parityBuf in parities) {
                val parityDecision = eatScheduler.schedulePacket(
                    buf = parityBuf,
                    offset = BUFFER_HEADROOM,
                    pktLenBytes = TarotFecController.getParityPacketLength(parityBuf, BUFFER_HEADROOM)
                )
                val parityChannel = currentChannels.getOrNull(parityDecision.pathId) ?: targetChannel
                val framedParity = fecController.frameParityPacket(
                    parityBuf = parityBuf,
                    framer = mediaFramer,
                    bufferHeadroom = BUFFER_HEADROOM
                )
                if (parityChannel.isOpen) {
                    try {
                        parityChannel.send(framedParity, offset = 0, length = framedParity.capacity())
                    } catch (_: Exception) {}
                }
            }
        }
    }

    private suspend fun runUdpToTunWorker() {
        val readBuffer = BufferView.allocateDirect(32 * 2048)
        val multiplexer = socketFactory.createMultiplexer()

        try {
            while (isRunning.load() && scope.isActive) {
                val currentChannels = activeChannels
                if (currentChannels.isEmpty()) {
                    delay(10)
                    continue
                }


                val readableIndices = try {
                    multiplexer.selectReadable(currentChannels, 10L)
                } catch (_: Exception) {
                    emptyList()
                }

                if (readableIndices.isNotEmpty()) {
                    for (channelIdx in readableIndices) {
                        val channel = currentChannels.getOrNull(channelIdx) ?: continue
                        val offsets = IntArray(32)
                        val lengths = IntArray(32)
                        val batchCount = try {
                            channel.receiveBatch(readBuffer, offsets, lengths, 32, 2048)
                        } catch (_: Exception) {
                            -1
                        }

                        if (batchCount > 0) {
                            lastInboundPacketTimeMs.store(Clock.System.now().toEpochMilliseconds())
                            consecutiveWriteFailures.store(0)
                            for (i in 0 until batchCount) {
                                val bytesRead = lengths[i]
                                if (bytesRead <= 0) continue
                                
                                bytesIn.addAndFetch(bytesRead.toLong())
                                packetsIn.addAndFetch(1L)
                                channelBytesIn.getOrNull(channelIdx)?.addAndFetch(bytesRead.toLong())

                                val slice = readBuffer.slice(offsets[i], bytesRead)
                                processIncomingUdpPacket(slice, bytesRead, channelIdx)
                            }
                        }
                    }
                }
            }
        } finally {
            runCatching { multiplexer.close() }
        }
    }

    private suspend fun runDnsInboundToTunWorker() {
        while (isRunning.load() && scope.isActive) {
            val transport = activeDnsTransport
            if (transport == null || !transport.isActive) {
                delay(15)
                continue
            }
            val cipherBytes = try {
                transport.inboundFrameChannel.receive()
            } catch (_: Throwable) {
                if (!isRunning.load() || !scope.isActive) break
                delay(10)
                continue
            }
            if (cipherBytes.size < NoiseTunnelSession.CRYPTO_OVERHEAD) continue

            lastInboundPacketTimeMs.store(Clock.System.now().toEpochMilliseconds())
            consecutiveWriteFailures.store(0)
            bytesIn.addAndFetch(cipherBytes.size.toLong())
            packetsIn.addAndFetch(1L)

            val buf = BufferView.wrap(cipherBytes)
            val plainLen = noiseSession.decryptInPlace(
                buffer = buf,
                frameOffset = 0,
                frameLen = cipherBytes.size
            )
            if (plainLen >= TurnMuxFrame.HEADER_SIZE) {
                dispatchDecryptedPacket(
                    buffer = buf,
                    plainOffset = NoiseTunnelSession.HEADER_SIZE,
                    plainLen = plainLen
                )
            }
        }
    }

    private fun processIncomingUdpPacket(packetBuffer: BufferView, packetLen: Int, channelIdx: Int) {
        if (packetLen < 1) return

        when (Rfc7983Demux.classify(packetBuffer, 0, packetLen)) {
            Rfc7983PacketType.STUN -> {
                val decoded = StunCodec.decodeMessage(packetBuffer, 0, packetLen)
                if (decoded != null && decoded.messageType == StunCodec.BINDING_SUCCESS) {
                    val nowMs = Clock.System.now().toEpochMilliseconds()
                    lastInboundPacketTimeMs.store(nowMs)
                    consecutiveWriteFailures.store(0)
                    channelLastConsentSuccessMs.getOrNull(channelIdx)?.store(nowMs)
                    val probeKey = ByteArrayKey(decoded.transactionId)
                    val sendTime = synchronized(pendingStunProbes) {
                        pendingStunProbes.remove(probeKey)
                    }
                    if (sendTime != null) {
                        val sampleRtt = (Clock.System.now().toEpochMilliseconds() - sendTime).coerceAtLeast(1L)
                        val prev = lastPingMs.load()
                        val smoothed = if (prev <= 0L) sampleRtt else (prev * 7 + sampleRtt * 3) / 10
                        lastPingMs.store(smoothed)
                        channelRttMs.getOrNull(channelIdx)?.store(smoothed)
                    }
                }
            }
            Rfc7983PacketType.SRTCP -> {
                activeRtcpEngines.getOrNull(channelIdx)?.processInboundSrtcpPacket(
                    buffer = packetBuffer,
                    offset = 0,
                    length = packetLen,
                    arrivalNanos = monotonicNanos()
                )
            }
            Rfc7983PacketType.SRTP -> {
                val mimicDeframed = mimicFramer.deframePacket(packetBuffer, 0, packetLen)
                if (mimicDeframed != null) {
                    activeRtcpEngines.getOrNull(channelIdx)?.onRtpPacketReceived(
                        senderSsrc = mimicDeframed.ssrc,
                        rtpSeq = mimicDeframed.rtpSeq,
                        rtpTimestamp = mimicDeframed.rtpTimestamp,
                        twccSeq = if (mimicDeframed.twccSeq >= 0) mimicDeframed.twccSeq else mimicDeframed.rtpSeq,
                        arrivalNanos = monotonicNanos()
                    )
                    val cipherSlice = mimicDeframed.payload
                    if (cipherSlice.capacity() >= 1 && TarotFecController.isParityPacket(cipherSlice)) {
                        val recoveredList = fecController.onIncomingParityPacket(cipherSlice)
                        for (recovered in recoveredList) {
                            val recoveredCipher = recovered.bufferView
                            val plainLen = noiseSession.decryptInPlace(
                                buffer = recoveredCipher,
                                frameOffset = 0,
                                frameLen = recoveredCipher.capacity()
                            )
                            if (plainLen >= TurnMuxFrame.HEADER_SIZE) {
                                dispatchDecryptedPacket(
                                    buffer = recoveredCipher,
                                    plainOffset = NoiseTunnelSession.HEADER_SIZE,
                                    plainLen = plainLen
                                )
                            }
                        }
                    } else if (cipherSlice.capacity() >= NoiseTunnelSession.CRYPTO_OVERHEAD) {
                        val seq = cipherSlice.getLong(4)
                        fecController.onIncomingDataPacket(seq, cipherSlice)

                        val cipherOffset = mimicDeframed.headerLen
                        val plainLen = noiseSession.decryptInPlace(
                            buffer = packetBuffer,
                            frameOffset = cipherOffset,
                            frameLen = cipherSlice.capacity(),
                            aadOffset = 0,
                            aadLen = mimicDeframed.headerLen
                        )
                        if (plainLen >= TurnMuxFrame.HEADER_SIZE) {
                            if (noiseSession.takeSessionResynced()) {
                                fecController.reset()
                            }
                            dispatchDecryptedPacket(
                                buffer = packetBuffer,
                                plainOffset = cipherOffset + NoiseTunnelSession.HEADER_SIZE,
                                plainLen = plainLen
                            )
                        }
                    }
                } else {
                    processLegacyPacket(packetBuffer, packetLen, channelIdx)
                }
            }
            else -> {
                processLegacyPacket(packetBuffer, packetLen, channelIdx)
            }
        }
    }

    private fun processLegacyPacket(packetBuffer: BufferView, packetLen: Int, channelIdx: Int) {
        val deframed = mediaFramer.deframePacket(packetBuffer, 0, packetLen)
        if (deframed != null) {
            val cipherSlice = deframed.payloadView
            if (cipherSlice.capacity() >= 1 && TarotFecController.isParityPacket(cipherSlice)) {
                val recoveredList = fecController.onIncomingParityPacket(cipherSlice)
                for (recovered in recoveredList) {
                    val recoveredCipher = recovered.bufferView
                    val plainLen = noiseSession.decryptInPlace(
                        buffer = recoveredCipher,
                        frameOffset = 0,
                        frameLen = recoveredCipher.capacity()
                    )
                    if (plainLen >= TurnMuxFrame.HEADER_SIZE) {
                        dispatchDecryptedPacket(
                            buffer = recoveredCipher,
                            plainOffset = NoiseTunnelSession.HEADER_SIZE,
                            plainLen = plainLen
                        )
                    }
                }
            } else if (cipherSlice.capacity() >= NoiseTunnelSession.CRYPTO_OVERHEAD) {
                val seq = cipherSlice.getLong(4)
                fecController.onIncomingDataPacket(seq, cipherSlice)

                val plainLen = noiseSession.decryptInPlace(
                    buffer = cipherSlice,
                    frameOffset = 0,
                    frameLen = cipherSlice.capacity()
                )
                if (plainLen >= TurnMuxFrame.HEADER_SIZE) {
                    if (noiseSession.takeSessionResynced()) {
                        fecController.reset()
                    }
                    dispatchDecryptedPacket(
                        buffer = cipherSlice,
                        plainOffset = NoiseTunnelSession.HEADER_SIZE,
                        plainLen = plainLen
                    )
                }
            }
        }
    }

    private fun dispatchDecryptedPacket(buffer: BufferView, plainOffset: Int, plainLen: Int) {
        val header = TurnMuxFrame.readHeader(buffer, plainOffset)

        subpathTracker.onPacketReceived(
            pathId = header.pathId,
            pathSeqNum = header.pathSeqNum,
            timestamp100us = header.timestamp100us.toShort(),
            bytes = plainLen
        )

        when (header.frameType) {
            TurnMuxFrame.TYPE_L3_DATAGRAM -> {
                val ipPayloadLen = plainLen - TurnMuxFrame.HEADER_SIZE
                val ipSlice = buffer.slice(plainOffset + TurnMuxFrame.HEADER_SIZE, ipPayloadLen)
                eatScheduler.recordIncomingPacket(ipSlice, 0, ipPayloadLen, header.pathId)
                val tun = tunDevice
                if (tun != null) {
                    try {
                        tun.write(ipSlice)
                    } catch (_: Exception) {}
                }
            }
            TurnMuxFrame.TYPE_STREAM_DATA, TurnMuxFrame.TYPE_STREAM_CTRL -> {
                // Split-TCP stream frames retired: ignored in pure L3 flowlet tunnel mode
            }
            TurnMuxFrame.TYPE_TELEM_FEEDBACK -> {
                val telemLen = plainLen - TurnMuxFrame.HEADER_SIZE
                val reports = TurnMuxTelemetryCodec.decode(buffer, plainOffset + TurnMuxFrame.HEADER_SIZE, telemLen)
                for (r in reports) {
                    eatScheduler.onTelemetryFeedback(
                        pathId = r.pathId,
                        sampleOwdUs = r.sampleOwdUs,
                        deliveredBps = r.deliveredBps,
                        lostPkts = r.lostPkts,
                        totalPkts = r.totalPkts
                    )
                }
            }
            TurnMuxFrame.TYPE_CHAFF_HEARTBEAT -> {
                // Heartbeat / Comfort Noise packet: consumed for NAT keepalive & RTCP metrics without forwarding to TUN
            }
        }
    }

    private suspend fun runTelemetryReporter() {
        while (isRunning.load() && scope.isActive) {
            delay(30)
            if (!subpathTracker.isFeedbackDue(intervalNs = 30_000_000L)) continue
            val channels = activeChannels
            if (channels.isEmpty()) continue

            val reports = subpathTracker.generateFeedbackReports()
            if (reports.isEmpty()) continue

            val telemPayload = BufferView.allocate(reports.size * 16)
            TurnMuxTelemetryCodec.encode(telemPayload, 0, reports)

            val sendBuf = BufferView.allocateDirect(BUFFER_HEADROOM + TurnMuxFrame.HEADER_SIZE + telemPayload.capacity() + 64)
            sendBuf.putBytes(IP_PAYLOAD_OFFSET, telemPayload.toByteArray())

            val ts = TurnMuxFrame.nowTimestamp100us()
            TurnMuxFrame.writeHeader(
                buffer = sendBuf,
                offset = BUFFER_HEADROOM,
                frameType = TurnMuxFrame.TYPE_TELEM_FEEDBACK,
                pathId = 0,
                timestamp100us = ts,
                pathSeqNum = 0L,
                streamOrFlowId = 0,
                flagsOrReserved = TurnMuxFrame.encodeFlags(activeTier),
                seqOrOffset = 0L
            )

            val totalPlainLen = TurnMuxFrame.HEADER_SIZE + telemPayload.capacity()
            val primaryChannel = channels.firstOrNull() ?: continue

            val (outOffset, outLen) = if (isWebRtcMimic) {
                val headerLen = WebRtcMimicFramer.OPUS_HEADER_LEN
                val outerOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE - headerLen
                mimicFramer.writeOpusSrtpHeader(sendBuf, outerOffset)
                val cipherLen = noiseSession.encryptInPlace(
                    buffer = sendBuf,
                    payloadOffset = BUFFER_HEADROOM,
                    payloadLen = totalPlainLen,
                    aadOffset = outerOffset,
                    aadLen = headerLen
                )
                outerOffset to (headerLen + cipherLen)
            } else {
                val cipherLen = noiseSession.encryptInPlace(
                    buffer = sendBuf,
                    payloadOffset = BUFFER_HEADROOM,
                    payloadLen = totalPlainLen
                )
                val cipherOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE
                val framed = mediaFramer.framePacket(sendBuf, cipherOffset, cipherLen)
                0 to framed.capacity()
            }

            try {
                primaryChannel.send(sendBuf, offset = outOffset, length = outLen)
            } catch (_: Exception) {}
        }
    }

    private suspend fun runChaffHeartbeatWorker() {
        val sendBuf = BufferView.allocateDirect(BUFFER_HEADROOM + TurnMuxFrame.HEADER_SIZE + 64)
        while (isRunning.load() && scope.isActive) {
            delay(50L)
            val channels = activeChannels
            if (channels.isEmpty()) continue

            val nowMs = Clock.System.now().toEpochMilliseconds()
            for (idx in channels.indices) {
                val ch = channels[idx]
                if (!ch.isOpen || !ch.isConnected) continue
                if (isDirectWebRtc) {
                    val lastSuccess = channelLastConsentSuccessMs.getOrNull(idx)?.load() ?: 0L
                    if (lastSuccess > 0L && (nowMs - lastSuccess) >= config.consentTimeoutMs) {
                        continue
                    }
                }
                val lastOut = channelLastOutboundTimeMs[idx].load()
                if (nowMs - lastOut >= 100L) {
                    val ts = TurnMuxFrame.nowTimestamp100us()
                    TurnMuxFrame.writeHeader(
                        buffer = sendBuf,
                        offset = BUFFER_HEADROOM,
                        frameType = TurnMuxFrame.TYPE_CHAFF_HEARTBEAT,
                        pathId = idx,
                        timestamp100us = ts,
                        pathSeqNum = 0L,
                        streamOrFlowId = 0,
                        flagsOrReserved = TurnMuxFrame.encodeFlags(activeTier),
                        seqOrOffset = 0L
                    )

                    val totalPlainLen = TurnMuxFrame.HEADER_SIZE

                    val (outOffset, outLen) = if (isWebRtcMimic) {
                        val framer = mimicFramerForPort(idx)
                        val profile = MediaTrackProfile.forPortIndex(idx)
                        val isAudio = !profile.isVideoVp8
                        val headerLen = if (isAudio) WebRtcMimicFramer.OPUS_HEADER_LEN else WebRtcMimicFramer.VP8_HEADER_LEN
                        val outerOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE - headerLen
                        if (isAudio) {
                            framer.writeOpusSrtpHeader(sendBuf, outerOffset)
                        } else {
                            framer.writeVp8SrtpHeader(sendBuf, outerOffset)
                        }
                        val cipherLen = noiseSession.encryptInPlace(
                            buffer = sendBuf,
                            payloadOffset = BUFFER_HEADROOM,
                            payloadLen = totalPlainLen,
                            aadOffset = outerOffset,
                            aadLen = headerLen
                        )
                        outerOffset to (headerLen + cipherLen)
                    } else {
                        val cipherLen = noiseSession.encryptInPlace(
                            buffer = sendBuf,
                            payloadOffset = BUFFER_HEADROOM,
                            payloadLen = totalPlainLen
                        )
                        val cipherOffset = BUFFER_HEADROOM - NoiseTunnelSession.HEADER_SIZE
                        val framed = mediaFramer.framePacket(sendBuf, cipherOffset, cipherLen)
                        0 to framed.capacity()
                    }

                    try {
                        ch.send(sendBuf, offset = outOffset, length = outLen)
                        channelLastOutboundTimeMs[idx].store(Clock.System.now().toEpochMilliseconds())
                        channelBytesOut[idx].addAndFetch(outLen.toLong())
                        packetsOut.addAndFetch(1L)
                        if (isWebRtcMimic) {
                            activeRtcpEngines.getOrNull(idx)?.onRtpPacketSent(
                                (outLen - WebRtcMimicFramer.RTP_CLEAR_HEADER_LEN).coerceAtLeast(0)
                            )
                        }
                    } catch (_: Exception) {}
                }
            }
        }
    }

    private suspend fun runStatsTicker() {
        var lastIn = bytesIn.load()
        var lastOut = bytesOut.load()
        val lastChannelIn = LongArray(64) { channelBytesIn[it].load() }
        val lastChannelOut = LongArray(64) { channelBytesOut[it].load() }
        var lastTime = Clock.System.now().toEpochMilliseconds()

        while (isRunning.load() && scope.isActive) {
            delay(1000)
            val now = Clock.System.now().toEpochMilliseconds()
            val dt = (now - lastTime).coerceAtLeast(1)
            val inNow = bytesIn.load()
            val outNow = bytesOut.load()

            val speedIn = ((inNow - lastIn) * 1000L) / dt
            val speedOut = ((outNow - lastOut) * 1000L) / dt

            lastIn = inNow
            lastOut = outNow
            lastTime = now

            val dnsSnap = activeDnsTransport?.snapshot()
            val curChannels = activeChannels
            val targetCount = if (dnsSnap != null) {
                dnsSnap.activeSlots.coerceAtLeast(1)
            } else {
                config.targetChannelCount(currentUsedDirect)
            }
            val ports = if (config.serverPorts.isNotEmpty()) config.serverPorts else listOf(config.serverPort)

            val speeds = HashMap<Int, Pair<Long, Long>>(targetCount)
            for (i in 0 until targetCount) {
                val chInNow = channelBytesIn[i].load()
                val chOutNow = channelBytesOut[i].load()
                val chSpeedIn = (((chInNow - lastChannelIn[i]) * 1000L) / dt) * 8L
                val chSpeedOut = (((chOutNow - lastChannelOut[i]) * 1000L) / dt) * 8L
                lastChannelIn[i] = chInNow
                lastChannelOut[i] = chOutNow
                speeds[i] = maxOf(0L, chSpeedIn) to maxOf(0L, chSpeedOut)
            }
            val telemetryList = buildChannelTelemetryList(targetCount, ports, speeds)

            _stats.value = TunnelStats(
                bytesIn = inNow,
                bytesOut = outNow,
                packetsIn = packetsIn.load(),
                packetsOut = packetsOut.load(),
                pingMs = dnsSnap?.averageRttMs ?: lastPingMs.load(),
                downlinkBps = speedIn * 8L,
                uplinkBps = speedOut * 8L,
                activeChannels = dnsSnap?.healthySlots ?: curChannels.size,
                totalChannels = targetCount,
                channels = telemetryList
            )

            if (WhiteLogger.isDebugEnabled) {
                val schedDiag = eatScheduler.snapshotDiag()
                val seqDiag = "OoO=${flowSequencer.totalOutOfOrderBuffered.get()}, Gaps=${flowSequencer.totalGapTimeoutsTriggered.get()}, LateDup=${flowSequencer.totalLateDuplicates.get()}"
                val modeStr = when {
                    dnsSnap != null -> "DNS"
                    currentUsedDirect -> "DIRECT"
                    else -> "RELAY"
                }
                val activeCh = dnsSnap?.healthySlots ?: curChannels.size
                val rttMs = dnsSnap?.averageRttMs ?: lastPingMs.load()
                val upMbps = (speedOut * 8.0) / 1_000_000.0
                val dnMbps = (speedIn * 8.0) / 1_000_000.0
                WhiteLogger.d("NET-DIAG") {
                    "[$modeStr] up=${(upMbps * 100).toLong() / 100.0}M, dn=${(dnMbps * 100).toLong() / 100.0}M, rtt=${rttMs}ms, ch=$activeCh/$targetCount | Sched: $schedDiag | Seq: $seqDiag"
                }
            } else if (flowSequencer.totalOutOfOrderBuffered.get() > 0) {
                WhiteLogger.i("WhiteTunnelEngine") {
                    "[SEQUENCER] OutOfOrder=${flowSequencer.totalOutOfOrderBuffered.get()}, GapTimeouts=${flowSequencer.totalGapTimeoutsTriggered.get()}, ForceFlushes=${flowSequencer.totalForceFlushesTriggered.get()}, LateDuplicates=${flowSequencer.totalLateDuplicates.get()}"
                }
            }
        }
    }
}
