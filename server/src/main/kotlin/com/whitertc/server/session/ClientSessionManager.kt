package com.whitertc.server.session

import io.netty.channel.ChannelHandlerContext
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.buffer.asBufferView
import com.whitertc.core.crypto.NoiseTunnelSession
import com.whitertc.core.dns.DnsProbeCodec
import com.whitertc.core.dns.DnsStreamSession
import com.whitertc.core.protocol.CovertDtlsEngine
import com.whitertc.core.protocol.MediaTrackProfile
import com.whitertc.core.protocol.PortHandshakeState
import com.whitertc.core.protocol.RtcpFeedbackEngine
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.protocol.TurnMuxSubpathTracker
import com.whitertc.core.protocol.WebRtcMediaFramer
import com.whitertc.core.protocol.WebRtcMimicFramer
import com.whitertc.core.reliability.PerFlowSequencer
import com.whitertc.core.reliability.TarotFecController
import com.whitertc.core.reliability.TarotFecMode
import com.whitertc.core.reliability.TransportProfileConfig
import com.whitertc.core.reliability.TransportProfileResolver
import com.whitertc.core.reliability.TransportTier
import com.whitertc.core.reliability.TurnMuxEatScheduler
import org.slf4j.LoggerFactory

data class ClientEndpoint(
    var address: InetSocketAddress,
    var ctx: ChannelHandlerContext,
    var hasChannelData: Boolean = false,
    var isWebRtcMimic: Boolean = false,
    val lastSeenNanos: AtomicLong = AtomicLong(System.nanoTime()),
    var portIndex: Int = 0,
    val dtlsEngine: CovertDtlsEngine = CovertDtlsEngine(isClient = false, portIndex = portIndex),
    @Volatile var rtcpEngine: RtcpFeedbackEngine? = null
)

class ClientSession(
    val tunnelIp: Int,
    val noiseSession: NoiseTunnelSession,
    val configuredPorts: List<Int> = emptyList(),
    val mediaFramer: WebRtcMediaFramer = WebRtcMediaFramer(),
    val mimicFramer: WebRtcMimicFramer = WebRtcMimicFramer(),
    val fecController: TarotFecController = TarotFecController(
        initialMode = TarotFecMode.DISABLED,
        autoLengthPrefix = true,
        autoAdapt = false
    ),
    val scheduler: TurnMuxEatScheduler = TurnMuxEatScheduler(initialChannelCount = configuredPorts.size.coerceIn(1, 32)),
    val subpathTracker: TurnMuxSubpathTracker = TurnMuxSubpathTracker(maxPaths = 64),
    val sequencer: PerFlowSequencer = PerFlowSequencer()
) {
    private val perPortMimicFramers = Array(64) { portIdx ->
        if (portIdx == 0) mimicFramer else WebRtcMimicFramer(portIndex = portIdx, profile = MediaTrackProfile.forPortIndex(portIdx))
    }

    fun mimicFramerForPort(portIndex: Int): WebRtcMimicFramer =
        perPortMimicFramers[portIndex.coerceIn(0, 63)]
    private val logger = LoggerFactory.getLogger(ClientSession::class.java)
    val endpoints = CopyOnWriteArrayList<ClientEndpoint>()
    val dnsStream = DnsStreamSession(sessionIndex = tunnelIp)
    val dnsLastSeenNanos = AtomicLong(0L)

    val totalBytesIn = AtomicLong(0L)
    val totalBytesOut = AtomicLong(0L)
    val totalPacketsIn = AtomicLong(0L)
    val totalPacketsOut = AtomicLong(0L)
    val lastSeenNanos: Long
        get() = maxOf(endpoints.maxOfOrNull { it.lastSeenNanos.get() } ?: 0L, dnsLastSeenNanos.get())

    val isDnsActive: Boolean
        get() = activeTier == TransportTier.TIER_DNS_TUNNEL

    fun onDnsActivity(nowNanos: Long = System.nanoTime()) {
        dnsLastSeenNanos.set(nowNanos)
    }

    @Volatile
    var activeTier: TransportTier = TransportTier.TIER_CONSTRAINED
        private set

    @Volatile
    private var clientExplicitTier: TransportTier? = null

    init {
        applyProfile(TransportProfileResolver.resolve(activeTier))
    }

    val isDirectWebRtc: Boolean
        get() = activeTier == TransportTier.TIER_DIRECT

    fun onClientTierReported(tier: TransportTier) {
        clientExplicitTier = tier
        if (activeTier != tier) {
            val profile = TransportProfileResolver.resolve(tier)
            applyProfile(profile)
        }
    }

    fun resolveActiveTier(): TransportTier {
        clientExplicitTier?.let { return it }
        val now = System.nanoTime()
        val activeEps = endpoints.filter { (now - it.lastSeenNanos.get()) < 10_000_000_000L }
        return when {
            activeEps.any { it.isWebRtcMimic } -> TransportTier.TIER_DIRECT
            endpoints.any { it.isWebRtcMimic } -> TransportTier.TIER_DIRECT
            else -> activeTier
        }
    }

    fun applyProfile(profile: TransportProfileConfig) {
        val oldTier = activeTier
        activeTier = profile.tier
        scheduler.applyProfile(profile)
        fecController.setMode(profile.defaultFecMode)
        fecController.autoAdapt = profile.autoAdaptFec
        logger.info(
            "[SESSION] Applied transport profile for client 0x{}: {} -> {} (rateBps={}, burst={}, fec={})",
            Integer.toHexString(tunnelIp),
            oldTier,
            profile.tier,
            profile.channelRateBps,
            profile.bucketCapacityBytes,
            profile.defaultFecMode
        )
    }

    fun checkAndSyncTransportProfile() {
        val targetTier = resolveActiveTier()
        if (targetTier != activeTier) {
            val profile = TransportProfileResolver.resolve(targetTier)
            applyProfile(profile)
        }
    }

    fun registerOrUpdateEndpoint(
        ctx: ChannelHandlerContext,
        address: InetSocketAddress,
        hasChannelData: Boolean = false,
        isWebRtcMimic: Boolean = false
    ) {
        val staleTimeoutNanos = scheduler.currentProfile.staleTimeoutNanos
        cleanupStaleEndpoints(staleTimeoutNanos)
        val existing = endpoints.firstOrNull {
            it.address == address
        }
        if (existing != null) {
            existing.ctx = ctx
            existing.lastSeenNanos.set(System.nanoTime())
            if (isWebRtcMimic) existing.isWebRtcMimic = true
            if (hasChannelData) existing.hasChannelData = true
        } else {
            val localPort = (ctx.channel().localAddress() as? InetSocketAddress)?.port
            if (configuredPorts.size > 1 && localPort != null && localPort in configuredPorts) {
                endpoints.removeIf { ep ->
                    (ep.ctx.channel().localAddress() as? InetSocketAddress)?.port == localPort
                }
            } else {
                val now = System.nanoTime()
                endpoints.removeIf { ep -> (now - ep.lastSeenNanos.get()) > 5_000_000_000L }
                val maxCap = if (configuredPorts.size > 1) configuredPorts.size else 64
                if (endpoints.size >= maxCap) {
                    val oldest = endpoints.minByOrNull { it.lastSeenNanos.get() }
                    if (oldest != null) {
                        endpoints.remove(oldest)
                    }
                }
            }
            val portIdx = if (localPort != null && configuredPorts.size > 1) {
                val idx = configuredPorts.indexOf(localPort)
                if (idx >= 0) idx else endpoints.size
            } else {
                endpoints.size
            }
            endpoints.add(
                ClientEndpoint(
                    address = address,
                    ctx = ctx,
                    hasChannelData = hasChannelData,
                    isWebRtcMimic = isWebRtcMimic,
                    portIndex = portIdx,
                    dtlsEngine = CovertDtlsEngine(isClient = false, portIndex = portIdx)
                )
            )
            if (configuredPorts.size <= 1) {
                endpoints.forEachIndexed { idx, ep -> ep.portIndex = idx }
            }
            scheduler.updateChannelCount(endpoints.size)
            logger.info(
                "[SESSION] Registered endpoint {} on local port {} (mimic={}, portIdx={}) for client 0x{}. Total active endpoints: {}",
                address,
                localPort,
                isWebRtcMimic,
                portIdx,
                Integer.toHexString(tunnelIp),
                endpoints.size
            )
        }
        checkAndSyncTransportProfile()
    }

    fun schedulePacket(
        buf: BufferView,
        offset: Int,
        pktLenBytes: Int
    ): Pair<ClientEndpoint, TurnMuxEatScheduler.ScheduleDecision>? {
        val size = endpoints.size
        if (size == 0) return null
        scheduler.updateChannelCount(size)
        val decision = scheduler.schedulePacket(buf, offset, pktLenBytes)
        val endpoint = if (configuredPorts.size > 1) {
            endpoints.firstOrNull { it.portIndex == decision.pathId }
                ?: endpoints.getOrNull(decision.pathId)
                ?: endpoints.firstOrNull()
        } else {
            endpoints.getOrNull(decision.pathId)
                ?: endpoints.firstOrNull { it.portIndex == decision.pathId }
                ?: endpoints.firstOrNull()
        } ?: return null
        return Pair(endpoint, decision)
    }

    fun schedulePacket(
        buf: ByteBuffer,
        offset: Int,
        pktLenBytes: Int
    ): Pair<ClientEndpoint, TurnMuxEatScheduler.ScheduleDecision>? =
        schedulePacket(buf.asBufferView(), offset, pktLenBytes)

    fun pickEndpoint(channelHint: Int): ClientEndpoint? {
        val size = endpoints.size
        if (size == 0) return null
        return if (configuredPorts.size > 1) {
            val targetPortIdx = (channelHint and 0x7FFFFFFF) % configuredPorts.size
            endpoints.firstOrNull { it.portIndex == targetPortIdx }
                ?: endpoints.getOrNull(targetPortIdx % size)
                ?: endpoints.firstOrNull()
        } else {
            val idx = (channelHint and 0x7FFFFFFF) % size
            endpoints.getOrNull(idx) ?: endpoints.firstOrNull()
        }
    }

    fun cleanupStaleEndpoints(inactivityTimeoutNanos: Long = 10_000_000_000L) {
        val now = System.nanoTime()
        val removed = endpoints.removeIf { ep ->
            val isStale = (now - ep.lastSeenNanos.get()) > inactivityTimeoutNanos
            if (isStale) {
                logger.warn("[SESSION] Pruning stale endpoint {} for client 0x{}. Inactive for {} ms",
                    ep.address, Integer.toHexString(tunnelIp), (now - ep.lastSeenNanos.get()) / 1_000_000L)
            }
            isStale
        }
        if (removed) {
            if (configuredPorts.size <= 1) {
                endpoints.forEachIndexed { idx, ep -> ep.portIndex = idx }
            }
            scheduler.updateChannelCount(endpoints.size.coerceAtLeast(1))
            if (endpoints.isEmpty()) {
                noiseSession.resetReplayWindow()
            }
            checkAndSyncTransportProfile()
        }
    }
}

class ClientSessionManager(
    private val defaultSharedSecret: ByteArray,
    private val fallbackToDefaultSecret: Boolean = true,
    val configuredPorts: List<Int> = emptyList()
) {
    @Volatile
    private var dynamicKeysConfigured = false
    private val keyRegistry = ConcurrentHashMap<Int, ByteArray>()
    private val revokedKeys = ConcurrentHashMap.newKeySet<Int>()
    private val sessionsByIp = ConcurrentHashMap<Int, ClientSession>()

    /**
     * Upserts an encryption key for a client tunnel IP.
     */
    fun upsertKey(tunnelIp: Int, keyBytes: ByteArray) {
        dynamicKeysConfigured = true
        val wasRevoked = revokedKeys.remove(tunnelIp)
        val oldKey = keyRegistry[tunnelIp]
        if (!wasRevoked && oldKey != null && oldKey.contentEquals(keyBytes)) {
            // Key has not changed and was not revoked; preserve existing session, endpoints and crypto state
            return
        }
        keyRegistry[tunnelIp] = keyBytes
        val existingSession = sessionsByIp[tunnelIp]
        if (existingSession != null) {
            val newNoise = NoiseTunnelSession.createServer(
                sharedSecret = keyBytes,
                sessionIndex = tunnelIp
            )
            sessionsByIp[tunnelIp] = ClientSession(tunnelIp = tunnelIp, noiseSession = newNoise, configuredPorts = configuredPorts)
        }
    }

    /**
     * Revokes (freezes/deletes) a client tunnel key in memory.
     */
    fun revokeKey(tunnelIp: Int) {
        dynamicKeysConfigured = true
        revokedKeys.add(tunnelIp)
        keyRegistry.remove(tunnelIp)
        val removed = sessionsByIp.remove(tunnelIp)
        removed?.endpoints?.clear()
        removed?.noiseSession?.resetReplayWindow()
    }

    fun isKeyActive(tunnelIp: Int): Boolean {
        if (revokedKeys.contains(tunnelIp)) return false
        return if (!dynamicKeysConfigured) true else keyRegistry.containsKey(tunnelIp)
    }

    /**
     * Finds registered client secret matching the STUN MESSAGE-INTEGRITY signature.
     */
    fun findMatchingStunClient(bufView: BufferView, pos: Int, readable: Int): Pair<Int, ByteArray>? {
        for ((ip, secret) in keyRegistry) {
            if (!revokedKeys.contains(ip) && StunCodec.verifyMessageIntegrity(bufView, secret, pos, readable)) {
                return ip to secret
            }
        }
        return null
    }

    /**
     * Handles an authenticated DNS resolver probe against registered client keys or default shared secret.
     */
    fun handleDnsProbe(queryPayload: ByteArray): ByteArray? {
        if (!dynamicKeysConfigured && fallbackToDefaultSecret) {
            DnsProbeCodec.handleProbeOnServer(queryPayload, defaultSharedSecret)?.let { return it }
        }
        for ((ip, secret) in keyRegistry) {
            if (!revokedKeys.contains(ip)) {
                DnsProbeCodec.handleProbeOnServer(queryPayload, secret)?.let { return it }
            }
        }
        return null
    }

    /**
     * Finds registered client session whose Noise key authenticates [cipherFrame]
     * (used when a DNS client sends the default `10.8.0.2` sessionIndex).
     */
    fun findMatchingDnsSession(cipherFrame: ByteArray, length: Int = cipherFrame.size): ClientSession? {
        if (length < NoiseTunnelSession.CRYPTO_OVERHEAD) return null
        for ((ip, secret) in keyRegistry) {
            if (revokedKeys.contains(ip)) continue
            val probeNoise = NoiseTunnelSession.createServer(sharedSecret = secret, sessionIndex = ip)
            val probeBuf = BufferView.wrap(cipherFrame.copyOf(length))
            val plainLen = probeNoise.decryptInPlace(probeBuf, 0, length)
            if (plainLen >= 0) {
                return getOrCreateSession(ip)
            }
        }
        if (!dynamicKeysConfigured && fallbackToDefaultSecret) {
            val probeNoise = NoiseTunnelSession.createServer(sharedSecret = defaultSharedSecret, sessionIndex = 0x0A080002)
            val probeBuf = BufferView.wrap(cipherFrame.copyOf(length))
            if (probeNoise.decryptInPlace(probeBuf, 0, length) >= 0) {
                return getOrCreateSession(0x0A080002)
            }
        }
        return null
    }

    private fun getSecretForIp(tunnelIp: Int): ByteArray? {
        if (revokedKeys.contains(tunnelIp)) return null
        val custom = keyRegistry[tunnelIp]
        if (custom != null) return custom
        if (!dynamicKeysConfigured && fallbackToDefaultSecret) {
            return defaultSharedSecret
        }
        return null
    }

    fun getOrCreateSession(tunnelIp: Int): ClientSession? {
        val secret = getSecretForIp(tunnelIp) ?: return null
        return sessionsByIp.computeIfAbsent(tunnelIp) { ip ->
            val noise = NoiseTunnelSession.createServer(
                sharedSecret = secret,
                sessionIndex = ip
            )
            ClientSession(tunnelIp = ip, noiseSession = noise, configuredPorts = configuredPorts)
        }
    }

    val allSessions: Collection<ClientSession> get() = sessionsByIp.values

    fun getSession(tunnelIp: Int): ClientSession? = sessionsByIp[tunnelIp]

    fun getSessionByEndpoint(address: InetSocketAddress): ClientSession? {
        return sessionsByIp.values.firstOrNull { session ->
            session.endpoints.any { it.address == address }
        }
    }

    fun registerTraffic(
        tunnelIp: Int,
        ctx: ChannelHandlerContext,
        sender: InetSocketAddress,
        hasChannelData: Boolean = false,
        isWebRtcMimic: Boolean = false
    ): ClientSession? {
        val session = getOrCreateSession(tunnelIp) ?: return null
        session.registerOrUpdateEndpoint(ctx, sender, hasChannelData, isWebRtcMimic)
        return session
    }

    fun getStats(): List<com.whitertc.core.rpc.CorePeerStatsDto> {
        val now = System.nanoTime()
        return sessionsByIp.values.map { s ->
            val endpointDtos = s.endpoints.map { ep ->
                val lastSeenAgo = ((now - ep.lastSeenNanos.get()) / 1_000_000_000L).coerceAtLeast(0L)
                val ipStr = ep.address.address?.hostAddress ?: ep.address.hostString
                com.whitertc.core.rpc.PeerEndpointDto(
                    address = "$ipStr:${ep.address.port}",
                    isWebRtcMimic = ep.isWebRtcMimic,
                    lastSeenAgoSeconds = lastSeenAgo
                )
            }
            com.whitertc.core.rpc.CorePeerStatsDto(
                tunnelIp = intToIp(s.tunnelIp),
                bytesIn = s.totalBytesIn.get(),
                bytesOut = s.totalBytesOut.get(),
                packetsIn = s.totalPacketsIn.get(),
                packetsOut = s.totalPacketsOut.get(),
                lastSeenNanos = s.lastSeenNanos,
                endpoints = endpointDtos
            )
        }
    }

    fun cleanupStaleSessions(inactivityTimeoutNanos: Long = 60_000_000_000L) {
        for (session in sessionsByIp.values) {
            session.cleanupStaleEndpoints(inactivityTimeoutNanos)
        }
    }

    companion object {
        fun ipToInt(ip: String): Int {
            val parts = ip.split('.').map { it.trim().toInt() }
            require(parts.size == 4) { "Invalid IPv4 address: $ip" }
            return (parts[0] shl 24) or (parts[1] shl 16) or (parts[2] shl 8) or parts[3]
        }

        fun intToIp(ip: Int): String {
            return "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"
        }
    }
}
