package com.whitertc.core.client

import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import com.whitertc.core.config.WhiteRtcConfig
import com.whitertc.core.connectivity.DefaultNetworkConnectivityProber
import com.whitertc.core.connectivity.NetworkConnectivityProber
import com.whitertc.core.dns.DnsResolverCache
import com.whitertc.core.dns.InMemoryDnsResolverCache
import com.whitertc.core.engine.TunnelStats
import com.whitertc.core.engine.TunnelStatus
import com.whitertc.core.engine.WhiteTunnelEngine
import com.whitertc.core.provider.RelayProviderRegistry
import com.whitertc.core.protocol.WebRtcMimicFramer
import com.whitertc.core.transport.UdpSocketFactory
import com.whitertc.core.transport.defaultUdpSocketFactory
import com.whitertc.core.tun.TunDevice
import com.whitertc.core.turn.DefaultSignalingResolver
import com.whitertc.core.turn.ResolvedTurnSession
import com.whitertc.core.turn.SignalingResolver

/**
 * Public high-level client facade for the WhiteRTC protocol.
 * Pure Kotlin Multiplatform implementation operating across Android, Desktop, Linux, and iOS.
 */
@OptIn(ExperimentalAtomicApi::class)
interface WhiteRtcClient : AutoCloseable {
    val config: WhiteRtcConfig
    val status: StateFlow<TunnelStatus>
    val stats: StateFlow<TunnelStats>

    suspend fun start(): Result<Unit>
    suspend fun reconnect(): Boolean
    suspend fun stop()

    companion object {
        fun create(
            config: WhiteRtcConfig,
            tunDevice: TunDevice,
            sessions: List<ResolvedTurnSession> = emptyList(),
            socketFactory: UdpSocketFactory = defaultUdpSocketFactory(),
            signalingResolver: SignalingResolver = DefaultSignalingResolver,
            connectivityProber: NetworkConnectivityProber = DefaultNetworkConnectivityProber(socketFactory, tunDevice),
            dnsResolverCache: DnsResolverCache = InMemoryDnsResolverCache,
            externalScope: CoroutineScope? = null
        ): WhiteRtcClient {
            return WhiteRtcClientImpl(
                config = config,
                tunDevice = tunDevice,
                initialSessions = sessions,
                signalingResolver = signalingResolver,
                connectivityProber = connectivityProber,
                socketFactory = socketFactory,
                dnsResolverCache = dnsResolverCache,
                externalScope = externalScope
            )
        }

        fun fromUrl(
            url: String,
            tunDevice: TunDevice,
            sessions: List<ResolvedTurnSession> = emptyList(),
            socketFactory: UdpSocketFactory = defaultUdpSocketFactory(),
            signalingResolver: SignalingResolver = DefaultSignalingResolver,
            connectivityProber: NetworkConnectivityProber = DefaultNetworkConnectivityProber(socketFactory, tunDevice),
            dnsResolverCache: DnsResolverCache = InMemoryDnsResolverCache,
            externalScope: CoroutineScope? = null
        ): WhiteRtcClient {
            val parsedConfig = WhiteRtcConfig.fromUrl(url)
            return create(
                config = parsedConfig,
                tunDevice = tunDevice,
                sessions = sessions,
                socketFactory = socketFactory,
                signalingResolver = signalingResolver,
                connectivityProber = connectivityProber,
                dnsResolverCache = dnsResolverCache,
                externalScope = externalScope
            )
        }
    }
}

@OptIn(ExperimentalAtomicApi::class)
private class WhiteRtcClientImpl(
    override val config: WhiteRtcConfig,
    private val tunDevice: TunDevice,
    private val initialSessions: List<ResolvedTurnSession>,
    private val signalingResolver: SignalingResolver,
    private val connectivityProber: NetworkConnectivityProber,
    private val socketFactory: UdpSocketFactory,
    private val dnsResolverCache: DnsResolverCache,
    private val externalScope: CoroutineScope?
) : WhiteRtcClient {

    private val internalScope = externalScope ?: CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val _status = MutableStateFlow<TunnelStatus>(TunnelStatus.Disconnected)
    override val status: StateFlow<TunnelStatus> = _status.asStateFlow()

    private val _stats = MutableStateFlow(TunnelStats())
    override val stats: StateFlow<TunnelStats> = _stats.asStateFlow()

    private val isRunning = AtomicBoolean(false)
    private val mutex = Mutex()

    private var currentEngine: WhiteTunnelEngine? = null
    private var engineStatusJob: Job? = null
    private var engineStatsJob: Job? = null

    override suspend fun start(): Result<Unit> = mutex.withLock {
        if (isRunning.load()) {
            return Result.success(Unit)
        }

        _status.value = TunnelStatus.Connecting("Preparing tunnel...")

        try {
            val effectiveConfig = config
            var resolvedSessions = initialSessions

            val isDnsMode = effectiveConfig.connectionMode.equals(WhiteRtcConfig.MODE_DNS, ignoreCase = true) ||
                effectiveConfig.providerType.equals(WhiteRtcConfig.PROVIDER_DNS_TUNNEL, ignoreCase = true)
            val shouldResolveUpfront = !isDnsMode && effectiveConfig.connectionMode.equals(WhiteRtcConfig.MODE_TURN, ignoreCase = true)
            val registeredProvider = RelayProviderRegistry.get(effectiveConfig.providerType)
            val canResolveRelay = !isDnsMode &&
                effectiveConfig.providerType != WhiteRtcConfig.PROVIDER_DIRECT_WEBRTC &&
                (effectiveConfig.signalingSource.isNotBlank() || (registeredProvider != null && registeredProvider.canHandle(effectiveConfig.signalingSource)))
            if (shouldResolveUpfront &&
                resolvedSessions.isEmpty() &&
                canResolveRelay
            ) {
                _status.value = TunnelStatus.Connecting("Authenticating with ${effectiveConfig.providerType}...")
                resolvedSessions = signalingResolver.resolve(
                    providerType = effectiveConfig.providerType,
                    source = effectiveConfig.signalingSource.trim(),
                    count = 1,
                    onProgress = { resolvedCount, total, stage ->
                        _status.value = TunnelStatus.Connecting("${effectiveConfig.providerType}: $stage")
                    }
                )
            }

            // 2. MTU negotiation & clamping
            val isDirectWebRtc = !isDnsMode && (
                effectiveConfig.providerType == WhiteRtcConfig.PROVIDER_DIRECT_WEBRTC ||
                    (resolvedSessions.isEmpty() && !canResolveRelay)
                )
            val effectiveMtu = if (isDirectWebRtc) {
                minOf(effectiveConfig.mtu, WebRtcMimicFramer.RECOMMENDED_TUN_MTU)
            } else {
                effectiveConfig.mtu
            }
            val finalConfig = effectiveConfig.copy(mtu = effectiveMtu)

            // 3. Instantiate underlying WhiteTunnelEngine with prober and lazy signaling resolver
            val engine = WhiteTunnelEngine(
                tunDevice = tunDevice,
                config = finalConfig,
                sessions = resolvedSessions,
                signalingResolver = signalingResolver,
                connectivityProber = connectivityProber,
                socketFactory = socketFactory,
                dnsResolverCache = dnsResolverCache,
                externalScope = internalScope
            )
            currentEngine = engine

            var engineStarted = false
            engineStatusJob?.cancel()
            engineStatusJob = internalScope.launch {
                engine.status.collectLatest { st ->
                    when (st) {
                        is TunnelStatus.Disconnected -> {
                            if (engineStarted) {
                                _status.value = st
                            }
                        }
                        else -> {
                            engineStarted = true
                            _status.value = st
                        }
                    }
                }
            }

            engineStatsJob?.cancel()
            engineStatsJob = internalScope.launch {
                engine.stats.collectLatest { s ->
                    _stats.value = s
                }
            }

            _status.value = TunnelStatus.Connecting("Connecting channels to ${finalConfig.serverHost}...")
            engine.start()

            val currentStatus = _status.value
            if (currentStatus is TunnelStatus.Error) {
                stopInternal()
                return Result.failure(IllegalStateException(currentStatus.message))
            }

            isRunning.store(true)
            Result.success(Unit)
        } catch (e: CancellationException) {
            stopInternal()
            throw e
        } catch (e: Exception) {
            _status.value = TunnelStatus.Error(e.message ?: "Tunnel startup error")
            stopInternal()
            Result.failure(e)
        }
    }

    override suspend fun reconnect(): Boolean = mutex.withLock {
        currentEngine?.reconnect() ?: false
    }

    override suspend fun stop() {
        stopInternal()
    }

    private fun stopInternal() {
        isRunning.store(false)
        engineStatusJob?.cancel()
        engineStatusJob = null
        engineStatsJob?.cancel()
        engineStatsJob = null
        currentEngine?.stop()
        currentEngine = null
        _status.value = TunnelStatus.Disconnected
    }

    override fun close() {
        stopInternal()
        if (externalScope == null) {
            internalScope.cancel()
        }
    }
}

typealias WhiteProxyClient = WhiteRtcClient

