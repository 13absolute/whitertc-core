package com.whitertc.core.connectivity

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import kotlin.random.Random
import kotlin.time.Clock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import com.whitertc.core.provider.ProbeTarget
import com.whitertc.core.provider.RelayProviderRegistry
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.crypto.CryptoProvider
import com.whitertc.core.logging.WhiteLogger
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.transport.SocketEndpoint
import com.whitertc.core.transport.UdpSocketFactory
import com.whitertc.core.transport.defaultUdpSocketFactory
import com.whitertc.core.tun.TunDevice

/**
 * Assessment result of the intelligent network connectivity & censorship probe hierarchy.
 */
enum class ConnectivityAssessment {
    /**
     * Google is reachable, but the direct VPS failed.
     * Indicates global Internet is up, so the server itself is down/unreachable.
     * VK TURN fallback must NOT be triggered.
     */
    GLOBAL_NET_SERVER_DOWN,

    /**
     * Google is unreachable (blocked by TSPU/DPI), but domestic services (Yandex/VK) are reachable.
     * Indicates national whitelist / sovereign RuNet mode is active.
     * VK Calls TURN fallback MUST be triggered.
     */
    WHITELIST_MODE_ACTIVE,

    /**
     * Neither Google nor domestic whitelist services respond.
     * Indicates device is completely offline (no Wi-Fi/cellular connection).
     * VK TURN fallback must NOT be triggered.
     */
    NO_INTERNET
}

/**
 * Multiplatform connectivity prober interface for diagnosing censorship, server outages,
 * and physical network availability.
 */
interface NetworkConnectivityProber {
    suspend fun probeGoogle(timeoutMs: Long = 1000L): Boolean
    suspend fun probeYandex(timeoutMs: Long = 1000L): Boolean
    suspend fun probeDomestic(customProbes: List<ProbeTarget> = emptyList(), timeoutMs: Long = 1000L): Boolean = probeYandex(timeoutMs)
    @Deprecated("Use probeDomestic with RelayProvider.probeEndpoints")
    suspend fun probeVk(timeoutMs: Long = 1000L): Boolean = probeDomestic(timeoutMs = timeoutMs)
    suspend fun evaluateConnectivity(timeoutMs: Long = 1000L): ConnectivityAssessment
    suspend fun evaluateTemplate(
        unreachableHosts: List<String>,
        reachableHosts: List<String>,
        timeoutMs: Long = 1500L
    ): Boolean = evaluateTemplateAssessment(unreachableHosts, reachableHosts, timeoutMs) == ConnectivityAssessment.WHITELIST_MODE_ACTIVE

    suspend fun evaluateTemplateAssessment(
        unreachableHosts: List<String>,
        reachableHosts: List<String>,
        timeoutMs: Long = 1500L
    ): ConnectivityAssessment = evaluateConnectivity(timeoutMs)
}

/**
 * Default implementation of [NetworkConnectivityProber] operating with pure KMP UDP DNS,
 * STUN, and HTTP probes without blocking or looping.
 */
class DefaultNetworkConnectivityProber(
    private val socketFactory: UdpSocketFactory = defaultUdpSocketFactory(),
    private val tunDevice: TunDevice? = null,
    private val customHttpRequester: (suspend (url: String) -> String)? = null
) : NetworkConnectivityProber {

    private val httpClient by lazy {
        HttpClient()
    }

    data class NamedProbe(
        val name: String,
        val probe: suspend () -> Boolean
    )

    private suspend fun raceProbes(
        timeoutMs: Long,
        vararg probes: suspend () -> Boolean
    ): Boolean = raceNamedProbes(
        timeoutMs = timeoutMs,
        probes = probes.mapIndexed { idx, p -> NamedProbe("Probe #$idx", p) }
    )

    private suspend fun raceNamedProbes(
        timeoutMs: Long,
        probes: List<NamedProbe>
    ): Boolean = coroutineScope {
        if (probes.isEmpty()) return@coroutineScope false
        val result = CompletableDeferred<Boolean>()
        val channel = Channel<Boolean>(probes.size)
        val startTime = Clock.System.now().toEpochMilliseconds()
        val jobs = probes.map { namedProbe ->
            launch {
                try {
                    val ok = namedProbe.probe()
                    if (ok) {
                        val elapsed = Clock.System.now().toEpochMilliseconds() - startTime
                        WhiteLogger.d("ConnectivityProber") {
                            "[Race Winner] '${namedProbe.name}' responded successfully in ${elapsed}ms, cancelling remaining probes"
                        }
                        result.complete(true)
                    } else {
                        channel.send(false)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    channel.send(false)
                }
            }
        }
        val counterJob = launch {
            var fails = 0
            while (fails < probes.size) {
                channel.receive()
                fails++
            }
            result.complete(false)
        }

        val outcome = withTimeoutOrNull(timeoutMs) {
            result.await()
        } ?: false

        jobs.forEach { it.cancel() }
        counterJob.cancel()
        outcome
    }

    private suspend fun probeGoogleHttp(timeoutMs: Long): Boolean {
        val start = Clock.System.now().toEpochMilliseconds()
        if (customHttpRequester != null) {
            try {
                withTimeout(timeoutMs) {
                    customHttpRequester.invoke("https://connectivitycheck.gstatic.com/generate_204")
                }
                val rtt = Clock.System.now().toEpochMilliseconds() - start
                WhiteLogger.d("ConnectivityProber") { "[Probe HTTP] Google 204 custom requester -> status=204 (${rtt}ms)" }
                return true
            } catch (e: Throwable) {
                val rtt = Clock.System.now().toEpochMilliseconds() - start
                WhiteLogger.d("ConnectivityProber") { "[Probe HTTP] Google 204 custom requester failed: ${e.message} (${rtt}ms)" }
            }
        }
        return try {
            val isHttpOk = withTimeout(timeoutMs) {
                val resp = httpClient.get("https://connectivitycheck.gstatic.com/generate_204")
                val rtt = Clock.System.now().toEpochMilliseconds() - start
                val ok = resp.status.value in 200..399
                WhiteLogger.d("ConnectivityProber") { "[Probe HTTP] Google 204 httpClient -> status=${resp.status.value} (${rtt}ms)" }
                ok
            }
            isHttpOk
        } catch (e: Throwable) {
            val rtt = Clock.System.now().toEpochMilliseconds() - start
            WhiteLogger.d("ConnectivityProber") { "[Probe HTTP] Google 204 httpClient failed: ${e.message} (${rtt}ms)" }
            false
        }
    }

    private suspend fun probeCustomHttp(url: String, timeoutMs: Long): Boolean {
        val start = Clock.System.now().toEpochMilliseconds()
        if (customHttpRequester != null) {
            try {
                withTimeout(timeoutMs) {
                    customHttpRequester.invoke(url)
                }
                val rtt = Clock.System.now().toEpochMilliseconds() - start
                WhiteLogger.d("ConnectivityProber") { "[Probe HTTP] $url custom requester -> SUCCESS (${rtt}ms)" }
                return true
            } catch (e: Throwable) {
                val rtt = Clock.System.now().toEpochMilliseconds() - start
                WhiteLogger.d("ConnectivityProber") { "[Probe HTTP] $url custom requester failed: ${e.message} (${rtt}ms)" }
            }
        }
        return try {
            val isHttpOk = withTimeout(timeoutMs) {
                val resp = httpClient.get(url)
                val rtt = Clock.System.now().toEpochMilliseconds() - start
                val ok = resp.status.value in 200..399
                WhiteLogger.d("ConnectivityProber") { "[Probe HTTP] $url -> status=${resp.status.value} (${rtt}ms)" }
                ok
            }
            isHttpOk
        } catch (e: Throwable) {
            val rtt = Clock.System.now().toEpochMilliseconds() - start
            WhiteLogger.d("ConnectivityProber") { "[Probe HTTP] $url failed: ${e.message} (${rtt}ms)" }
            false
        }
    }

    override suspend fun probeGoogle(timeoutMs: Long): Boolean {
        WhiteLogger.d("ConnectivityProber") { "[Probe Google] Starting parallel probes (timeout=${timeoutMs}ms)" }
        val result = raceNamedProbes(
            timeoutMs = timeoutMs,
            probes = listOf(
                NamedProbe("STUN stun.l.google.com:19302") { probeUdpStun("stun.l.google.com", 19302, timeoutMs) },
                NamedProbe("STUN stun1.l.google.com:19302") { probeUdpStun("stun1.l.google.com", 19302, timeoutMs) },
                NamedProbe("HTTP Google 204") { probeGoogleHttp(timeoutMs) }
            )
        )
        WhiteLogger.d("ConnectivityProber") { "[Probe Google] Result: $result" }
        return result
    }

    override suspend fun probeYandex(timeoutMs: Long): Boolean {
        WhiteLogger.d("ConnectivityProber") { "[Probe Yandex] Starting parallel probes (timeout=${timeoutMs}ms)" }
        val result = raceNamedProbes(
            timeoutMs = timeoutMs,
            probes = listOf(
                NamedProbe("DNS 77.88.8.8 (yandex.ru)") { probeUdpDns("77.88.8.8", DnsPacketBuilder.DEFAULT_DNS_PORT, "yandex.ru", timeoutMs) },
                NamedProbe("DNS 77.88.8.1 (yandex.ru)") { probeUdpDns("77.88.8.1", DnsPacketBuilder.DEFAULT_DNS_PORT, "yandex.ru", timeoutMs) }
            )
        )
        WhiteLogger.d("ConnectivityProber") { "[Probe Yandex] Result: $result" }
        return result
    }

    override suspend fun probeDomestic(customProbes: List<ProbeTarget>, timeoutMs: Long): Boolean {
        WhiteLogger.d("ConnectivityProber") { "[Probe Domestic] Starting parallel probes (customTargets=${customProbes.size}, timeout=${timeoutMs}ms)" }
        val list = mutableListOf<NamedProbe>(
            NamedProbe("DNS 77.88.8.8 (yandex.ru)") { probeUdpDns("77.88.8.8", DnsPacketBuilder.DEFAULT_DNS_PORT, "yandex.ru", timeoutMs) },
            NamedProbe("DNS 77.88.8.1 (yandex.ru)") { probeUdpDns("77.88.8.1", DnsPacketBuilder.DEFAULT_DNS_PORT, "yandex.ru", timeoutMs) },
            NamedProbe("HTTP https://ya.ru") { probeCustomHttp("https://ya.ru", timeoutMs) }
        )
        for (target in customProbes) {
            when (target) {
                is ProbeTarget.Dns -> list.add(
                    NamedProbe("DNS ${target.host}:${target.port} (${target.domain})") {
                        probeUdpDns(target.host, target.port, target.domain, timeoutMs)
                    }
                )
                is ProbeTarget.Stun -> list.add(
                    NamedProbe("STUN ${target.host}:${target.port}") {
                        probeUdpStun(target.host, target.port, timeoutMs)
                    }
                )
                is ProbeTarget.Http -> list.add(
                    NamedProbe("HTTP ${target.url}") {
                        probeCustomHttp(target.url, timeoutMs)
                    }
                )
            }
        }
        val result = raceNamedProbes(timeoutMs = timeoutMs, probes = list)
        WhiteLogger.d("ConnectivityProber") { "[Probe Domestic] Result: $result" }
        return result
    }

    @Deprecated("Use probeDomestic with RelayProvider.probeEndpoints")
    override suspend fun probeVk(timeoutMs: Long): Boolean {
        val pluginEndpoints = RelayProviderRegistry.get("vk_calls")?.probeEndpoints ?: emptyList()
        return probeDomestic(
            customProbes = pluginEndpoints,
            timeoutMs = timeoutMs
        )
    }

    override suspend fun evaluateConnectivity(timeoutMs: Long): ConnectivityAssessment = coroutineScope {
        WhiteLogger.i("ConnectivityProber") { "=== Evaluating connectivity: Google (global) vs Domestic (runet/relays), timeout=${timeoutMs}ms ===" }
        val googleDef = async { probeGoogle(timeoutMs) }
        val registeredProbes = RelayProviderRegistry.allProviders().flatMap { it.probeEndpoints }
        val domesticDef = async { probeDomestic(registeredProbes, timeoutMs) }

        val googleOk = googleDef.await()
        val domesticOk = domesticDef.await()

        val assessment = if (googleOk) {
            ConnectivityAssessment.GLOBAL_NET_SERVER_DOWN
        } else if (domesticOk) {
            ConnectivityAssessment.WHITELIST_MODE_ACTIVE
        } else {
            ConnectivityAssessment.NO_INTERNET
        }
        WhiteLogger.i("ConnectivityProber") { "=== Assessment result: googleOk=$googleOk, domesticOk=$domesticOk -> Decision: $assessment ===" }
        assessment
    }

    private suspend fun probeTargetHost(rawTarget: String, timeoutMs: Long): Boolean {
        val target = rawTarget.trim()
        if (target.isBlank()) return false
        val start = Clock.System.now().toEpochMilliseconds()
        val result = if (target.startsWith("stun:") || target.contains(":19302") || target.contains(":3478")) {
            val clean = target.removePrefix("stun:").removePrefix("stun://")
            val parts = clean.split(":")
            val host = parts[0]
            val port = parts.getOrNull(1)?.toIntOrNull() ?: 3478
            probeUdpStun(host, port, timeoutMs)
        } else {
            val url = when {
                target.startsWith("http://") || target.startsWith("https://") -> target
                target == "connectivitycheck.gstatic.com" || target == "gstatic.com" -> "https://connectivitycheck.gstatic.com/generate_204"
                target == "captive.apple.com" -> "https://captive.apple.com/hotspot-detect.html"
                else -> "https://$target"
            }
            probeCustomHttp(url, timeoutMs)
        }
        val rtt = Clock.System.now().toEpochMilliseconds() - start
        WhiteLogger.d("ConnectivityProber") { "[Probe Target] '$rawTarget' -> ${if (result) "SUCCESS" else "FAILED"} (${rtt}ms)" }
        return result
    }

    override suspend fun evaluateTemplateAssessment(
        unreachableHosts: List<String>,
        reachableHosts: List<String>,
        timeoutMs: Long
    ): ConnectivityAssessment = coroutineScope {
        val cleanUnreachable = unreachableHosts.filter { it.isNotBlank() }
        val cleanReachable = reachableHosts.filter { it.isNotBlank() }

        if (cleanUnreachable.isEmpty() && cleanReachable.isEmpty()) {
            return@coroutineScope evaluateConnectivity(timeoutMs)
        }

        WhiteLogger.i("ConnectivityProber") {
            "=== Evaluating template assessment: unreachable=$cleanUnreachable, reachable=$cleanReachable (timeout=${timeoutMs}ms) ==="
        }

        val unreachableDef = async {
            if (cleanUnreachable.isEmpty()) false
            else {
                val probes = cleanUnreachable.map { host -> NamedProbe(host) { probeTargetHost(host, timeoutMs) } }
                raceNamedProbes(timeoutMs, probes)
            }
        }
        val reachableDef = async {
            if (cleanReachable.isEmpty()) false
            else {
                val probes = cleanReachable.map { host -> NamedProbe(host) { probeTargetHost(host, timeoutMs) } }
                raceNamedProbes(timeoutMs, probes)
            }
        }

        val unreachableOk = unreachableDef.await()
        val reachableOk = reachableDef.await()

        val assessment = if (unreachableOk) {
            ConnectivityAssessment.GLOBAL_NET_SERVER_DOWN
        } else if (reachableOk) {
            ConnectivityAssessment.WHITELIST_MODE_ACTIVE
        } else {
            ConnectivityAssessment.NO_INTERNET
        }

        WhiteLogger.i("ConnectivityProber") {
            "=== Template assessment result: unreachableOk=$unreachableOk, reachableOk=$reachableOk -> Outcome: $assessment ==="
        }
        assessment
    }

    override suspend fun evaluateTemplate(
        unreachableHosts: List<String>,
        reachableHosts: List<String>,
        timeoutMs: Long
    ): Boolean = evaluateTemplateAssessment(unreachableHosts, reachableHosts, timeoutMs) == ConnectivityAssessment.WHITELIST_MODE_ACTIVE

    private suspend fun probeUdpDns(
        host: String,
        port: Int = DnsPacketBuilder.DEFAULT_DNS_PORT,
        domain: String,
        timeoutMs: Long
    ): Boolean {
        val start = Clock.System.now().toEpochMilliseconds()
        return try {
            val ok = withTimeout(timeoutMs) {
                val endpoint = SocketEndpoint(host, port)
                val channel = socketFactory.createConnectedChannel(endpoint) { ch ->
                    tunDevice?.protectSocket(ch)
                }
                tunDevice?.protectSocket(channel)
                try {
                    val queryId = Random.nextInt(1, 0x7FFF).toShort()
                    val queryBytes = DnsPacketBuilder.buildQuery(domain, queryId)
                    val sendBuf = BufferView.allocate(queryBytes.size)
                    sendBuf.putBytes(0, queryBytes)
                    channel.send(sendBuf, offset = 0, length = queryBytes.size)

                    val recvBuf = BufferView.allocate(512)
                    val arr = ByteArray(512)
                    val deadline = Clock.System.now().toEpochMilliseconds() + timeoutMs

                    while (Clock.System.now().toEpochMilliseconds() < deadline) {
                        val n = channel.receive(recvBuf)
                        if (n >= 12) {
                            recvBuf.getBytes(0, arr, 0, n)
                            if (DnsPacketBuilder.isMatchingResponse(arr, n, queryId)) {
                                return@withTimeout true
                            }
                        }
                        delay(10)
                    }
                    false
                } finally {
                    runCatching { channel.close() }
                }
            }
            val rtt = Clock.System.now().toEpochMilliseconds() - start
            WhiteLogger.d("ConnectivityProber") { "[Probe DNS] $host:$port ($domain) -> ${if (ok) "SUCCESS (${rtt}ms)" else "NO_RESPONSE (${rtt}ms)"}" }
            ok
        } catch (e: Throwable) {
            val rtt = Clock.System.now().toEpochMilliseconds() - start
            WhiteLogger.d("ConnectivityProber") { "[Probe DNS] $host:$port ($domain) -> FAILED: ${e.message} (${rtt}ms)" }
            false
        }
    }

    private suspend fun probeUdpStun(
        host: String,
        port: Int = 3478,
        timeoutMs: Long
    ): Boolean {
        val start = Clock.System.now().toEpochMilliseconds()
        return try {
            val ok = withTimeout(timeoutMs) {
                val endpoint = SocketEndpoint(host, port)
                val channel = socketFactory.createConnectedChannel(endpoint) { ch ->
                    tunDevice?.protectSocket(ch)
                }
                tunDevice?.protectSocket(channel)
                try {
                    val txId = ByteArray(12).apply { CryptoProvider.secureRandomBytes(this) }
                    val req = ByteArray(20)
                    req[0] = 0x00; req[1] = 0x01 // BINDING_REQUEST
                    req[2] = 0x00; req[3] = 0x00 // Length = 0
                    req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4.toByte(); req[7] = 0x42 // Magic Cookie
                    txId.copyInto(req, 8, 0, 12)

                    val sendBuf = BufferView.allocate(20)
                    sendBuf.putBytes(0, req)
                    channel.send(sendBuf, offset = 0, length = 20)

                    val recvBuf = BufferView.allocate(512)
                    val arr = ByteArray(512)
                    val deadline = Clock.System.now().toEpochMilliseconds() + timeoutMs

                    while (Clock.System.now().toEpochMilliseconds() < deadline) {
                        val n = channel.receive(recvBuf)
                        if (n >= 20) {
                            recvBuf.getBytes(0, arr, 0, n)
                            val type = ((arr[0].toInt() and 0xFF) shl 8) or (arr[1].toInt() and 0xFF)
                            val cookie = ((arr[4].toInt() and 0xFF) shl 24) or
                                    ((arr[5].toInt() and 0xFF) shl 16) or
                                    ((arr[6].toInt() and 0xFF) shl 8) or
                                    (arr[7].toInt() and 0xFF)
                            val isStunResp = (type == StunCodec.BINDING_SUCCESS.toInt() || type == StunCodec.BINDING_ERROR.toInt())
                            val isMatch = cookie == StunCodec.MAGIC_COOKIE &&
                                    arr.copyOfRange(8, 20).contentEquals(txId)
                            if (isStunResp && isMatch) {
                                return@withTimeout true
                            }
                        }
                        delay(10)
                    }
                    false
                } finally {
                    runCatching { channel.close() }
                }
            }
            val rtt = Clock.System.now().toEpochMilliseconds() - start
            WhiteLogger.d("ConnectivityProber") { "[Probe STUN] $host:$port -> ${if (ok) "SUCCESS (${rtt}ms)" else "NO_RESPONSE (${rtt}ms)"}" }
            ok
        } catch (e: Throwable) {
            val rtt = Clock.System.now().toEpochMilliseconds() - start
            WhiteLogger.d("ConnectivityProber") { "[Probe STUN] $host:$port -> FAILED: ${e.message} (${rtt}ms)" }
            false
        }
    }
}
