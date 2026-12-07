package com.whitertc.backend.service

import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import com.whitertc.core.dns.DefaultDnsResolvers
import com.whitertc.core.dns.DnsDomain
import com.whitertc.core.dns.DnsResolverEndpoint
import com.whitertc.core.dns.DnsResolverScanner
import com.whitertc.core.dns.DnsResolverStatus
import com.whitertc.core.transport.JvmUdpSocketFactory
import org.slf4j.LoggerFactory

@Serializable
data class DnsResolversSnapshotDto(
    val domain: String,
    val resolvers: List<String>,
    val updatedAtMs: Long
)

/**
 * Maintains and periodically refreshes a curated list of working public DNS resolvers
 * for distribution to WhiteRTC clients on subscription import and per-connection sync.
 */
class DnsResolverCatalogService(
    val dnsDomain: String,
    private val refreshIntervalMs: Long = DEFAULT_REFRESH_INTERVAL_MS,
    private val feedUrls: List<String> = DEFAULT_FEED_URLS
) : AutoCloseable {

    companion object {
        const val DEFAULT_REFRESH_INTERVAL_MS = 24L * 3600L * 1000L
        const val MAX_DISTRIBUTED_RESOLVERS = 100
        const val MAX_CANDIDATES_TO_PROBE = 250

        val DEFAULT_FEED_URLS = listOf(
            "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt",
            "https://public-dns.info/nameserver/nameservers.txt"
        )
    }

    private val logger = LoggerFactory.getLogger(DnsResolverCatalogService::class.java)
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val cachedResolvers = AtomicReference(DefaultDnsResolvers.SEED_HOSTS.take(MAX_DISTRIBUTED_RESOLVERS))
    private val lastUpdatedMs = AtomicLong(System.currentTimeMillis())
    private var refreshJob: Job? = null

    private val httpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(5))
        .build()

    fun currentSnapshot(): DnsResolversSnapshotDto {
        return DnsResolversSnapshotDto(
            domain = dnsDomain,
            resolvers = cachedResolvers.get(),
            updatedAtMs = lastUpdatedMs.get()
        )
    }

    fun startBackgroundRefresh() {
        if (dnsDomain.isBlank()) return
        refreshJob?.cancel()
        refreshJob = scope.launch {
            while (isActive) {
                runCatching { refreshOnce() }
                    .onFailure { e -> logger.warn("[DNS-CATALOG] Refresh failed: {}", e.message) }
                delay(refreshIntervalMs)
            }
        }
    }

    suspend fun refreshOnce() {
        val domain = runCatching { DnsDomain(dnsDomain) }.getOrNull() ?: return
        val fetchedHosts = LinkedHashSet<String>(DefaultDnsResolvers.SEED_HOSTS)

        for (url in feedUrls) {
            try {
                val req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofSeconds(8))
                    .GET()
                    .build()
                val resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString())
                if (resp.statusCode() in 200..299) {
                    resp.body()
                        .lineSequence()
                        .map { it.trim() }
                        .filter { it.isNotEmpty() && !it.startsWith("#") && isLikelyIpv4(it) }
                        .take(MAX_CANDIDATES_TO_PROBE)
                        .forEach { fetchedHosts.add(it) }
                }
            } catch (e: Exception) {
                logger.debug("[DNS-CATALOG] Feed {} unavailable: {}", url, e.message)
            }
        }

        val endpoints = fetchedHosts
            .take(MAX_CANDIDATES_TO_PROBE)
            .mapNotNull { DnsResolverEndpoint.parse(it) }

        val scanner = DnsResolverScanner(JvmUdpSocketFactory())
        // Backend checks recursive responsiveness + anti-hijack; end-to-end HMAC challenge runs on the client
        val verified = scanner.scan(
            candidates = endpoints,
            tunnelDomain = domain,
            sharedSecret = null,
            checkHijack = true,
            concurrency = 24,
            timeoutMs = 1500L,
            maxVerified = MAX_DISTRIBUTED_RESOLVERS
        )

        val healthyHosts = verified
            .filter { it.status == DnsResolverStatus.VERIFIED }
            .map { it.endpoint.host }

        if (healthyHosts.isNotEmpty()) {
            cachedResolvers.set(healthyHosts)
            lastUpdatedMs.set(System.currentTimeMillis())
            logger.info("[DNS-CATALOG] Refreshed {} healthy resolvers for {}", healthyHosts.size, domain.normalized)
        }
    }

    private fun isLikelyIpv4(ip: String): Boolean {
        val parts = ip.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            val num = part.toIntOrNull()
            num != null && num in 0..255
        }
    }

    override fun close() {
        refreshJob?.cancel()
        scope.cancel()
    }
}
