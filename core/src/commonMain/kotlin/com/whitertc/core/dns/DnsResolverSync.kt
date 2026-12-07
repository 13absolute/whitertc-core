package com.whitertc.core.dns

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.logging.WhiteLogger

@Serializable
data class DnsResolversSyncPayload(
    val domain: String = "",
    val resolvers: List<String> = emptyList(),
    val updatedAtMs: Long = 0L
)

@Serializable
data class DnsResolverScoreEntry(
    val endpoint: String,
    val ewmaRttMs: Long,
    val successCount: Long,
    val failStreak: Int,
    val lastSeenEpochMs: Long
) {
    val isDead: Boolean get() = failStreak >= DEAD_FAIL_STREAK

    fun rankScore(): Long {
        val rttPenalty = ewmaRttMs.coerceIn(10L, 3000L)
        val failPenalty = failStreak.toLong() * 500L
        val bonus = minOf(successCount, 50L) * 4L
        return rttPenalty + failPenalty - bonus
    }

    companion object {
        const val DEAD_FAIL_STREAK = 3
        const val MAX_CACHED_RESOLVERS = 100
    }
}

interface DnsResolverCache {
    fun load(domain: String): List<DnsResolverEndpoint>
    fun save(domain: String, resolvers: List<DnsResolverEndpoint>)

    fun loadRanked(domain: String): List<DnsResolverScoreEntry> =
        load(domain).map { ep ->
            DnsResolverScoreEntry(
                endpoint = ep.label,
                ewmaRttMs = 150L,
                successCount = 1L,
                failStreak = 0,
                lastSeenEpochMs = 0L
            )
        }

    fun deadEndpoints(domain: String): Set<DnsResolverEndpoint> = emptySet()

    fun recordProbeResults(
        domain: String,
        successes: List<DnsResolverCandidate>,
        failures: List<DnsResolverEndpoint>,
        nowEpochMs: Long
    ) {
        if (successes.isNotEmpty()) {
            save(domain, successes.map { it.endpoint })
        }
    }
}

object InMemoryDnsResolverCache : DnsResolverCache {
    private val lock = Any()
    private val byDomain = HashMap<String, List<DnsResolverScoreEntry>>()

    override fun load(domain: String): List<DnsResolverEndpoint> = synchronized(lock) {
        byDomain[normalize(domain)].orEmpty()
            .filter { !it.isDead }
            .sortedBy { it.rankScore() }
            .mapNotNull { DnsResolverEndpoint.parse(it.endpoint) }
    }

    override fun loadRanked(domain: String): List<DnsResolverScoreEntry> = synchronized(lock) {
        byDomain[normalize(domain)].orEmpty()
            .filter { !it.isDead }
            .sortedBy { it.rankScore() }
    }

    override fun deadEndpoints(domain: String): Set<DnsResolverEndpoint> = synchronized(lock) {
        byDomain[normalize(domain)].orEmpty()
            .filter { it.isDead }
            .mapNotNull { DnsResolverEndpoint.parse(it.endpoint) }
            .toSet()
    }

    override fun save(domain: String, resolvers: List<DnsResolverEndpoint>) {
        val key = normalize(domain)
        synchronized(lock) {
            val current = byDomain[key].orEmpty().associateBy { it.endpoint }.toMutableMap()
            for (ep in resolvers.distinct()) {
                if (!current.containsKey(ep.label)) {
                    current[ep.label] = DnsResolverScoreEntry(
                        endpoint = ep.label,
                        ewmaRttMs = 150L,
                        successCount = 0L,
                        failStreak = 0,
                        lastSeenEpochMs = 0L
                    )
                }
            }
            byDomain[key] = current.values
                .sortedWith(compareBy<DnsResolverScoreEntry> { it.isDead }.thenBy { it.rankScore() })
                .take(DnsResolverScoreEntry.MAX_CACHED_RESOLVERS)
        }
    }

    override fun recordProbeResults(
        domain: String,
        successes: List<DnsResolverCandidate>,
        failures: List<DnsResolverEndpoint>,
        nowEpochMs: Long
    ) {
        val key = normalize(domain)
        synchronized(lock) {
            val current = byDomain[key].orEmpty().associateBy { it.endpoint }.toMutableMap()
            for (cand in successes) {
                val prev = current[cand.endpoint.label]
                val nextRtt = if (prev == null || prev.ewmaRttMs <= 0L) {
                    cand.rttMs.coerceAtLeast(1L)
                } else {
                    (prev.ewmaRttMs * 3L + cand.rttMs.coerceAtLeast(1L)) / 4L
                }
                current[cand.endpoint.label] = DnsResolverScoreEntry(
                    endpoint = cand.endpoint.label,
                    ewmaRttMs = nextRtt,
                    successCount = (prev?.successCount ?: 0L) + 1L,
                    failStreak = 0,
                    lastSeenEpochMs = nowEpochMs
                )
            }
            for (ep in failures) {
                val prev = current[ep.label]
                current[ep.label] = DnsResolverScoreEntry(
                    endpoint = ep.label,
                    ewmaRttMs = prev?.ewmaRttMs ?: 1000L,
                    successCount = prev?.successCount ?: 0L,
                    failStreak = (prev?.failStreak ?: 0) + 1,
                    lastSeenEpochMs = nowEpochMs
                )
            }
            byDomain[key] = current.values
                .sortedWith(compareBy<DnsResolverScoreEntry> { it.isDead }.thenBy { it.rankScore() })
                .take(DnsResolverScoreEntry.MAX_CACHED_RESOLVERS)
        }
    }

    private fun normalize(domain: String): String = domain.trim().trimEnd('.').lowercase()
}

/**
 * Fetches an updated candidate list of recursive DNS resolvers from the control plane
 * once per tunnel session and updates [cache] for subsequent connections.
 */
object DnsResolverSync {
    private const val MIN_SYNC_INTERVAL_MS = 12L * 3600L * 1000L
    private const val MIN_HEALTHY_BEFORE_SKIP = 24

    private val json = Json { ignoreUnknownKeys = true }
    private val httpClient by lazy { HttpClient() }

    suspend fun syncOnce(
        syncUrl: String,
        domain: DnsDomain,
        cache: DnsResolverCache = InMemoryDnsResolverCache,
        customHttpGet: (suspend (String) -> String)? = null,
        nowEpochMs: Long = kotlin.time.Clock.System.now().toEpochMilliseconds()
    ): List<DnsResolverEndpoint> {
        if (syncUrl.isBlank()) return emptyList()
        val ranked = cache.loadRanked(domain.normalized)
        val latestSeen = ranked.maxOfOrNull { it.lastSeenEpochMs } ?: 0L
        if (ranked.size >= MIN_HEALTHY_BEFORE_SKIP &&
            latestSeen > 0L &&
            nowEpochMs - latestSeen < MIN_SYNC_INTERVAL_MS
        ) {
            return emptyList()
        }
        return try {
            val raw = customHttpGet?.invoke(syncUrl) ?: httpClient.get(syncUrl).bodyAsText()
            val payload = json.decodeFromString<DnsResolversSyncPayload>(raw)
            val parsed = payload.resolvers.mapNotNull { DnsResolverEndpoint.parse(it) }.distinct()
            if (parsed.isNotEmpty()) {
                cache.save(domain.normalized, parsed)
                WhiteLogger.i("DnsResolverSync") {
                    "Synced ${parsed.size} resolver candidates for ${domain.normalized} from $syncUrl"
                }
            }
            parsed
        } catch (e: Throwable) {
            WhiteLogger.d("DnsResolverSync") { "Resolver sync skipped ($syncUrl): ${e.message}" }
            emptyList()
        }
    }
}
