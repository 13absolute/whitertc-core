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

interface DnsResolverCache {
    fun load(domain: String): List<DnsResolverEndpoint>
    fun save(domain: String, resolvers: List<DnsResolverEndpoint>)
}

object InMemoryDnsResolverCache : DnsResolverCache {
    private val lock = Any()
    private val byDomain = HashMap<String, List<DnsResolverEndpoint>>()

    override fun load(domain: String): List<DnsResolverEndpoint> = synchronized(lock) {
        byDomain[domain.trim().trimEnd('.').lowercase()].orEmpty()
    }

    override fun save(domain: String, resolvers: List<DnsResolverEndpoint>) {
        val key = domain.trim().trimEnd('.').lowercase()
        synchronized(lock) {
            byDomain[key] = resolvers.distinct()
        }
    }
}

/**
 * Fetches an updated candidate list of recursive DNS resolvers from the control plane
 * once per tunnel session and updates [cache] for subsequent connections.
 */
object DnsResolverSync {
    private val json = Json { ignoreUnknownKeys = true }
    private val httpClient by lazy { HttpClient() }

    suspend fun syncOnce(
        syncUrl: String,
        domain: DnsDomain,
        cache: DnsResolverCache = InMemoryDnsResolverCache,
        customHttpGet: (suspend (String) -> String)? = null
    ): List<DnsResolverEndpoint> {
        if (syncUrl.isBlank()) return emptyList()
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
