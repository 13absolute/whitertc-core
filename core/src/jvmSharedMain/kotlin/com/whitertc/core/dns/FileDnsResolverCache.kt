package com.whitertc.core.dns

import java.io.File
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.logging.WhiteLogger

/**
 * File-backed persistent [DnsResolverCache] for JVM and Android targets.
 * Stores verified/synced DNS resolver endpoints per tunnel domain across app restarts.
 */
class FileDnsResolverCache(
    private val cacheFile: File
) : DnsResolverCache {
    private val lock = Any()
    private val json = Json {
        ignoreUnknownKeys = true
        prettyPrint = false
    }
    private val entries = HashMap<String, List<DnsResolverScoreEntry>>()
    private var loaded = false

    override fun load(domain: String): List<DnsResolverEndpoint> {
        val key = normalizeKey(domain)
        synchronized(lock) {
            ensureLoadedLocked()
            return entries[key].orEmpty()
                .filter { !it.isDead }
                .sortedBy { it.rankScore() }
                .mapNotNull { DnsResolverEndpoint.parse(it.endpoint) }
        }
    }

    override fun loadRanked(domain: String): List<DnsResolverScoreEntry> {
        val key = normalizeKey(domain)
        synchronized(lock) {
            ensureLoadedLocked()
            return entries[key].orEmpty()
                .filter { !it.isDead }
                .sortedBy { it.rankScore() }
        }
    }

    override fun deadEndpoints(domain: String): Set<DnsResolverEndpoint> {
        val key = normalizeKey(domain)
        synchronized(lock) {
            ensureLoadedLocked()
            return entries[key].orEmpty()
                .filter { it.isDead }
                .mapNotNull { DnsResolverEndpoint.parse(it.endpoint) }
                .toSet()
        }
    }

    override fun save(domain: String, resolvers: List<DnsResolverEndpoint>) {
        val key = normalizeKey(domain)
        val unique = resolvers.distinct()
        synchronized(lock) {
            ensureLoadedLocked()
            val current = entries[key].orEmpty().associateBy { it.endpoint }.toMutableMap()
            for (ep in unique) {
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
            entries[key] = current.values
                .sortedWith(compareBy<DnsResolverScoreEntry> { it.isDead }.thenBy { it.rankScore() })
                .take(DnsResolverScoreEntry.MAX_CACHED_RESOLVERS)
            persistLocked()
        }
    }

    override fun recordProbeResults(
        domain: String,
        successes: List<DnsResolverCandidate>,
        failures: List<DnsResolverEndpoint>,
        nowEpochMs: Long
    ) {
        val key = normalizeKey(domain)
        synchronized(lock) {
            ensureLoadedLocked()
            val current = entries[key].orEmpty().associateBy { it.endpoint }.toMutableMap()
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
            entries[key] = current.values
                .sortedWith(compareBy<DnsResolverScoreEntry> { it.isDead }.thenBy { it.rankScore() })
                .take(DnsResolverScoreEntry.MAX_CACHED_RESOLVERS)
            persistLocked()
        }
    }

    private fun ensureLoadedLocked() {
        if (loaded) return
        loaded = true
        if (!cacheFile.exists() || !cacheFile.isFile) return
        try {
            val raw = cacheFile.readText(Charsets.UTF_8)
            if (raw.isBlank()) return
            val decodedRanked = runCatching {
                json.decodeFromString<Map<String, List<DnsResolverScoreEntry>>>(raw)
            }.getOrNull()
            if (decodedRanked != null) {
                for ((domainKey, list) in decodedRanked) {
                    val valid = list.filter { DnsResolverEndpoint.parse(it.endpoint) != null }
                        .distinctBy { it.endpoint }
                    if (valid.isNotEmpty()) {
                        entries[normalizeKey(domainKey)] = valid.take(DnsResolverScoreEntry.MAX_CACHED_RESOLVERS)
                    }
                }
                return
            }
            val decodedLegacy = json.decodeFromString<Map<String, List<String>>>(raw)
            for ((domainKey, list) in decodedLegacy) {
                val parsed = list.mapNotNull { DnsResolverEndpoint.parse(it) }.distinct()
                if (parsed.isNotEmpty()) {
                    entries[normalizeKey(domainKey)] = parsed.map { ep ->
                        DnsResolverScoreEntry(
                            endpoint = ep.label,
                            ewmaRttMs = 150L,
                            successCount = 0L,
                            failStreak = 0,
                            lastSeenEpochMs = 0L
                        )
                    }.take(DnsResolverScoreEntry.MAX_CACHED_RESOLVERS)
                }
            }
        } catch (e: Throwable) {
            WhiteLogger.w("FileDnsResolverCache") {
                "Failed to load DNS cache from ${cacheFile.absolutePath}: ${e.message}"
            }
        }
    }

    private fun persistLocked() {
        try {
            cacheFile.parentFile?.mkdirs()
            val text = json.encodeToString(entries)
            val tmpFile = File(cacheFile.parentFile, "${cacheFile.name}.tmp")
            tmpFile.writeText(text, Charsets.UTF_8)
            if (!tmpFile.renameTo(cacheFile)) {
                cacheFile.writeText(text, Charsets.UTF_8)
                tmpFile.delete()
            }
        } catch (e: Throwable) {
            WhiteLogger.w("FileDnsResolverCache") {
                "Failed to persist DNS cache to ${cacheFile.absolutePath}: ${e.message}"
            }
        }
    }

    private fun normalizeKey(domain: String): String =
        domain.trim().trimEnd('.').lowercase()
}
