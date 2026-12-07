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
    private val entries = HashMap<String, List<DnsResolverEndpoint>>()
    private var loaded = false

    override fun load(domain: String): List<DnsResolverEndpoint> {
        val key = normalizeKey(domain)
        synchronized(lock) {
            ensureLoadedLocked()
            return entries[key].orEmpty()
        }
    }

    override fun save(domain: String, resolvers: List<DnsResolverEndpoint>) {
        val key = normalizeKey(domain)
        val unique = resolvers.distinct()
        synchronized(lock) {
            ensureLoadedLocked()
            entries[key] = unique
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
            val decoded = json.decodeFromString<Map<String, List<String>>>(raw)
            for ((domainKey, list) in decoded) {
                val parsed = list.mapNotNull { DnsResolverEndpoint.parse(it) }.distinct()
                if (parsed.isNotEmpty()) {
                    entries[normalizeKey(domainKey)] = parsed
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
            val serializedMap = entries.mapValues { (_, list) -> list.map { it.label } }
            val text = json.encodeToString(serializedMap)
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
