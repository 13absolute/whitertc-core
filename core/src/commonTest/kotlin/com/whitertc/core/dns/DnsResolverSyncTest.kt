package com.whitertc.core.dns

import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class DnsResolverSyncTest {

    @Test
    fun syncOnceParsesJsonAndUpdatesResolverCache() = runBlocking {
        val domain = DnsDomain("t.sync.test")
        val jsonResponse = """
            {
              "domain": "t.sync.test",
              "resolvers": ["9.9.9.9", "77.88.8.8:53", "invalid:port"],
              "updatedAtMs": 1733500000000
            }
        """.trimIndent()

        val synced = DnsResolverSync.syncOnce(
            syncUrl = "https://example.invalid/dns/resolvers",
            domain = domain,
            cache = InMemoryDnsResolverCache,
            customHttpGet = { jsonResponse }
        )

        assertEquals(2, synced.size)
        assertEquals("9.9.9.9", synced[0].host)
        assertEquals("77.88.8.8", synced[1].host)

        val cached = InMemoryDnsResolverCache.load(domain.normalized)
        assertEquals(synced, cached)

        // Failed sync must not wipe out existing cached entries
        val failed = DnsResolverSync.syncOnce(
            syncUrl = "https://example.invalid/dns/resolvers",
            domain = domain,
            cache = InMemoryDnsResolverCache,
            customHttpGet = { throw IllegalStateException("offline") }
        )
        assertTrue(failed.isEmpty())
        assertEquals(synced, InMemoryDnsResolverCache.load(domain.normalized))
    }
}
