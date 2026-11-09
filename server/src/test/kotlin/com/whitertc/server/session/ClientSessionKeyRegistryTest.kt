package com.whitertc.server.session

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ClientSessionKeyRegistryTest {

    @Test
    fun testIpConversions() {
        val ipStr = "10.8.0.2"
        val ipInt = ClientSessionManager.ipToInt(ipStr)
        assertEquals(0x0A080002, ipInt)
        assertEquals(ipStr, ClientSessionManager.intToIp(ipInt))

        val ipStr2 = "192.168.1.100"
        val ipInt2 = ClientSessionManager.ipToInt(ipStr2)
        assertEquals(ipStr2, ClientSessionManager.intToIp(ipInt2))
    }

    @Test
    fun testSessionKeyRegistryLifecycle() {
        val defaultSecret = ByteArray(32) { 1 }
        val manager = ClientSessionManager(defaultSecret)

        val clientIp = ClientSessionManager.ipToInt("10.8.0.5")
        val customKey = ByteArray(32) { 42 }

        // 1. Initial state without registered key: uses default key
        val defaultSession = manager.getOrCreateSession(clientIp)
        assertNotNull(defaultSession)

        // 2. Upsert custom key for client
        manager.upsertKey(clientIp, customKey)
        assertTrue(manager.isKeyActive(clientIp))

        val sessionWithKey = manager.getOrCreateSession(clientIp)
        assertNotNull(sessionWithKey)

        // 2b. Repeated upsert with identical key should preserve existing active session
        manager.upsertKey(clientIp, customKey)
        val sessionAfterSecondUpsert = manager.getSession(clientIp)
        assertEquals(sessionWithKey, sessionAfterSecondUpsert, "Identical key upsert must preserve existing active session")

        // 3. Revoke key (Freeze / Delete)
        manager.revokeKey(clientIp)
        assertFalse(manager.isKeyActive(clientIp))
        assertNull(manager.getOrCreateSession(clientIp))
        assertNull(manager.getSession(clientIp))
    }

    @Test
    fun testTrafficStatsReporting() {
        val defaultSecret = ByteArray(32) { 7 }
        val manager = ClientSessionManager(defaultSecret)

        val ipInt = ClientSessionManager.ipToInt("10.8.0.10")
        val session = manager.getOrCreateSession(ipInt)
        assertNotNull(session)

        session.totalBytesIn.addAndGet(1024L)
        session.totalBytesOut.addAndGet(2048L)
        session.totalPacketsIn.incrementAndGet()
        session.totalPacketsOut.addAndGet(2L)

        val stats = manager.getStats()
        assertEquals(1, stats.size)
        val peerStats = stats.first()
        assertEquals("10.8.0.10", peerStats.tunnelIp)
        assertEquals(1024L, peerStats.bytesIn)
        assertEquals(2048L, peerStats.bytesOut)
        assertEquals(1L, peerStats.packetsIn)
        assertEquals(2L, peerStats.packetsOut)
    }
}
