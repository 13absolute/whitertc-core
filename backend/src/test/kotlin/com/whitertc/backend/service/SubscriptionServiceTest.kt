package com.whitertc.backend.service

import java.io.File
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.backend.client.CoreClient
import com.whitertc.backend.db.DatabaseFactory
import com.whitertc.backend.rpc.UserStatus
import com.whitertc.core.rpc.CorePeerStatsDto
import com.whitertc.core.rpc.CoreRpcResponse

class MockCoreClient : CoreClient {
    val activeKeys = mutableMapOf<String, String>()
    var statsToReturn = CoreRpcResponse.Stats(emptyList())
    var serverInfoToReturn: CoreRpcResponse.ServerInfo? = null

    override suspend fun upsertKey(tunnelIp: String, secretHex: String): Boolean {
        activeKeys[tunnelIp] = secretHex
        return true
    }

    override suspend fun revokeKey(tunnelIp: String): Boolean {
        activeKeys.remove(tunnelIp)
        return true
    }

    override suspend fun getStats(): CoreRpcResponse.Stats = statsToReturn

    override suspend fun getServerInfo(): CoreRpcResponse.ServerInfo? = serverInfoToReturn
}

class SubscriptionServiceTest {

    private lateinit var testDbFile: File
    private lateinit var mockCore: MockCoreClient
    private lateinit var service: SubscriptionService

    @BeforeTest
    fun setUp() {
        testDbFile = File.createTempFile("test_wp_backend", ".db")
        DatabaseFactory.init(testDbFile.absolutePath)
        mockCore = MockCoreClient()
        service = SubscriptionService(
            coreClient = mockCore,
            serverPublicHost = "192.168.1.50",
            serverPrimaryPort = 3478,
            serverPorts = listOf(3478, 3479, 3480)
        )
    }

    @AfterTest
    fun tearDown() {
        DatabaseFactory.close()
        testDbFile.delete()
    }

    @Test
    fun testCreateUserAndWhiteLink() = kotlinx.coroutines.test.runTest {
        val (user, link) = service.createUser("Alice", validDays = 30)

        assertEquals("Alice", user.name)
        assertEquals("10.8.0.2", user.tunnelIp)
        assertEquals(UserStatus.ACTIVE, user.status)
        assertTrue(mockCore.activeKeys.containsKey("10.8.0.2"))

        // Verify link structure
        assertTrue(link.startsWith("white://192.168.1.50:3478"))
        assertTrue(link.contains("ports=3478,3479,3480"))
        assertTrue(link.contains("secret="))
        assertFalse(link.contains("ip="), "Generated link must not contain ip query parameter")
        assertFalse(link.contains("10.8."), "Generated link must not leak internal tunnel IP")

        val users = service.listUsers()
        assertEquals(1, users.size)
        assertEquals(user.id, users[0].id)
    }

    @Test
    fun testBuildWhiteLinkNeverContainsInternalIp() {
        val linkWithIp = service.buildWhiteLink("Bob", "secretHex123", "10.8.0.45")
        assertFalse(linkWithIp.contains("ip="), "buildWhiteLink must never append ip parameter")
        assertFalse(linkWithIp.contains("10.8.0.45"), "buildWhiteLink must never leak internal IP")
        assertEquals("white://192.168.1.50:3478?ports=3478,3479,3480&secret=secretHex123#Bob", linkWithIp)
    }

    @Test
    fun testFreezeAndUnfreezeUser() = kotlinx.coroutines.test.runTest {
        val (user, _) = service.createUser("Bob", validDays = 10)
        assertTrue(mockCore.activeKeys.containsKey(user.tunnelIp))

        // Freeze
        val frozenStatus = service.freezeUser(user.id)
        assertEquals(UserStatus.FROZEN, frozenStatus)
        assertFalse(mockCore.activeKeys.containsKey(user.tunnelIp))

        // Unfreeze
        val unfreezeStatus = service.unfreezeUser(user.id)
        assertEquals(UserStatus.ACTIVE, unfreezeStatus)
        assertTrue(mockCore.activeKeys.containsKey(user.tunnelIp))
    }

    @Test
    fun testSyncStatsAndExpirations() = kotlinx.coroutines.test.runTest {
        val (user, _) = service.createUser("Charlie", validDays = 15)

        // Mock stats from Core
        val stats = listOf(
            CorePeerStatsDto(
                tunnelIp = user.tunnelIp,
                bytesIn = 5000L,
                bytesOut = 7000L,
                packetsIn = 10L,
                packetsOut = 14L,
                lastSeenNanos = System.nanoTime()
            )
        )
        service.syncStatsAndExpirations(stats)

        val updatedUser = service.listUsers().first { it.id == user.id }
        assertEquals(12000L, updatedUser.usedBytes)
    }

    @Test
    fun testCheckAndRevokeExpirations() = kotlinx.coroutines.test.runTest {
        // Create an expired user (validDays = -1)
        val (expiredUser, _) = service.createUser("ExpiredUser", validDays = -1)
        assertTrue(mockCore.activeKeys.containsKey(expiredUser.tunnelIp))

        val revokedIps = service.checkAndRevokeExpirations()
        assertTrue(revokedIps.contains(expiredUser.tunnelIp))
        assertFalse(mockCore.activeKeys.containsKey(expiredUser.tunnelIp))

        val updated = service.listUsers().first { it.id == expiredUser.id }
        assertEquals(UserStatus.EXPIRED, updated.status)
    }

    @Test
    fun testReconciliationAfterCoreRestart() = kotlinx.coroutines.test.runTest {
        val (activeUser, _) = service.createUser("ReconcileUser", validDays = 30)
        assertTrue(mockCore.activeKeys.containsKey(activeUser.tunnelIp))

        // Simulate core restart/RAM wipe
        mockCore.activeKeys.clear()
        assertTrue(mockCore.activeKeys.isEmpty())

        // Reconcile
        val count = service.reconcileActiveKeysWithCore()
        assertEquals(1, count)
        assertTrue(mockCore.activeKeys.containsKey(activeUser.tunnelIp))
    }

    @Test
    fun testDeleteUser() = kotlinx.coroutines.test.runTest {
        val (user, _) = service.createUser("Dave")
        assertTrue(mockCore.activeKeys.containsKey(user.tunnelIp))

        val deleted = service.deleteUser(user.id)
        assertTrue(deleted)
        assertFalse(mockCore.activeKeys.containsKey(user.tunnelIp))
        assertTrue(service.listUsers().isEmpty())
    }

    @Test
    fun testRefreshServerInfoFromCore() = kotlinx.coroutines.test.runTest {
        mockCore.serverInfoToReturn = CoreRpcResponse.ServerInfo(
            publicHost = "203.0.113.195",
            listenPorts = listOf(50001, 50002, 50003),
            mtu = 1280,
            tunInterface = "tun0"
        )

        val updated = service.refreshServerInfoFromCore()
        assertTrue(updated)
        assertEquals("203.0.113.195", service.serverPublicHost)
        assertEquals(listOf(50001, 50002, 50003), service.serverPorts)
        assertEquals(50001, service.serverPrimaryPort)

        val (_, link) = service.createUser("Eve")
        assertTrue(link.startsWith("white://203.0.113.195:50001"))
        assertTrue(link.contains("ports=50001,50002,50003"))
    }

    @Test
    fun testMultiDeviceSubscriptionResolutionAndQuota() = kotlinx.coroutines.test.runTest {
        val (user, _) = service.createUser("MultiUser", validDays = 30, quotaBytes = 1000L)
        val token = user.subscriptionToken
        assertNotNull(token)

        // Device 1 (Android)
        val res1 = service.resolveDeviceSubscription(token, "android-device-1", "Android Phone")
        assertTrue(res1 is DeviceSubscriptionResult.Success)
        val ip1 = res1.tunnelIp
        assertEquals("10.8.0.2", ip1)
        assertTrue(mockCore.activeKeys.containsKey(ip1))

        // Device 2 (Desktop Linux)
        val res2 = service.resolveDeviceSubscription(token, "desktop-device-2", "Linux PC")
        assertTrue(res2 is DeviceSubscriptionResult.Success)
        val ip2 = res2.tunnelIp
        assertEquals("10.8.0.3", ip2)
        assertTrue(mockCore.activeKeys.containsKey(ip2))
        assertTrue(res2.isNewDevice)

        // Repeat request from Device 1 returns existing device
        val res1Repeat = service.resolveDeviceSubscription(token, "android-device-1", "Android Phone")
        assertTrue(res1Repeat is DeviceSubscriptionResult.Success)
        assertEquals(ip1, res1Repeat.tunnelIp)
        assertFalse(res1Repeat.isNewDevice)

        // Check user devices count
        val userDevices = service.getUserDevices(user.id)
        assertEquals(2, userDevices.size)

        // Simulate traffic on both devices (600 bytes on dev1, 500 bytes on dev2 => total 1100 > quota 1000)
        val stats = listOf(
            CorePeerStatsDto(tunnelIp = ip1, bytesIn = 300L, bytesOut = 300L, packetsIn = 5L, packetsOut = 5L, lastSeenNanos = System.nanoTime()),
            CorePeerStatsDto(tunnelIp = ip2, bytesIn = 250L, bytesOut = 250L, packetsIn = 4L, packetsOut = 4L, lastSeenNanos = System.nanoTime())
        )
        val quotaExceeded = service.updateTrafficStats(stats)
        assertEquals(1, quotaExceeded.size)
        assertEquals("MultiUser", quotaExceeded.first().name)

        // Both keys must be revoked from core
        assertFalse(mockCore.activeKeys.containsKey(ip1))
        assertFalse(mockCore.activeKeys.containsKey(ip2))
    }
}
