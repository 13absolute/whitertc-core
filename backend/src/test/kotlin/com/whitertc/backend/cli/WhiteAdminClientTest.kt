package com.whitertc.backend.cli

import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.contentType
import io.ktor.server.application.call
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import java.io.File
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import com.whitertc.backend.client.CoreClient
import com.whitertc.backend.db.DatabaseFactory
import com.whitertc.backend.rpc.AdminRpcRequest
import com.whitertc.backend.rpc.AdminRpcResponse
import com.whitertc.backend.rpc.UserStatus
import com.whitertc.backend.service.MockCoreClient
import com.whitertc.backend.service.SubscriptionService

class WhiteAdminClientTest {

    private lateinit var testDbFile: File
    private lateinit var mockCore: MockCoreClient
    private lateinit var service: SubscriptionService

    @BeforeTest
    fun setUp() {
        testDbFile = File.createTempFile("test_wp_admin_cli", ".db")
        DatabaseFactory.init(testDbFile.absolutePath)
        mockCore = MockCoreClient()
        service = SubscriptionService(
            coreClient = mockCore,
            serverPublicHost = "192.168.1.100",
            serverPrimaryPort = 3478,
            serverPorts = listOf(3478, 3479)
        )
    }

    @AfterTest
    fun tearDown() {
        DatabaseFactory.close()
        testDbFile.delete()
    }

    @Test
    fun testAdminRpcLifecycle() = testApplication {
        routing {
            post("/api/rpc") {
                val bodyText = call.receiveText()
                val request = Json.decodeFromString<AdminRpcRequest>(bodyText)
                val response: AdminRpcResponse = when (request) {
                    is AdminRpcRequest.CreateUser -> {
                        val (user, link) = service.createUser(request.name, request.days)
                        AdminRpcResponse.UserCreated(user, link)
                    }
                    is AdminRpcRequest.ListUsers -> {
                        AdminRpcResponse.UserList(service.listUsers())
                    }
                    is AdminRpcRequest.FreezeUser -> {
                        val st = service.freezeUser(request.userId)
                        AdminRpcResponse.StatusChanged(request.userId, st)
                    }
                    is AdminRpcRequest.UnfreezeUser -> {
                        val st = service.unfreezeUser(request.userId)
                        AdminRpcResponse.StatusChanged(request.userId, st)
                    }
                    is AdminRpcRequest.DeleteUser -> {
                        service.deleteUser(request.userId)
                        AdminRpcResponse.Deleted(request.userId)
                    }
                    is AdminRpcRequest.GetServerInfo -> {
                        val users = service.listUsers()
                        AdminRpcResponse.ServerInfo(
                            totalUsers = users.size,
                            activeUsers = users.count { it.status == UserStatus.ACTIVE },
                            serverHost = "192.168.1.100",
                            coreConnected = true
                        )
                    }
                    is AdminRpcRequest.CreateBackup -> {
                        val backupFile = File.createTempFile("test_backup_", ".db")
                        backupFile.deleteOnExit()
                        val success = DatabaseFactory.createBackup(backupFile)
                        if (success) {
                            AdminRpcResponse.BackupCreated(backupFile.absolutePath, backupFile.length())
                        } else {
                            AdminRpcResponse.Error("Backup failed")
                        }
                    }
                    is AdminRpcRequest.GetOnlineSessions -> {
                        AdminRpcResponse.OnlineSessions(emptyList())
                    }
                    is AdminRpcRequest.SetQuota -> {
                        val quotaBytes = request.quotaGb?.let { if (it > 0) it.toLong() * 1024L * 1024L * 1024L else null }
                        val updated = service.setQuota(request.userId, quotaBytes)
                        AdminRpcResponse.QuotaSet(request.userId, updated?.quotaBytes)
                    }
                }
                call.respondText(Json.encodeToString<AdminRpcResponse>(response), ContentType.Application.Json)
            }
        }

        val testClient = client
        val adminClient = WhiteAdminClient(
            rpcUrl = "/api/rpc",
            httpClient = testClient
        )

        // 1. Create User
        val createResp = adminClient.call(AdminRpcRequest.CreateUser("Bob", 30))
        assertIs<AdminRpcResponse.UserCreated>(createResp)
        assertEquals("Bob", createResp.user.name)
        assertEquals("10.8.0.2", createResp.user.tunnelIp)
        assertTrue(createResp.whiteLink.startsWith("white://"))

        // 2. List Users
        val listResp = adminClient.call(AdminRpcRequest.ListUsers)
        assertIs<AdminRpcResponse.UserList>(listResp)
        assertEquals(1, listResp.users.size)
        assertEquals(UserStatus.ACTIVE, listResp.users[0].status)

        // 3. Freeze User
        val freezeResp = adminClient.call(AdminRpcRequest.FreezeUser(createResp.user.id))
        assertIs<AdminRpcResponse.StatusChanged>(freezeResp)
        assertEquals(UserStatus.FROZEN, freezeResp.newStatus)

        // 4. Unfreeze User
        val unfreezeResp = adminClient.call(AdminRpcRequest.UnfreezeUser(createResp.user.id))
        assertIs<AdminRpcResponse.StatusChanged>(unfreezeResp)
        assertEquals(UserStatus.ACTIVE, unfreezeResp.newStatus)

        // 5. Server Info
        val infoResp = adminClient.call(AdminRpcRequest.GetServerInfo)
        assertIs<AdminRpcResponse.ServerInfo>(infoResp)
        assertEquals(1, infoResp.totalUsers)
        assertEquals(1, infoResp.activeUsers)
        assertTrue(infoResp.coreConnected)

        // 6. Set Quota
        val quotaResp = adminClient.call(AdminRpcRequest.SetQuota(createResp.user.id, 50))
        assertIs<AdminRpcResponse.QuotaSet>(quotaResp)
        assertEquals(50L * 1024L * 1024L * 1024L, quotaResp.quotaBytes)

        // 7. Delete User
        val delResp = adminClient.call(AdminRpcRequest.DeleteUser(createResp.user.id))
        assertIs<AdminRpcResponse.Deleted>(delResp)

        val listAfterDel = adminClient.call(AdminRpcRequest.ListUsers)
        assertIs<AdminRpcResponse.UserList>(listAfterDel)
        assertEquals(0, listAfterDel.users.size)

        // 7. Create Backup
        val backupResp = adminClient.call(AdminRpcRequest.CreateBackup())
        assertIs<AdminRpcResponse.BackupCreated>(backupResp)
        assertTrue(backupResp.sizeBytes > 0)
        assertTrue(File(backupResp.filePath).exists())

        // 8. Online Sessions
        val onlineResp = adminClient.call(AdminRpcRequest.GetOnlineSessions)
        assertIs<AdminRpcResponse.OnlineSessions>(onlineResp)
        assertEquals(0, onlineResp.sessions.size)
    }
}
