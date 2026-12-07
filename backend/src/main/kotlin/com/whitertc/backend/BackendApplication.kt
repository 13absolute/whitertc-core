package com.whitertc.backend

import java.io.File
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.call
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.request.receiveText
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import com.whitertc.backend.client.CoreRpcClient
import com.whitertc.backend.db.DatabaseFactory
import com.whitertc.backend.rpc.AdminRpcRequest
import com.whitertc.backend.rpc.AdminRpcResponse
import com.whitertc.backend.rpc.UserStatus
import com.whitertc.backend.service.DeviceSubscriptionResult
import com.whitertc.backend.service.DnsResolverCatalogService
import com.whitertc.backend.service.SubscriptionService
import com.whitertc.backend.system.SystemMetricsHelper
import com.whitertc.backend.telegram.TelegramBotService
import com.whitertc.backend.web.SubscriptionHtmlBuilder
import com.whitertc.backend.worker.StatsSyncWorker
import org.slf4j.LoggerFactory

private val logger = LoggerFactory.getLogger("BackendApplication")

fun main(args: Array<String>) {
    val port = System.getenv("BACKEND_PORT")?.toIntOrNull() ?: 8085
    val coreRpcUrl = System.getenv("CORE_RPC_URL") ?: "http://127.0.0.1:8089/core/rpc"
    val coreSecret = System.getenv("WHITE_PROXY_CORE_SECRET") ?: System.getenv("CORE_SECRET") ?: "white-proxy-secret-key-32b-long!!"
    val adminSecret = System.getenv("WHITE_ADMIN_SECRET") ?: coreSecret
    val publicHost = System.getenv("WHITE_PROXY_PUBLIC_HOST") ?: System.getenv("PUBLIC_HOST") ?: "127.0.0.1"
    val dbPath = System.getenv("DB_PATH") ?: "./data/white_proxy.db"

    val portsStr = System.getenv("WHITE_PROXY_PORTS") ?: System.getenv("SERVER_PORTS") ?: "3478,3479,3480,3481,3482,3483,3484,3485"
    val serverPorts = parsePortExpression(portsStr)
    val primaryPort = serverPorts.firstOrNull() ?: 3478

    logger.info("Initializing WhiteRTC Backend Control Plane...")
    logger.info("Database path: {}", dbPath)
    logger.info("Core RPC target: {}", coreRpcUrl)
    logger.info("Public tunnel host: {}:{}", publicHost, primaryPort)

    DatabaseFactory.init(dbPath)

    val coreClient = CoreRpcClient(coreRpcUrl = coreRpcUrl, coreSecret = coreSecret)
    val dnsDomain = System.getenv("WHITE_PROXY_DNS_DOMAIN")?.trim().orEmpty()
    val dnsCatalogService = DnsResolverCatalogService(dnsDomain = dnsDomain)
    dnsCatalogService.startBackgroundRefresh()

    val subscriptionService = SubscriptionService(
        coreClient = coreClient,
        serverPublicHost = publicHost,
        serverPrimaryPort = primaryPort,
        serverPorts = serverPorts,
        backendPort = port,
        dnsDomain = dnsDomain,
        dnsResolversProvider = { dnsCatalogService.currentSnapshot().resolvers }
    )

    val telegramBot = TelegramBotService(subscriptionService)
    telegramBot.start()

    val statsWorker = StatsSyncWorker(coreClient, subscriptionService, telegramBot)
    statsWorker.start()

    Runtime.getRuntime().addShutdownHook(Thread {
        logger.info("Shutting down WhiteRTC Backend Control Plane...")
        telegramBot.stop()
        statsWorker.stop()
        dnsCatalogService.close()
        DatabaseFactory.close()
    })

    embeddedServer(Netty, port = port, host = "0.0.0.0") {
        routing {
            get("/dns/resolvers") {
                val snapshot = dnsCatalogService.currentSnapshot()
                call.respondText(Json.encodeToString(snapshot), ContentType.Application.Json)
            }

            get("/sub/{token}") {
                val token = call.parameters["token"]
                if (token.isNullOrBlank()) {
                    call.respondText("Not Found", ContentType.Text.Plain, HttpStatusCode.NotFound)
                    return@get
                }

                val deviceId = call.request.queryParameters["deviceId"]
                    ?: call.request.headers["X-Device-Id"]
                val deviceName = call.request.queryParameters["deviceName"]
                    ?: call.request.headers["X-Device-Name"]

                if (!deviceId.isNullOrBlank()) {
                    when (val result = subscriptionService.resolveDeviceSubscription(token, deviceId, deviceName)) {
                        is DeviceSubscriptionResult.Success -> {
                            val user = result.user
                            val limit = user.quotaBytes ?: 0L
                            call.response.header("Subscription-Userinfo", "upload=0; download=${user.usedBytes}; total=$limit; expire=${user.expiresAtMs / 1000}")
                            call.respondText(result.whiteLink, ContentType.Text.Plain)
                        }
                        is DeviceSubscriptionResult.Error -> {
                            call.respondText("Not Found", ContentType.Text.Plain, HttpStatusCode.NotFound)
                        }
                    }
                } else {
                    val user = subscriptionService.listUsers().firstOrNull { it.subscriptionToken == token }
                    if (user == null) {
                        call.respondText("Not Found", ContentType.Text.Plain, HttpStatusCode.NotFound)
                        return@get
                    }

                    val accept = call.request.headers["Accept"] ?: ""
                    if (accept.contains("text/html")) {
                        val devices = subscriptionService.getUserDevices(user.id)
                        val primaryLink = subscriptionService.getUserWithLink(user.id)?.second
                            ?: subscriptionService.buildWhiteLink(user.name, "")
                        val html = SubscriptionHtmlBuilder.build(user, devices, primaryLink)
                        call.respondText(html, ContentType.Text.Html)
                    } else {
                        val primaryLink = subscriptionService.getUserWithLink(user.id)?.second ?: ""
                        val limit = user.quotaBytes ?: 0L
                        call.response.header("Subscription-Userinfo", "upload=0; download=${user.usedBytes}; total=$limit; expire=${user.expiresAtMs / 1000}")
                        call.respondText(primaryLink, ContentType.Text.Plain)
                    }
                }
            }

            post("/api/rpc") {
                val remoteHost = call.request.local.remoteHost
                val isLocalhost = remoteHost == "127.0.0.1" || remoteHost == "0:0:0:0:0:0:0:1" || remoteHost == "::1" || remoteHost == "localhost"
                val authHeader = call.request.headers["X-Admin-Secret"]
                val isAuthorized = isLocalhost || (adminSecret.isNotBlank() && authHeader == adminSecret)

                if (!isAuthorized) {
                    call.respondText("Not Found", ContentType.Text.Plain, HttpStatusCode.NotFound)
                    return@post
                }

                val bodyText = call.receiveText()
                val request = runCatching {
                    Json.decodeFromString<AdminRpcRequest>(bodyText)
                }.getOrElse { e ->
                    val err = AdminRpcResponse.Error("Malformed JSON request: ${e.message}")
                    call.respondText(Json.encodeToString<AdminRpcResponse>(err), ContentType.Application.Json, HttpStatusCode.BadRequest)
                    return@post
                }

                val response: AdminRpcResponse = try {
                    when (request) {
                        is AdminRpcRequest.CreateUser -> {
                            val quotaBytes = request.quotaGb?.let { if (it > 0) it.toLong() * 1024L * 1024L * 1024L else null }
                            val (user, link) = subscriptionService.createUser(request.name, request.days, quotaBytes)
                            AdminRpcResponse.UserCreated(user, link, user.subscriptionUrl)
                        }
                        is AdminRpcRequest.ListUsers -> {
                            val users = subscriptionService.listUsers()
                            AdminRpcResponse.UserList(users)
                        }
                        is AdminRpcRequest.FreezeUser -> {
                            val status = subscriptionService.freezeUser(request.userId)
                            AdminRpcResponse.StatusChanged(request.userId, status)
                        }
                        is AdminRpcRequest.UnfreezeUser -> {
                            val status = subscriptionService.unfreezeUser(request.userId)
                            AdminRpcResponse.StatusChanged(request.userId, status)
                        }
                        is AdminRpcRequest.SetQuota -> {
                            val quotaBytes = request.quotaGb?.let { if (it > 0) it.toLong() * 1024L * 1024L * 1024L else null }
                            val updated = subscriptionService.setQuota(request.userId, quotaBytes)
                            if (updated != null) {
                                AdminRpcResponse.QuotaSet(request.userId, updated.quotaBytes)
                            } else {
                                AdminRpcResponse.Error("User #${request.userId} not found")
                            }
                        }
                        is AdminRpcRequest.DeleteUser -> {
                            subscriptionService.deleteUser(request.userId)
                            AdminRpcResponse.Deleted(request.userId)
                        }
                        is AdminRpcRequest.GetServerInfo -> {
                            val users = subscriptionService.listUsers()
                            val active = users.count { it.status == UserStatus.ACTIVE }
                            val coreAlive = coreClient.getStats() != null
                            val metrics = SystemMetricsHelper.getMetrics()
                            AdminRpcResponse.ServerInfo(
                                totalUsers = users.size,
                                activeUsers = active,
                                serverHost = publicHost,
                                coreConnected = coreAlive,
                                cpuUsagePercent = metrics.cpuUsagePercent,
                                ramUsedBytes = metrics.ramUsedBytes,
                                ramTotalBytes = metrics.ramTotalBytes,
                                diskUsedBytes = metrics.diskUsedBytes,
                                diskTotalBytes = metrics.diskTotalBytes,
                                uptimeSeconds = metrics.uptimeSeconds
                            )
                        }
                        is AdminRpcRequest.GetOnlineSessions -> {
                            val online = subscriptionService.getOnlineSessions()
                            AdminRpcResponse.OnlineSessions(online)
                        }
                        is AdminRpcRequest.CreateBackup -> {
                            val backupsDir = if (!request.destinationDir.isNullOrBlank()) {
                                File(request.destinationDir)
                            } else {
                                File(File(DatabaseFactory.currentDbPath).parentFile ?: File("."), "backups")
                            }
                            backupsDir.mkdirs()
                            val timestamp = java.time.LocalDateTime.now().format(java.time.format.DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss"))
                            val backupFile = File(backupsDir, "white_proxy_$timestamp.db")
                            val success = DatabaseFactory.createBackup(backupFile)
                            if (success) {
                                AdminRpcResponse.BackupCreated(backupFile.absolutePath, backupFile.length())
                            } else {
                                AdminRpcResponse.Error("Failed to create SQLite backup snapshot via VACUUM INTO")
                            }
                        }
                    }
                } catch (e: Exception) {
                    logger.error("Error processing RPC request: {}", e.message, e)
                    AdminRpcResponse.Error("Internal error: ${e.message}")
                }

                call.respondText(Json.encodeToString<AdminRpcResponse>(response), ContentType.Application.Json)
            }
        }
    }.start(wait = true)
}

/** Parses comma-separated ports and inclusive `start-end` ranges from env config. */
private fun parsePortExpression(expr: String): List<Int> {
    return expr.split(",")
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .flatMap { item ->
            if (item.contains("-")) {
                val parts = item.split("-").map { it.trim() }
                val start = parts.getOrNull(0)?.toIntOrNull()
                val end = parts.getOrNull(1)?.toIntOrNull()
                if (start != null && end != null && start in 1..65535 && end in 1..65535 && start <= end) {
                    (start..end).toList()
                } else {
                    emptyList()
                }
            } else {
                val port = item.toIntOrNull()
                if (port != null && port in 1..65535) listOf(port) else emptyList()
            }
        }
        .distinct()
}
