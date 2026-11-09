package com.whitertc.backend.cli

import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.contentType
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import com.whitertc.backend.rpc.AdminRpcRequest
import com.whitertc.backend.rpc.AdminRpcResponse
import com.whitertc.backend.rpc.UserDto
import com.whitertc.backend.rpc.UserStatus

class WhiteAdminClient(
    private val rpcUrl: String = System.getenv("WHITE_ADMIN_URL") ?: "http://127.0.0.1:8080/api/rpc",
    private val httpClient: HttpClient = HttpClient(CIO)
) {
    suspend fun call(request: AdminRpcRequest): AdminRpcResponse {
        val jsonPayload = Json.encodeToString<AdminRpcRequest>(request)
        val response = httpClient.post(rpcUrl) {
            contentType(ContentType.Application.Json)
            setBody(jsonPayload)
        }
        val responseBody = response.bodyAsText()
        return Json.decodeFromString<AdminRpcResponse>(responseBody)
    }

    fun close() {
        httpClient.close()
    }
}

object WhiteAdminCli {

    private val json = Json { ignoreUnknownKeys = true }

    @JvmStatic
    fun main(args: Array<String>) = runBlocking {
        val client = WhiteAdminClient()

        try {
            if (args.isEmpty()) {
                printHelp()
                return@runBlocking
            }

            when (args[0].lowercase()) {
                "add", "create" -> {
                    if (args.size < 2) {
                        println("Ошибка: укажите имя пользователя. Пример: add Alice 30 [квотаГБ]")
                        return@runBlocking
                    }
                    val name = args[1]
                    val days = args.getOrNull(2)?.toIntOrNull() ?: 30
                    val quotaGb = args.getOrNull(3)?.toIntOrNull()
                    val quotaMsg = if (quotaGb != null && quotaGb > 0) ", квота: $quotaGb GB" else ""
                    println("Создание пользователя '$name' на $days дн$quotaMsg...")
                    when (val resp = client.call(AdminRpcRequest.CreateUser(name, days, quotaGb))) {
                        is AdminRpcResponse.UserCreated -> {
                            printUserCreated(resp.user, resp.whiteLink)
                        }
                        is AdminRpcResponse.Error -> {
                            println("Ошибка сервера: ${resp.message}")
                        }
                        else -> println("Неожиданный ответ: $resp")
                    }
                }

                "list", "ls" -> {
                    when (val resp = client.call(AdminRpcRequest.ListUsers)) {
                        is AdminRpcResponse.UserList -> {
                            printUsersTable(resp.users)
                        }
                        is AdminRpcResponse.Error -> {
                            println("Ошибка сервера: ${resp.message}")
                        }
                        else -> println("Неожиданный ответ: $resp")
                    }
                }

                "freeze" -> {
                    val id = args.getOrNull(1)?.toLongOrNull()
                    if (id == null) {
                        println("Ошибка: укажите ID пользователя. Пример: freeze 1")
                        return@runBlocking
                    }
                    when (val resp = client.call(AdminRpcRequest.FreezeUser(id))) {
                        is AdminRpcResponse.StatusChanged -> {
                            println("Пользователь #$id успешно заморожен. Ключ отозван из ядра.")
                        }
                        is AdminRpcResponse.Error -> println("Ошибка: ${resp.message}")
                        else -> println("Неожиданный ответ: $resp")
                    }
                }

                "unfreeze" -> {
                    val id = args.getOrNull(1)?.toLongOrNull()
                    if (id == null) {
                        println("Ошибка: укажите ID пользователя. Пример: unfreeze 1")
                        return@runBlocking
                    }
                    when (val resp = client.call(AdminRpcRequest.UnfreezeUser(id))) {
                        is AdminRpcResponse.StatusChanged -> {
                            println("Пользователь #$id успешно разморожен. Ключ загружен в ядро.")
                        }
                        is AdminRpcResponse.Error -> println("Ошибка: ${resp.message}")
                        else -> println("Неожиданный ответ: $resp")
                    }
                }

                "delete", "del", "rm" -> {
                    val id = args.getOrNull(1)?.toLongOrNull()
                    if (id == null) {
                        println("Ошибка: укажите ID пользователя. Пример: delete 1")
                        return@runBlocking
                    }
                    when (val resp = client.call(AdminRpcRequest.DeleteUser(id))) {
                        is AdminRpcResponse.Deleted -> {
                            println("Пользователь #$id безвозвратно удален.")
                        }
                        is AdminRpcResponse.Error -> println("Ошибка: ${resp.message}")
                        else -> println("Неожиданный ответ: $resp")
                    }
                }

                "info", "status" -> {
                    when (val resp = client.call(AdminRpcRequest.GetServerInfo)) {
                        is AdminRpcResponse.ServerInfo -> {
                            val ramPct = if (resp.ramTotalBytes > 0) {
                                (resp.ramUsedBytes.toDouble() / resp.ramTotalBytes.toDouble() * 1000).toLong() / 10.0
                            } else 0.0
                            val diskPct = if (resp.diskTotalBytes > 0) {
                                (resp.diskUsedBytes.toDouble() / resp.diskTotalBytes.toDouble() * 1000).toLong() / 10.0
                            } else 0.0
                            val uptimeStr = formatUptime(resp.uptimeSeconds)

                            println("=== WHITE PROXY CONTROL PLANE ===")
                            println("Хост ноды:           ${resp.serverHost}")
                            println("Всего клиентов:      ${resp.totalUsers}")
                            println("Активных подписок:   ${resp.activeUsers}")
                            println("Связь с ядром Core:  ${if (resp.coreConnected) "ПОДКЛЮЧЕНО (OK)" else "НЕДОСТУПНО"}")
                            println("---------------------------------")
                            println("ЦПУ (CPU):           ${resp.cpuUsagePercent}%")
                            println("Память (RAM):        ${formatBytes(resp.ramUsedBytes)} / ${formatBytes(resp.ramTotalBytes)} ($ramPct%)")
                            println("Диск (SSD):          ${formatBytes(resp.diskUsedBytes)} / ${formatBytes(resp.diskTotalBytes)} ($diskPct%)")
                            println("Аптайм (Uptime):     $uptimeStr")
                        }
                        is AdminRpcResponse.Error -> println("Ошибка: ${resp.message}")
                        else -> println("Неожиданный ответ: $resp")
                    }
                }

                "backup" -> {
                    val customDir = args.getOrNull(1)
                    println("Создание моментального снимка базы данных (VACUUM INTO)...")
                    when (val resp = client.call(AdminRpcRequest.CreateBackup(customDir))) {
                        is AdminRpcResponse.BackupCreated -> {
                            println("================================================================================")
                            println(" РЕЗЕРВНАЯ КОПИЯ УСПЕШНО СОЗДАНА")
                            println("================================================================================")
                            println(" Файл:   ${resp.filePath}")
                            println(" Размер: ${formatBytes(resp.sizeBytes)}")
                            println("================================================================================")
                        }
                        is AdminRpcResponse.Error -> {
                            println("Ошибка создания бэкапа: ${resp.message}")
                        }
                        else -> println("Неожиданный ответ: $resp")
                    }
                }

                "online", "live" -> {
                    when (val resp = client.call(AdminRpcRequest.GetOnlineSessions)) {
                        is AdminRpcResponse.OnlineSessions -> {
                            printOnlineSessionsTable(resp.sessions)
                        }
                        is AdminRpcResponse.Error -> println("Ошибка: ${resp.message}")
                        else -> println("Неожиданный ответ: $resp")
                    }
                }

                "quota", "limit" -> {
                    val id = args.getOrNull(1)?.toLongOrNull()
                    if (id == null) {
                        println("Ошибка: укажите ID пользователя. Пример: quota 1 50")
                        return@runBlocking
                    }
                    val gb = args.getOrNull(2)?.toIntOrNull()
                    println("Установка лимита трафика для клиента #$id: ${if (gb != null && gb > 0) "$gb GB" else "Безлимит"}...")
                    when (val resp = client.call(AdminRpcRequest.SetQuota(id, if (gb != null && gb > 0) gb else null))) {
                        is AdminRpcResponse.QuotaSet -> {
                            val qStr = if (resp.quotaBytes != null) formatBytes(resp.quotaBytes) else "Безлимит"
                            println("Квота для клиента #${resp.userId} успешно обновлена: $qStr")
                        }
                        is AdminRpcResponse.Error -> println("Ошибка: ${resp.message}")
                        else -> println("Неожиданный ответ: $resp")
                    }
                }

                else -> {
                    println("Неизвестная команда: ${args[0]}")
                    printHelp()
                }
            }
        } finally {
            client.close()
        }
    }

    private fun printHelp() {
        println(
            """
            === WHITE PROXY ADMIN CLI ===
            Использование:
              add <имя> [дни=30] [ГБ] Создать нового клиента и сгенерировать white:// ссылку
              list                   Список всех клиентов и их статусов
              online                 Список активных клиентов в сети (live-сессии)
              quota <id> [ГБ=0]      Установить квоту трафика (0 = безлимит)
              freeze <id>            Заморозить клиента (отозвать сессию из ядра)
              unfreeze <id>          Разморозить клиента (восстановить сессию)
              delete <id>            Удалить клиента из базы
              info                   Статус ноды и проверка связи с Core Dataplane
              backup [каталог]       Создать моментальный снимок базы данных (VACUUM INTO)
            """.trimIndent()
        )
    }

    private fun printUserCreated(user: UserDto, whiteLink: String) {
        val expDate = formatTimestamp(user.expiresAtMs)
        println("================================================================================")
        println(" КЛИЕНТ УСПЕШНО СОЗДАН")
        println("================================================================================")
        println(" ID:           #${user.id}")
        println(" Имя:          ${user.name}")
        println(" Tunnel IP:    ${user.tunnelIp}")
        println(" Статус:       ${user.status}")
        println(" Истекает:     $expDate")
        if (!user.subscriptionUrl.isNullOrBlank()) {
            println(" Подписка:     ${user.subscriptionUrl}")
        }
        println("--------------------------------------------------------------------------------")
        println(" ССЫЛКА ДЛЯ ПОДКЛЮЧЕНИЯ (скопируйте в приложение WhiteRTC):")
        println(whiteLink)
        println("================================================================================")
    }

    private fun printUsersTable(users: List<UserDto>) {
        if (users.isEmpty()) {
            println("Список клиентов пуст. Создайте первого клиента командой: add <имя>")
            return
        }

        println(
            String.format(
                "%-5s | %-16s | %-15s | %-8s | %-10s | %-18s | %-16s",
                "ID", "ИМЯ", "TUNNEL IP", "ДЕВАЙСЫ", "СТАТУС", "ТРАФИК/ЛИМИТ", "ИСТЕКАЕТ"
            )
        )
        println("-".repeat(100))

        for (u in users) {
            val statusStr = when (u.status) {
                UserStatus.ACTIVE -> "[ACTIVE]"
                UserStatus.FROZEN -> "[FROZEN]"
                UserStatus.EXPIRED -> "[EXPIRED]"
            }
            val qStr = if (u.quotaBytes != null) "/${formatBytes(u.quotaBytes)}" else ""
            val trafficStr = "${formatBytes(u.usedBytes)}$qStr"
            val expStr = formatTimestamp(u.expiresAtMs)

            println(
                String.format(
                    "%-5d | %-16s | %-15s | %-8d | %-10s | %-18s | %-16s",
                    u.id, u.name.take(16), u.tunnelIp, u.devicesCount, statusStr, trafficStr, expStr
                )
            )
        }
        println("-".repeat(100))
        println("Всего клиентов: ${users.size} (активных: ${users.count { it.status == UserStatus.ACTIVE }})")
    }

    private fun printOnlineSessionsTable(sessions: List<com.whitertc.backend.rpc.OnlineSessionDto>) {
        if (sessions.isEmpty()) {
            println("Активных клиентов в сети нет.")
            return
        }

        println("=== КЛИЕНТЫ В СЕТИ (${sessions.size}) ===")
        println(
            String.format(
                "%-14s | %-12s | %-22s | %-14s | %-12s | %-18s",
                "ИМЯ", "TUNNEL IP", "REAL ENDPOINT", "РЕЖИМ", "АКТИВНОСТЬ", "ТРАФИК СЕССИИ"
            )
        )
        println("-".repeat(102))

        for (s in sessions) {
            val modeStr = if (s.isWebRtcMimic) "WebRTC (${s.activeChannelsCount}ch)" else "Datagram"
            val agoStr = if (s.lastSeenAgoSeconds <= 5) "только что" else "${s.lastSeenAgoSeconds}s назад"
            val trafficStr = "↓${formatBytes(s.bytesIn)} ↑${formatBytes(s.bytesOut)}"

            println(
                String.format(
                    "%-14s | %-12s | %-22s | %-14s | %-12s | %-18s",
                    s.userName.take(14), s.tunnelIp, s.realAddress.take(22), modeStr, agoStr, trafficStr
                )
            )
        }
        println("-".repeat(102))
    }

    private fun formatBytes(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024) return "${(kb * 10).toLong() / 10.0} KB"
        val mb = kb / 1024.0
        if (mb < 1024) return "${(mb * 10).toLong() / 10.0} MB"
        val gb = mb / 1024.0
        return "${(gb * 100).toLong() / 100.0} GB"
    }

    private val dateFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")
        .withZone(ZoneId.systemDefault())

    private fun formatTimestamp(timestampMs: Long): String {
        return dateFormatter.format(Instant.ofEpochMilli(timestampMs))
    }

    private fun formatUptime(seconds: Long): String {
        val days = seconds / 86400
        val hours = (seconds % 86400) / 3600
        val minutes = (seconds % 3600) / 60
        return when {
            days > 0 -> "${days}d ${hours}h ${minutes}m"
            hours > 0 -> "${hours}h ${minutes}m"
            else -> "${minutes}m"
        }
    }
}

fun main(args: Array<String>) = WhiteAdminCli.main(args)
