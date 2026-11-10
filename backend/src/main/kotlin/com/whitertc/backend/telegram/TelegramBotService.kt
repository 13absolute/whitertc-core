package com.whitertc.backend.telegram

import com.github.kotlintelegrambot.Bot
import com.github.kotlintelegrambot.bot
import com.github.kotlintelegrambot.dispatch
import com.github.kotlintelegrambot.dispatcher.callbackQuery
import com.github.kotlintelegrambot.dispatcher.command
import com.github.kotlintelegrambot.dispatcher.text
import com.github.kotlintelegrambot.entities.ChatId
import com.github.kotlintelegrambot.entities.InlineKeyboardMarkup
import com.github.kotlintelegrambot.entities.ParseMode
import com.github.kotlintelegrambot.entities.ReplyMarkup
import com.github.kotlintelegrambot.entities.TelegramFile
import com.github.kotlintelegrambot.entities.keyboard.InlineKeyboardButton
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import com.whitertc.backend.db.DatabaseFactory
import com.whitertc.backend.qr.QrCodeGenerator
import com.whitertc.backend.rpc.UserDto
import com.whitertc.backend.rpc.UserStatus
import com.whitertc.backend.service.SubscriptionService
import com.whitertc.backend.system.SystemMetricsHelper
import org.slf4j.LoggerFactory

class TelegramBotService(
    private val subscriptionService: SubscriptionService,
    private val botToken: String = System.getenv("TELEGRAM_BOT_TOKEN")?.trim().orEmpty(),
    private val adminChatId: Long? = System.getenv("TELEGRAM_ADMIN_ID")?.trim()?.toLongOrNull()
) {
    companion object {
        private const val DIVIDER = "━━━━━━━━━━━━━━━━━━━━━"
        private const val SUB_DIVIDER = "─────────────────────"
    }

    private val logger = LoggerFactory.getLogger("TelegramBotService")
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile
    private var botInstance: Bot? = null

    private sealed interface AdminState {
        data object Idle : AdminState
        data object AwaitingClientName : AdminState
    }

    private val adminStates = ConcurrentHashMap<Long, AdminState>()

    fun start() {
        if (botToken.isBlank()) {
            logger.info("[TELEGRAM] TELEGRAM_BOT_TOKEN not configured. Telegram bot service disabled.")
            return
        }
        if (adminChatId == null) {
            logger.warn("[TELEGRAM] TELEGRAM_ADMIN_ID not configured. Telegram bot service disabled for security.")
            return
        }

        try {
            val bot = bot {
                token = botToken

                dispatch {
                    command("start") {
                        val senderId = message.chat.id
                        if (!isAuthorized(senderId)) return@command
                        adminStates[senderId] = AdminState.Idle

                        scope.launch {
                            val text = buildDashboardText()
                            val keyboard = buildDashboardKeyboard()
                            botInstance?.sendMessage(
                                chatId = ChatId.fromId(senderId),
                                text = text,
                                parseMode = ParseMode.MARKDOWN,
                                replyMarkup = keyboard
                            )
                        }
                    }

                    command("menu") {
                        val senderId = message.chat.id
                        if (!isAuthorized(senderId)) return@command
                        adminStates[senderId] = AdminState.Idle

                        scope.launch {
                            val text = buildDashboardText()
                            val keyboard = buildDashboardKeyboard()
                            botInstance?.sendMessage(
                                chatId = ChatId.fromId(senderId),
                                text = text,
                                parseMode = ParseMode.MARKDOWN,
                                replyMarkup = keyboard
                            )
                        }
                    }

                    command("users") {
                        val senderId = message.chat.id
                        if (!isAuthorized(senderId)) return@command
                        adminStates[senderId] = AdminState.Idle

                        scope.launch {
                            sendUsersList(senderId)
                        }
                    }

                    command("add") {
                        val senderId = message.chat.id
                        if (!isAuthorized(senderId)) return@command
                        adminStates[senderId] = AdminState.Idle

                        val parts = args
                        if (parts.isNotEmpty()) {
                            val name = parts[0].trim()
                            val days = parts.getOrNull(1)?.toIntOrNull() ?: 30
                            scope.launch {
                                handleCreateUser(senderId, name, days)
                            }
                        } else {
                            adminStates[senderId] = AdminState.AwaitingClientName
                            val addText = buildString {
                                appendLine("👤 *Создание нового клиента*")
                                appendLine(DIVIDER)
                                appendLine("Введите имя клиента в ответном сообщении:")
                                append("_(от 2 до 32 символов: латиница, цифры, дефис, подчеркивание)_")
                            }
                            sendMessageSafe(
                                chatId = senderId,
                                text = addText,
                                parseMode = ParseMode.MARKDOWN,
                                replyMarkup = InlineKeyboardMarkup.createSingleRowKeyboard(
                                    InlineKeyboardButton.CallbackData("❌ Отмена", "cancel")
                                )
                            )
                        }
                    }

                    command("backup") {
                        val senderId = message.chat.id
                        if (!isAuthorized(senderId)) return@command
                        adminStates[senderId] = AdminState.Idle

                        scope.launch {
                            handleDownloadBackup(senderId)
                        }
                    }

                    command("online") {
                        val senderId = message.chat.id
                        if (!isAuthorized(senderId)) return@command
                        adminStates[senderId] = AdminState.Idle

                        scope.launch {
                            sendOnlineSessionsCard(senderId)
                        }
                    }

                    text {
                        val senderId = message.chat.id
                        if (!isAuthorized(senderId)) return@text
                        val text = message.text?.trim().orEmpty()
                        if (text.startsWith("/")) return@text

                        when (adminStates[senderId]) {
                            is AdminState.AwaitingClientName -> {
                                if (!text.matches(Regex("^[a-zA-Z0-9_-]{2,32}$"))) {
                                    val errText = buildString {
                                        appendLine("⚠️ *Недопустимое имя клиента*")
                                        appendLine(DIVIDER)
                                        appendLine("Имя должно содержать от 2 до 32 символов (латиница, цифры, дефис, подчеркивание).")
                                        append("Попробуйте снова или нажмите кнопку отмены:")
                                    }
                                    sendMessageSafe(
                                        chatId = senderId,
                                        text = errText,
                                        parseMode = ParseMode.MARKDOWN,
                                        replyMarkup = InlineKeyboardMarkup.createSingleRowKeyboard(
                                            InlineKeyboardButton.CallbackData("❌ Отмена", "cancel")
                                        )
                                    )
                                    return@text
                                }

                                adminStates[senderId] = AdminState.Idle
                                val durationKeyboard = InlineKeyboardMarkup.create(
                                    listOf(
                                        InlineKeyboardButton.CallbackData("7 дней", "create_submit:$text:7"),
                                        InlineKeyboardButton.CallbackData("30 дней", "create_submit:$text:30"),
                                        InlineKeyboardButton.CallbackData("90 дней", "create_submit:$text:90")
                                    ),
                                    listOf(
                                        InlineKeyboardButton.CallbackData("180 дней", "create_submit:$text:180"),
                                        InlineKeyboardButton.CallbackData("365 дней", "create_submit:$text:365")
                                    ),
                                    listOf(
                                        InlineKeyboardButton.CallbackData("❌ Отмена", "cancel")
                                    )
                                )

                                val durText = buildString {
                                    appendLine("⏳ *Срок действия подписки: ${escapeMarkdown(text)}*")
                                    appendLine(DIVIDER)
                                    append("Выберите период действия аккаунта:")
                                }
                                sendMessageSafe(
                                    chatId = senderId,
                                    text = durText,
                                    parseMode = ParseMode.MARKDOWN,
                                    replyMarkup = durationKeyboard
                                )
                            }
                            else -> {
                                // Default response with dashboard keyboard
                                scope.launch {
                                    val dbText = buildDashboardText()
                                    val keyboard = buildDashboardKeyboard()
                                    botInstance?.sendMessage(
                                        chatId = ChatId.fromId(senderId),
                                        text = dbText,
                                        parseMode = ParseMode.MARKDOWN,
                                        replyMarkup = keyboard
                                    )
                                }
                            }
                        }
                    }

                    callbackQuery {
                        val senderId = callbackQuery.from.id
                        if (!isAuthorized(senderId)) return@callbackQuery

                        val data = callbackQuery.data
                        val messageId = callbackQuery.message?.messageId
                        val callbackId = callbackQuery.id

                        botInstance?.answerCallbackQuery(callbackQueryId = callbackId)

                        scope.launch {
                            handleCallback(senderId, messageId, data)
                        }
                    }
                }
            }

            botInstance = bot
            bot.startPolling()
            logger.info("[TELEGRAM] Bot started polling successfully for admin chatId={}", adminChatId)
        } catch (e: Exception) {
            logger.error("[TELEGRAM] Failed to start Telegram bot: {}", e.message, e)
        }
    }

    fun stop() {
        try {
            botInstance?.stopPolling()
            botInstance = null
            scope.cancel()
            logger.info("[TELEGRAM] Bot stopped.")
        } catch (e: Exception) {
            logger.error("[TELEGRAM] Error stopping bot: {}", e.message)
        }
    }

    fun notifyAdmin(message: String, markup: InlineKeyboardMarkup? = null) {
        val admin = adminChatId ?: return
        try {
            sendMessageSafe(
                chatId = admin,
                text = message,
                replyMarkup = markup,
                parseMode = ParseMode.MARKDOWN
            )
        } catch (e: Exception) {
            logger.error("[TELEGRAM] Failed to notify admin: {}", e.message)
        }
    }

    private fun isAuthorized(chatId: Long): Boolean {
        return adminChatId != null && chatId == adminChatId
    }

    private suspend fun handleCallback(chatId: Long, messageId: Long?, data: String) {
        when {
            data == "menu" || data == "refresh_dashboard" -> {
                val text = buildDashboardText()
                val keyboard = buildDashboardKeyboard()
                sendOrEditMessage(chatId, messageId, text, keyboard)
            }

            data == "create_client" -> {
                adminStates[chatId] = AdminState.AwaitingClientName
                val createText = buildString {
                    appendLine("👤 *Создание нового клиента*")
                    appendLine(DIVIDER)
                    appendLine("Введите имя клиента в ответном сообщении:")
                    append("_(от 2 до 32 символов: латиница, цифры, дефис, подчеркивание)_")
                }
                sendOrEditMessage(
                    chatId = chatId,
                    messageId = messageId,
                    text = createText,
                    replyMarkup = InlineKeyboardMarkup.createSingleRowKeyboard(
                        InlineKeyboardButton.CallbackData("❌ Отмена", "cancel")
                    )
                )
            }

            data.startsWith("create_submit:") -> {
                val parts = data.removePrefix("create_submit:").split(":")
                val name = parts.getOrNull(0)?.trim().orEmpty()
                val days = parts.getOrNull(1)?.toIntOrNull() ?: 30
                if (name.isNotBlank()) {
                    handleCreateUser(chatId, name, days, previousMessageId = messageId)
                }
            }

            data == "list_users" -> {
                sendUsersList(chatId, messageId)
            }

            data.startsWith("user_view:") -> {
                val userId = data.removePrefix("user_view:").toLongOrNull() ?: return
                sendUserCard(chatId, messageId, userId)
            }

            data.startsWith("freeze:") -> {
                val userId = data.removePrefix("freeze:").toLongOrNull() ?: return
                subscriptionService.freezeUser(userId)
                sendUserCard(chatId, messageId, userId)
            }

            data.startsWith("unfreeze:") -> {
                val userId = data.removePrefix("unfreeze:").toLongOrNull() ?: return
                subscriptionService.unfreezeUser(userId)
                sendUserCard(chatId, messageId, userId)
            }

            data.startsWith("prolong:") -> {
                val parts = data.removePrefix("prolong:").split(":")
                val userId = parts.getOrNull(0)?.toLongOrNull() ?: return
                val days = parts.getOrNull(1)?.toIntOrNull() ?: 30
                subscriptionService.prolongUser(userId, days)
                sendUserCard(chatId, messageId, userId)
            }

            data.startsWith("quota_menu:") -> {
                val userId = data.removePrefix("quota_menu:").toLongOrNull() ?: return
                val user = subscriptionService.listUsers().firstOrNull { it.id == userId }
                val userName = user?.name ?: "#$userId"
                val curQuota = if (user?.quotaBytes != null) formatBytes(user.quotaBytes) else "Безлимит"

                val quotaMarkup = InlineKeyboardMarkup.create(
                    listOf(
                        InlineKeyboardButton.CallbackData("♾ Безлимит", "set_quota:$userId:0"),
                        InlineKeyboardButton.CallbackData("📦 10 ГБ", "set_quota:$userId:10")
                    ),
                    listOf(
                        InlineKeyboardButton.CallbackData("📦 30 ГБ", "set_quota:$userId:30"),
                        InlineKeyboardButton.CallbackData("📦 50 ГБ", "set_quota:$userId:50"),
                        InlineKeyboardButton.CallbackData("📦 100 ГБ", "set_quota:$userId:100")
                    ),
                    listOf(
                        InlineKeyboardButton.CallbackData("🔙 Назад к клиенту", "user_view:$userId")
                    )
                )

                val quotaText = buildString {
                    appendLine("📊 *Квота трафика: ${escapeMarkdown(userName)}*")
                    appendLine(DIVIDER)
                    appendLine("Текущий лимит: *${curQuota}*")
                    appendLine()
                    append("Выберите новый объем лимита:")
                }
                sendOrEditMessage(
                    chatId = chatId,
                    messageId = messageId,
                    text = quotaText,
                    replyMarkup = quotaMarkup
                )
            }

            data.startsWith("set_quota:") -> {
                val parts = data.removePrefix("set_quota:").split(":")
                val userId = parts.getOrNull(0)?.toLongOrNull() ?: return
                val quotaGb = parts.getOrNull(1)?.toIntOrNull() ?: 0
                val quotaBytes = if (quotaGb > 0) quotaGb.toLong() * 1024L * 1024L * 1024L else null
                subscriptionService.setQuota(userId, quotaBytes)
                sendUserCard(chatId, messageId, userId)
            }

            data.startsWith("qr:") -> {
                val userId = data.removePrefix("qr:").toLongOrNull() ?: return
                val userWithLink = subscriptionService.getUserWithLink(userId)
                if (userWithLink != null) {
                    val (user, link) = userWithLink
                    sendQrAndLink(chatId, user, link, previousMessageId = messageId)
                }
            }

            data.startsWith("delete_confirm:") -> {
                val userId = data.removePrefix("delete_confirm:").toLongOrNull() ?: return
                val user = subscriptionService.listUsers().firstOrNull { it.id == userId }
                val userName = user?.name ?: "#$userId"

                val confirmMarkup = InlineKeyboardMarkup.create(
                    listOf(
                        InlineKeyboardButton.CallbackData("⚠️ Да, удалить безвозвратно", "delete:$userId")
                    ),
                    listOf(
                        InlineKeyboardButton.CallbackData("🔙 Отмена", "user_view:$userId")
                    )
                )
                val confirmText = buildString {
                    appendLine("⚠️ *Удаление клиента: ${escapeMarkdown(userName)}*")
                    appendLine(DIVIDER)
                    appendLine("Вы действительно хотите удалить данного клиента?")
                    append("Все активные подключения и конфигурации будут аннулированы.")
                }
                sendOrEditMessage(
                    chatId = chatId,
                    messageId = messageId,
                    text = confirmText,
                    replyMarkup = confirmMarkup
                )
            }

            data.startsWith("delete:") -> {
                val userId = data.removePrefix("delete:").toLongOrNull() ?: return
                subscriptionService.deleteUser(userId)
                sendUsersList(chatId, messageId)
            }

            data == "download_backup" -> {
                handleDownloadBackup(chatId)
            }

            data == "online_sessions" -> {
                sendOnlineSessionsCard(chatId, messageId)
            }

            data == "cancel" -> {
                adminStates[chatId] = AdminState.Idle
                val cancelText = buildString {
                    appendLine("↩️ _Действие отменено._")
                    appendLine()
                    append(buildDashboardText())
                }
                val keyboard = buildDashboardKeyboard()
                sendOrEditMessage(
                    chatId = chatId,
                    messageId = messageId,
                    text = cancelText,
                    replyMarkup = keyboard
                )
            }
        }
    }

    private suspend fun handleDownloadBackup(chatId: Long) {
        val sdf = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US)
        val timestamp = sdf.format(Date())
        val backupDir = File(System.getProperty("java.io.tmpdir", "/tmp"), "white_backups").apply { mkdirs() }
        val backupFile = File(backupDir, "white_proxy_${timestamp}.db")
        try {
            val success = DatabaseFactory.createBackup(backupFile)
            if (success && backupFile.exists() && backupFile.length() > 0) {
                val caption = buildString {
                    appendLine("💾 *Резервная копия базы данных*")
                    appendLine(DIVIDER)
                    appendLine("📅 Создана: *${SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())}*")
                    append("📦 Размер: *${formatBytes(backupFile.length())}*")
                }

                botInstance?.sendDocument(
                    chatId = ChatId.fromId(chatId),
                    document = TelegramFile.ByFile(backupFile),
                    caption = caption,
                    parseMode = ParseMode.MARKDOWN
                )
            } else {
                botInstance?.sendMessage(
                    chatId = ChatId.fromId(chatId),
                    text = "❌ Не удалось создать резервную копию базы данных."
                )
            }
        } catch (e: Exception) {
            logger.error("[TELEGRAM] Backup creation failed: {}", e.message, e)
            botInstance?.sendMessage(
                chatId = ChatId.fromId(chatId),
                text = "❌ Ошибка при создании бэкапа: ${e.message}"
            )
        } finally {
            try {
                if (backupFile.exists()) {
                    backupFile.delete()
                }
            } catch (_: Exception) {}
        }
    }

    private fun escapeMarkdown(text: String): String {
        return text.replace("_", "\\_")
            .replace("*", "\\*")
            .replace("`", "\\`")
            .replace("[", "\\[")
    }

    private fun sendMessageSafe(
        chatId: Long,
        text: String,
        replyMarkup: ReplyMarkup? = null,
        parseMode: ParseMode? = ParseMode.MARKDOWN
    ) {
        val result = botInstance?.sendMessage(
            chatId = ChatId.fromId(chatId),
            text = text,
            parseMode = parseMode,
            replyMarkup = replyMarkup
        )

        if (result?.isSuccess != true && parseMode != null) {
            logger.warn("[TELEGRAM] sendMessage with parseMode={} failed, fallback to plain text", parseMode)
            botInstance?.sendMessage(
                chatId = ChatId.fromId(chatId),
                text = text,
                parseMode = null,
                replyMarkup = replyMarkup
            )
        }
    }

    private suspend fun handleCreateUser(chatId: Long, name: String, days: Int, previousMessageId: Long? = null) {
        try {
            val (user, link) = subscriptionService.createUser(name, days)
            sendQrAndLink(chatId, user, link, previousMessageId)
        } catch (e: Exception) {
            logger.error("[TELEGRAM] Failed to create user {}: {}", name, e.message)
            sendMessageSafe(
                chatId = chatId,
                text = "❌ Ошибка при создании клиента: ${e.message}"
            )
        }
    }

    private fun sendOrEditMessage(
        chatId: Long,
        messageId: Long?,
        text: String,
        replyMarkup: ReplyMarkup? = null,
        parseMode: ParseMode? = ParseMode.MARKDOWN
    ) {
        if (messageId != null) {
            val (editResponse, _) = botInstance?.editMessageText(
                chatId = ChatId.fromId(chatId),
                messageId = messageId,
                text = text,
                parseMode = parseMode,
                replyMarkup = replyMarkup
            ) ?: Pair(null, null)

            if (editResponse?.isSuccessful == true) {
                return
            }
            // Если редактирование не удалось (например, предыдущее сообщение было фото),
            // удаляем его и отправляем свежее текстовое
            botInstance?.deleteMessage(ChatId.fromId(chatId), messageId)
        }
        sendMessageSafe(chatId, text, replyMarkup, parseMode)
    }

    private fun sendQrAndLink(chatId: Long, user: UserDto, link: String, previousMessageId: Long? = null) {
        if (previousMessageId != null) {
            botInstance?.deleteMessage(ChatId.fromId(chatId), previousMessageId)
        }

        val qrBytes = try {
            QrCodeGenerator.generatePng(link, 450)
        } catch (e: Exception) {
            logger.error("[TELEGRAM] QR generation error: {}", e.message)
            null
        }

        val subUrl = user.subscriptionUrl.orEmpty()
        val caption = buildString {
            appendLine("✅ *Клиент ${escapeMarkdown(user.name)} готов!*")
            appendLine(DIVIDER)
            appendLine("🆔 ID: `#${user.id}`")
            appendLine("🌐 IP туннеля: `${user.tunnelIp}`")
            appendLine("⏳ Истекает: *${formatTimestamp(user.expiresAtMs)}*")
            if (subUrl.isNotBlank()) {
                appendLine()
                appendLine("🔗 *Единая ссылка подписки (любые устройства):*")
                appendLine("`${subUrl}`")
            }
            appendLine()
            appendLine("📱 *Прямой ключ WhiteRTC (white://):*")
            append("`${link}`")
        }

        val keyboard = InlineKeyboardMarkup.create(
            listOf(
                InlineKeyboardButton.CallbackData("🔙 К клиенту", "user_view:${user.id}"),
                InlineKeyboardButton.CallbackData("❄️ Заморозить", "freeze:${user.id}")
            ),
            listOf(
                InlineKeyboardButton.CallbackData("👥 Все клиенты", "list_users"),
                InlineKeyboardButton.CallbackData("📊 В меню", "menu")
            )
        )

        if (qrBytes != null) {
            val (photoResponse, photoErr) = botInstance?.sendPhoto(
                chatId = ChatId.fromId(chatId),
                photo = TelegramFile.ByByteArray(qrBytes, "${user.name}_qr.png"),
                caption = caption,
                parseMode = ParseMode.MARKDOWN,
                replyMarkup = keyboard
            ) ?: Pair(null, null)

            if (photoResponse?.isSuccessful != true) {
                logger.warn("[TELEGRAM] sendPhoto failed: {}, fallback to text message", photoErr?.message ?: photoResponse?.code())
                sendMessageSafe(
                    chatId = chatId,
                    text = caption,
                    replyMarkup = keyboard,
                    parseMode = ParseMode.MARKDOWN
                )
            }
        } else {
            sendMessageSafe(
                chatId = chatId,
                text = caption,
                replyMarkup = keyboard,
                parseMode = ParseMode.MARKDOWN
            )
        }
    }

    private suspend fun sendUsersList(chatId: Long, messageId: Long? = null) {
        val users = subscriptionService.listUsers()
        if (users.isEmpty()) {
            val text = buildString {
                appendLine("👥 *Список клиентов пуст*")
                appendLine(DIVIDER)
                append("Нажмите кнопку ниже, чтобы создать первого клиента:")
            }
            val markup = InlineKeyboardMarkup.create(
                listOf(InlineKeyboardButton.CallbackData("➕ Создать клиента", "create_client")),
                listOf(InlineKeyboardButton.CallbackData("📊 Главное меню", "menu"))
            )
            sendOrEditMessage(chatId, messageId, text, markup)
            return
        }

        val text = buildString {
            appendLine("👥 *Клиенты WhiteRTC (${users.size})*")
            appendLine(DIVIDER)
            append("Выберите клиента для управления:")
        }
        val userButtons = users.map { u ->
            val icon = when (u.status) {
                UserStatus.ACTIVE -> "🟢"
                UserStatus.FROZEN -> "❄️"
                UserStatus.EXPIRED -> "🔴"
            }
            listOf(
                InlineKeyboardButton.CallbackData(
                    "$icon ${u.name} (${u.tunnelIp})",
                    "user_view:${u.id}"
                )
            )
        }

        val navButtons = listOf(
            listOf(InlineKeyboardButton.CallbackData("➕ Создать клиента", "create_client")),
            listOf(InlineKeyboardButton.CallbackData("📊 Главное меню", "menu"))
        )

        val fullMarkup = InlineKeyboardMarkup.create(userButtons + navButtons)
        sendOrEditMessage(chatId, messageId, text, fullMarkup)
    }

    private suspend fun sendUserCard(chatId: Long, messageId: Long?, userId: Long) {
        val user = subscriptionService.listUsers().firstOrNull { it.id == userId }
        if (user == null) {
            sendUsersList(chatId, messageId)
            return
        }

        val statusText = when (user.status) {
            UserStatus.ACTIVE -> "🟢 Активен"
            UserStatus.FROZEN -> "❄️ Заморожен"
            UserStatus.EXPIRED -> "🔴 Истек"
        }

        val quotaStr = if (user.quotaBytes != null) " / ${formatBytes(user.quotaBytes)}" else " (безлимит)"
        val subUrl = user.subscriptionUrl.orEmpty()
        val primaryLink = subscriptionService.getUserWithLink(user.id)?.second.orEmpty()

        val cardText = buildString {
            appendLine("👤 *Карточка клиента: ${escapeMarkdown(user.name)}*")
            appendLine(DIVIDER)
            appendLine("🆔 ID: `#${user.id}`")
            appendLine("🌐 IP туннеля: `${user.tunnelIp}`")
            appendLine("🚦 Статус: *${statusText}*")
            appendLine("📱 Устройств: *${user.devicesCount} / 5*")
            appendLine("📊 Трафик: *${formatBytes(user.usedBytes)}${quotaStr}*")
            appendLine("⏳ Истекает: *${formatTimestamp(user.expiresAtMs)}*")
            if (subUrl.isNotBlank()) {
                appendLine(DIVIDER)
                appendLine("🔗 *Ссылка на подписку:*")
                appendLine("`${subUrl}`")
            }
            if (primaryLink.isNotBlank()) {
                appendLine()
                appendLine("📱 *Прямой ключ WhiteRTC (white://):*")
                append("`${primaryLink}`")
            }
        }

        val toggleAction = if (user.status == UserStatus.ACTIVE) {
            InlineKeyboardButton.CallbackData("❄️ Заморозить", "freeze:${user.id}")
        } else {
            InlineKeyboardButton.CallbackData("☀️ Разморозить", "unfreeze:${user.id}")
        }

        val buttons = listOf(
            listOf(toggleAction, InlineKeyboardButton.CallbackData("⏳ +30 дней", "prolong:${user.id}:30")),
            listOf(
                InlineKeyboardButton.CallbackData("📊 Лимит ГБ", "quota_menu:${user.id}"),
                InlineKeyboardButton.CallbackData("📱 QR и ссылка", "qr:${user.id}")
            ),
            listOf(
                InlineKeyboardButton.CallbackData("🗑 Удалить", "delete_confirm:${user.id}"),
                InlineKeyboardButton.CallbackData("👥 К списку", "list_users")
            ),
            listOf(
                InlineKeyboardButton.CallbackData("📊 В главное меню", "menu")
            )
        )

        val markup = InlineKeyboardMarkup.create(buttons)
        sendOrEditMessage(chatId, messageId, cardText, markup)
    }

    private suspend fun buildDashboardText(): String {
        subscriptionService.refreshServerInfoFromCore()
        val users = subscriptionService.listUsers()
        val activeCount = users.count { it.status == UserStatus.ACTIVE }
        val totalBytes = users.sumOf { it.usedBytes }
        val host = subscriptionService.serverPublicHost
        val ports = subscriptionService.serverPorts.joinToString(", ")
        val metrics = SystemMetricsHelper.getMetrics()

        val ramPercent = if (metrics.ramTotalBytes > 0) {
            ((metrics.ramUsedBytes.toDouble() / metrics.ramTotalBytes.toDouble()) * 100).toInt()
        } else 0

        val diskPercent = if (metrics.diskTotalBytes > 0) {
            ((metrics.diskUsedBytes.toDouble() / metrics.diskTotalBytes.toDouble()) * 100).toInt()
        } else 0

        val uptimeStr = SystemMetricsHelper.formatUptime(metrics.uptimeSeconds)

        return buildString {
            appendLine("🛡 *WhiteRTC • Панель управления*")
            appendLine(DIVIDER)
            appendLine("🌐 Публичный хост: `${host}`")
            appendLine("🔌 Порты сервера: `${ports}`")
            appendLine("👥 Клиенты: *${users.size}* (активных: *${activeCount}*)")
            appendLine("📈 Общий трафик: *${formatBytes(totalBytes)}*")
            appendLine(DIVIDER)
            appendLine("🖥 Нагрузка CPU: *${metrics.cpuUsagePercent}%*")
            appendLine("🧠 Память RAM: *${formatBytes(metrics.ramUsedBytes)} / ${formatBytes(metrics.ramTotalBytes)}* (${ramPercent}%)")
            appendLine("💾 Диск SSD: *${formatBytes(metrics.diskUsedBytes)} / ${formatBytes(metrics.diskTotalBytes)}* (${diskPercent}%)")
            append("⏱ Время работы: *${uptimeStr}*")
        }
    }

    private fun buildDashboardKeyboard(): InlineKeyboardMarkup {
        return InlineKeyboardMarkup.create(
            listOf(
                InlineKeyboardButton.CallbackData("➕ Создать клиента", "create_client"),
                InlineKeyboardButton.CallbackData("👥 Список клиентов", "list_users")
            ),
            listOf(
                InlineKeyboardButton.CallbackData("🟢 Кто в сети", "online_sessions"),
                InlineKeyboardButton.CallbackData("🔄 Обновить статус", "refresh_dashboard")
            ),
            listOf(
                InlineKeyboardButton.CallbackData("💾 Бэкап базы", "download_backup")
            )
        )
    }

    private suspend fun sendOnlineSessionsCard(chatId: Long, messageId: Long? = null) {
        val online = subscriptionService.getOnlineSessions()
        val text = if (online.isEmpty()) {
            buildString {
                appendLine("🟢 *Монитор активных подключений*")
                appendLine(DIVIDER)
                append("В данный момент активных клиентов в сети нет.")
            }
        } else {
            buildString {
                appendLine("🟢 *Клиенты онлайн (${online.size})*")
                appendLine(DIVIDER)
                online.forEachIndexed { index, s ->
                    if (index > 0) {
                        appendLine()
                        appendLine(SUB_DIVIDER)
                    }
                    val mode = if (s.isWebRtcMimic) "WebRTC Mimic" else "TURN Datagram"
                    val ago = if (s.lastSeenAgoSeconds <= 5) "только что" else "${s.lastSeenAgoSeconds} сек. назад"
                    val channelsWord = formatChannels(s.activeChannelsCount)
                    appendLine("👤 *${escapeMarkdown(s.userName)}* (`#${s.userId}`)")
                    appendLine("🌐 IP туннеля: `${s.tunnelIp}`")
                    appendLine("🌍 Внешний IP: `${s.realAddress}`")
                    appendLine("⚡ Режим: *${mode}* (${s.activeChannelsCount} $channelsWord)")
                    appendLine("⏱ Активность: *${ago}*")
                    append("📊 Сессия: ↓ *${formatBytes(s.bytesIn)}* | ↑ *${formatBytes(s.bytesOut)}*")
                }
            }
        }

        val keyboard = InlineKeyboardMarkup.create(
            listOf(
                InlineKeyboardButton.CallbackData("🔄 Обновить список", "online_sessions"),
                InlineKeyboardButton.CallbackData("📊 Главное меню", "menu")
            )
        )
        sendOrEditMessage(chatId, messageId, text, keyboard)
    }

    private fun formatChannels(count: Int): String {
        val mod100 = count % 100
        val mod10 = count % 10
        return when {
            mod100 in 11..19 -> "каналов"
            mod10 == 1 -> "канал"
            mod10 in 2..4 -> "канала"
            else -> "каналов"
        }
    }


    private fun formatBytes(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024) return "${"%.1f".format(Locale.US, kb)} KB"
        val mb = kb / 1024.0
        if (mb < 1024) return "${"%.1f".format(Locale.US, mb)} MB"
        val gb = mb / 1024.0
        return "${"%.2f".format(Locale.US, gb)} GB"
    }

    private fun formatTimestamp(timestampMs: Long): String {
        return try {
            val sdf = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
            sdf.format(Date(timestampMs))
        } catch (_: Exception) {
            "-"
        }
    }
}
