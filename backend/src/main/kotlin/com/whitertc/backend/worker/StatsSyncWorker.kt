package com.whitertc.backend.worker

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import com.whitertc.backend.client.CoreClient
import com.whitertc.backend.service.SubscriptionService
import com.whitertc.backend.telegram.TelegramBotService
import org.slf4j.LoggerFactory

class StatsSyncWorker(
    private val coreClient: CoreClient,
    private val subscriptionService: SubscriptionService,
    private val telegramBotService: TelegramBotService? = null,
    private val intervalMs: Long = 30_000L
) {
    private val logger = LoggerFactory.getLogger("StatsSyncWorker")
    private var job: Job? = null

    fun start(scope: CoroutineScope = CoroutineScope(Dispatchers.Default)) {
        if (job != null) return
        job = scope.launch {
            logger.info("StatsSyncWorker started (polling every {} ms)", intervalMs)

            // 1. Initial reconciliation: push all active unexpired keys from DB into Core RAM and sync server ports
            try {
                subscriptionService.refreshServerInfoFromCore()
                subscriptionService.reconcileActiveKeysWithCore()
            } catch (e: Exception) {
                logger.warn("Initial reconciliation with core failed: {}", e.message)
            }

            while (isActive) {
                try {
                    delay(intervalMs)

                    subscriptionService.refreshServerInfoFromCore()
                    subscriptionService.reconcileActiveKeysWithCore()

                    // 2. Always check and revoke expired subscriptions
                    val revokedIps = subscriptionService.checkAndRevokeExpirations()
                    if (revokedIps.isNotEmpty()) {
                        logger.info("Worker revoked {} expired subscription(s): {}", revokedIps.size, revokedIps)
                        telegramBotService?.notifyAdmin("⚠️ *Внимание:* Истекли подписки для IP: `${revokedIps.joinToString(", ")}`. Доступ отозван из ядра.")
                    }

                    // 3. Update traffic counters from core and enforce quotas
                    val stats = coreClient.getStats()
                    if (stats != null) {
                        val quotaExceeded = subscriptionService.updateTrafficStats(stats.peers)
                        for (user in quotaExceeded) {
                            telegramBotService?.notifyAdmin("❄️ *Лимит трафика исчерпан:* Клиент *${user.name}* (`${user.tunnelIp}`) израсходовал лимит. Доступ автоматически заморожен.")
                        }
                    }
                } catch (e: Exception) {
                    logger.warn("Error during worker synchronization cycle: {}", e.message)
                }
            }
        }
    }

    fun stop() {
        job?.cancel()
        job = null
        logger.info("StatsSyncWorker stopped")
    }
}
