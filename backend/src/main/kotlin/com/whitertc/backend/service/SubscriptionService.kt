package com.whitertc.backend.service

import java.net.URLEncoder
import java.security.SecureRandom
import java.util.UUID
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import com.whitertc.backend.client.CoreClient
import com.whitertc.backend.db.SubscriptionsTable
import com.whitertc.backend.db.UsersTable
import com.whitertc.backend.db.dbQuery
import com.whitertc.backend.rpc.OnlineSessionDto
import com.whitertc.backend.rpc.UserDeviceDto
import com.whitertc.backend.rpc.UserDto
import com.whitertc.backend.rpc.UserStatus
import com.whitertc.core.rpc.CorePeerStatsDto
import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.core.greater
import org.jetbrains.exposed.v1.core.innerJoin
import org.jetbrains.exposed.v1.core.lessEq
import org.jetbrains.exposed.v1.jdbc.deleteWhere
import org.jetbrains.exposed.v1.jdbc.insertAndGetId
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.update
import org.slf4j.LoggerFactory

sealed interface DeviceSubscriptionResult {
    data class Success(
        val user: UserDto,
        val whiteLink: String,
        val deviceId: String,
        val deviceName: String,
        val tunnelIp: String,
        val isNewDevice: Boolean
    ) : DeviceSubscriptionResult

    data class Error(val message: String) : DeviceSubscriptionResult
}

private sealed interface DeviceResolution {
    data class Expired(val message: String) : DeviceResolution
    data class QuotaExceeded(val message: String) : DeviceResolution
    data class Frozen(val message: String) : DeviceResolution
    data class LimitReached(val message: String) : DeviceResolution
    data class Ready(
        val userId: Long,
        val userName: String,
        val tunnelIp: String,
        val sharedSecretHex: String,
        val deviceName: String,
        val isNew: Boolean
    ) : DeviceResolution
    data class NeedsAllocation(
        val userId: Long,
        val userName: String,
        val expiresAtMs: Long,
        val quotaBytes: Long?
    ) : DeviceResolution
}

class SubscriptionService(
    private val coreClient: CoreClient,
    var serverPublicHost: String,
    var serverPorts: List<Int>,
    var serverPrimaryPort: Int = serverPorts.firstOrNull() ?: 3478,
    var backendPort: Int = 8085,
    var dnsDomain: String = "",
    var dnsResolversProvider: () -> List<String> = { emptyList() }
) {
    private val logger = LoggerFactory.getLogger("SubscriptionService")
    private val secureRandom = SecureRandom()

    suspend fun refreshServerInfoFromCore(): Boolean {
        val info = coreClient.getServerInfo() ?: return false
        if (info.publicHost.isNotBlank()) {
            serverPublicHost = info.publicHost
        }
        if (info.listenPorts.isNotEmpty()) {
            serverPorts = info.listenPorts
            serverPrimaryPort = info.listenPorts.first()
        }
        logger.info("[BACKEND] Synced server info from Core: host={}, ports={}", serverPublicHost, serverPorts)
        return true
    }

    fun buildSubscriptionUrl(token: String): String {
        return "http://$serverPublicHost:$backendPort/sub/$token"
    }

    suspend fun createUser(name: String, validDays: Int = 30, quotaBytes: Long? = null): Pair<UserDto, String> {
        val now = Clock.System.now()
        val expiresAt = now + validDays.days

        val secretChars = CharArray(32) { KEY_CHARS[secureRandom.nextInt(KEY_CHARS.length)] }
        val secretHex = String(secretChars)
        val token = UUID.randomUUID().toString().replace("-", "")

        val assignedIp = allocateNextIp()

        val (userId, userDto) = dbQuery {
            val uId = UsersTable.insertAndGetId {
                it[UsersTable.name] = name
                it[createdAt] = now.toEpochMilliseconds()
                it[subscriptionToken] = token
            }.value

            SubscriptionsTable.insertAndGetId {
                it[SubscriptionsTable.userId] = uId
                it[tunnelIp] = assignedIp
                it[sharedSecretHex] = secretHex
                it[status] = UserStatus.ACTIVE.name
                it[SubscriptionsTable.expiresAt] = expiresAt.toEpochMilliseconds()
                it[usedBytes] = 0L
                it[SubscriptionsTable.quotaBytes] = quotaBytes
                it[deviceId] = "primary"
                it[deviceName] = "Primary device"
            }

            val subUrl = buildSubscriptionUrl(token)
            uId to UserDto(
                id = uId,
                name = name,
                tunnelIp = assignedIp,
                status = UserStatus.ACTIVE,
                expiresAtMs = expiresAt.toEpochMilliseconds(),
                usedBytes = 0L,
                createdAtMs = now.toEpochMilliseconds(),
                quotaBytes = quotaBytes,
                subscriptionToken = token,
                subscriptionUrl = subUrl,
                devicesCount = 1
            )
        }

        // Notify core data plane
        coreClient.upsertKey(assignedIp, secretHex)
        logger.info("[BACKEND] Created user '{}' (id={}) with IP {} until {}, quota={}, subToken={}",
            name, userId, assignedIp, expiresAt, quotaBytes, token)

        val link = buildWhiteLink(name, secretHex)
        return userDto to link
    }

    suspend fun listUsers(): List<UserDto> = dbQuery {
        val users = UsersTable.selectAll().toList()
        val allSubs = SubscriptionsTable.selectAll().toList()
        val subsByUser = allSubs.groupBy { it[SubscriptionsTable.userId].value }

        users.map { uRow ->
            val uId = uRow[UsersTable.id].value
            val subs = subsByUser[uId] ?: emptyList()
            val primarySub = subs.firstOrNull { it[SubscriptionsTable.deviceId] == "primary" } ?: subs.firstOrNull()

            val totalUsed = subs.sumOf { it[SubscriptionsTable.usedBytes] }
            val maxExpires = subs.maxOfOrNull { it[SubscriptionsTable.expiresAt] } ?: 0L
            val quota = subs.firstOrNull()?.get(SubscriptionsTable.quotaBytes)
            val ip = primarySub?.get(SubscriptionsTable.tunnelIp) ?: "10.8.0.x"
            val token = uRow[UsersTable.subscriptionToken]

            val status = when {
                subs.isEmpty() -> UserStatus.EXPIRED
                subs.any { it[SubscriptionsTable.status] == UserStatus.ACTIVE.name } -> UserStatus.ACTIVE
                subs.all { it[SubscriptionsTable.status] == UserStatus.FROZEN.name } -> UserStatus.FROZEN
                else -> UserStatus.EXPIRED
            }

            UserDto(
                id = uId,
                name = uRow[UsersTable.name],
                tunnelIp = ip,
                status = status,
                expiresAtMs = maxExpires,
                usedBytes = totalUsed,
                createdAtMs = uRow[UsersTable.createdAt],
                quotaBytes = quota,
                subscriptionToken = token,
                subscriptionUrl = token?.let { buildSubscriptionUrl(it) },
                devicesCount = subs.size
            )
        }
    }

    suspend fun freezeUser(userId: Long): UserStatus {
        val ipsToRevoke = dbQuery {
            val subs = SubscriptionsTable.selectAll()
                .where { SubscriptionsTable.userId eq userId }
                .toList()
            if (subs.isEmpty()) return@dbQuery emptyList()

            SubscriptionsTable.update({ SubscriptionsTable.userId eq userId }) {
                it[status] = UserStatus.FROZEN.name
            }
            subs.map { it[SubscriptionsTable.tunnelIp] }
        }

        for (ip in ipsToRevoke) {
            coreClient.revokeKey(ip)
        }
        logger.info("[BACKEND] Frozen user id={} (revoked {} IP(s))", userId, ipsToRevoke.size)
        return UserStatus.FROZEN
    }

    suspend fun unfreezeUser(userId: Long): UserStatus {
        val nowMs = Clock.System.now().toEpochMilliseconds()
        val credsToUpsert = dbQuery {
            val subs = SubscriptionsTable.selectAll()
                .where { SubscriptionsTable.userId eq userId }
                .toList()
            if (subs.isEmpty()) return@dbQuery emptyList()

            val activeCreds = mutableListOf<Pair<String, String>>()
            for (sub in subs) {
                val expiresAtMs = sub[SubscriptionsTable.expiresAt]
                if (expiresAtMs <= nowMs) {
                    SubscriptionsTable.update({ SubscriptionsTable.id eq sub[SubscriptionsTable.id] }) {
                        it[status] = UserStatus.EXPIRED.name
                    }
                } else {
                    SubscriptionsTable.update({ SubscriptionsTable.id eq sub[SubscriptionsTable.id] }) {
                        it[status] = UserStatus.ACTIVE.name
                    }
                    activeCreds.add(sub[SubscriptionsTable.tunnelIp] to sub[SubscriptionsTable.sharedSecretHex])
                }
            }
            activeCreds
        }

        for ((ip, secret) in credsToUpsert) {
            coreClient.upsertKey(ip, secret)
        }
        logger.info("[BACKEND] Unfrozen user id={} (restored {} IP(s))", userId, credsToUpsert.size)
        return if (credsToUpsert.isNotEmpty()) UserStatus.ACTIVE else UserStatus.EXPIRED
    }

    suspend fun deleteUser(userId: Long): Boolean {
        val (deleted, ipsToRevoke) = dbQuery {
            val subs = SubscriptionsTable.selectAll()
                .where { SubscriptionsTable.userId eq userId }
                .toList()
            val ips = subs.map { it[SubscriptionsTable.tunnelIp] }
            SubscriptionsTable.deleteWhere { SubscriptionsTable.userId eq userId }
            val uDeleted = UsersTable.deleteWhere { UsersTable.id eq userId } > 0
            uDeleted to ips
        }

        for (ip in ipsToRevoke) {
            coreClient.revokeKey(ip)
        }
        logger.info("[BACKEND] Deleted user id={} (revoked {} IP(s))", userId, ipsToRevoke.size)
        return deleted
    }

    suspend fun getUserWithLink(userId: Long): Pair<UserDto, String>? {
        val user = listUsers().firstOrNull { it.id == userId } ?: return null
        val sub = dbQuery {
            SubscriptionsTable.selectAll()
                .where { SubscriptionsTable.userId eq userId }
                .firstOrNull()
        } ?: return null
        val secret = sub[SubscriptionsTable.sharedSecretHex]
        val link = buildWhiteLink(user.name, secret)
        return user to link
    }

    suspend fun prolongUser(userId: Long, extraDays: Int): Pair<UserDto, String>? {
        val nowMs = Clock.System.now().toEpochMilliseconds()
        val extraMs = extraDays.toLong() * 24L * 3600L * 1000L

        val credsToRestore = dbQuery {
            val subs = SubscriptionsTable.selectAll()
                .where { SubscriptionsTable.userId eq userId }
                .toList()
            if (subs.isEmpty()) return@dbQuery emptyList()

            val creds = mutableListOf<Pair<String, String>>()
            for (sub in subs) {
                val currentExpiresAt = sub[SubscriptionsTable.expiresAt]
                val newExpiresAt = maxOf(nowMs, currentExpiresAt) + extraMs
                SubscriptionsTable.update({ SubscriptionsTable.id eq sub[SubscriptionsTable.id] }) {
                    it[expiresAt] = newExpiresAt
                    it[status] = UserStatus.ACTIVE.name
                }
                creds.add(sub[SubscriptionsTable.tunnelIp] to sub[SubscriptionsTable.sharedSecretHex])
            }
            creds
        }

        for ((ip, secret) in credsToRestore) {
            coreClient.upsertKey(ip, secret)
        }
        logger.info("[BACKEND] Prolonged user id={} ({} devices) by {} days", userId, credsToRestore.size, extraDays)
        return getUserWithLink(userId)
    }

    suspend fun checkAndRevokeExpirations(): List<String> {
        val nowMs = Clock.System.now().toEpochMilliseconds()
        val expiredIps = dbQuery {
            val expiredSubs = SubscriptionsTable.selectAll()
                .where { (SubscriptionsTable.status eq UserStatus.ACTIVE.name) and (SubscriptionsTable.expiresAt lessEq nowMs) }
                .toList()

            for (expired in expiredSubs) {
                val subId = expired[SubscriptionsTable.id]
                SubscriptionsTable.update({ SubscriptionsTable.id eq subId }) {
                    it[status] = UserStatus.EXPIRED.name
                }
            }
            expiredSubs.map { it[SubscriptionsTable.tunnelIp] }
        }

        for (ip in expiredIps) {
            coreClient.revokeKey(ip)
            logger.info("[BACKEND] Subscription expired for user IP {}. Revoked key from core.", ip)
        }
        return expiredIps
    }

    suspend fun setQuota(userId: Long, quotaBytes: Long?): UserDto? {
        val outcome = dbQuery {
            val subs = SubscriptionsTable.selectAll()
                .where { SubscriptionsTable.userId eq userId }
                .toList()
            if (subs.isEmpty()) return@dbQuery null

            SubscriptionsTable.update({ SubscriptionsTable.userId eq userId }) {
                it[SubscriptionsTable.quotaBytes] = quotaBytes
            }

            val totalUsed = subs.sumOf { it[SubscriptionsTable.usedBytes] }
            val currentStatus = if (subs.any { it[SubscriptionsTable.status] == UserStatus.ACTIVE.name }) UserStatus.ACTIVE else UserStatus.FROZEN

            var willFreeze = false
            var willUnfreeze = false

            if (quotaBytes != null && totalUsed >= quotaBytes && currentStatus == UserStatus.ACTIVE) {
                SubscriptionsTable.update({ SubscriptionsTable.userId eq userId }) {
                    it[status] = UserStatus.FROZEN.name
                }
                willFreeze = true
            } else if ((quotaBytes == null || totalUsed < quotaBytes) && currentStatus == UserStatus.FROZEN) {
                SubscriptionsTable.update({ SubscriptionsTable.userId eq userId }) {
                    it[status] = UserStatus.ACTIVE.name
                }
                willUnfreeze = true
            }

            Triple(subs.map { it[SubscriptionsTable.tunnelIp] to it[SubscriptionsTable.sharedSecretHex] }, willFreeze, willUnfreeze)
        } ?: return null

        val creds = outcome.first
        val willFreeze = outcome.second
        val willUnfreeze = outcome.third

        if (willFreeze) {
            for ((ip, _) in creds) {
                coreClient.revokeKey(ip)
            }
            logger.info("[BACKEND] User #{} auto-frozen due to quota limit (revoked {} IP(s))", userId, creds.size)
        } else if (willUnfreeze) {
            for ((ip, secret) in creds) {
                coreClient.upsertKey(ip, secret)
            }
            logger.info("[BACKEND] User #{} auto-unfrozen after quota adjustment (restored {} IP(s))", userId, creds.size)
        }

        return listUsers().firstOrNull { it.id == userId }
    }

    suspend fun updateTrafficStats(stats: List<CorePeerStatsDto>): List<UserDto> {
        val quotaExceededUsers = mutableListOf<UserDto>()

        val userIdsToCheck = dbQuery {
            val affectedUserIds = mutableSetOf<Long>()
            for (peer in stats) {
                val totalBytes = peer.bytesIn + peer.bytesOut
                SubscriptionsTable.update({ SubscriptionsTable.tunnelIp eq peer.tunnelIp }) {
                    it[usedBytes] = totalBytes
                }
                val sub = SubscriptionsTable.selectAll()
                    .where { SubscriptionsTable.tunnelIp eq peer.tunnelIp }
                    .firstOrNull()
                if (sub != null) {
                    affectedUserIds.add(sub[SubscriptionsTable.userId].value)
                }
            }
            affectedUserIds
        }

        for (uId in userIdsToCheck) {
            val freezeIps = dbQuery {
                val subs = SubscriptionsTable.selectAll().where { SubscriptionsTable.userId eq uId }.toList()
                val totalUsed = subs.sumOf { it[SubscriptionsTable.usedBytes] }
                val quota = subs.firstOrNull()?.get(SubscriptionsTable.quotaBytes)
                val isActive = subs.any { it[SubscriptionsTable.status] == UserStatus.ACTIVE.name }

                if (isActive && quota != null && totalUsed >= quota) {
                    SubscriptionsTable.update({ SubscriptionsTable.userId eq uId }) {
                        it[status] = UserStatus.FROZEN.name
                    }
                    subs.map { it[SubscriptionsTable.tunnelIp] } to totalUsed
                } else null
            }

            if (freezeIps != null) {
                val ips = freezeIps.first
                val used = freezeIps.second
                for (ip in ips) {
                    coreClient.revokeKey(ip)
                }
                val user = listUsers().firstOrNull { it.id == uId }
                if (user != null) {
                    quotaExceededUsers.add(user.copy(usedBytes = used, status = UserStatus.FROZEN))
                    logger.info("[BACKEND] Traffic quota exceeded for user '{}' ({} devices). Auto-frozen.", user.name, ips.size)
                }
            }
        }

        return quotaExceededUsers
    }

    suspend fun resolveDeviceSubscription(
        token: String,
        deviceId: String,
        deviceName: String?
    ): DeviceSubscriptionResult {
        val cleanToken = token.trim()
        val cleanDeviceId = deviceId.trim().ifBlank { "default_device" }
        val cleanDeviceName = deviceName?.trim()?.ifBlank { null } ?: "Device"

        val outcome = dbQuery {
            val userRow = UsersTable.selectAll()
                .where { UsersTable.subscriptionToken eq cleanToken }
                .firstOrNull() ?: return@dbQuery null

            val uId = userRow[UsersTable.id].value
            val userName = userRow[UsersTable.name]

            val existingSubs = SubscriptionsTable.selectAll()
                .where { SubscriptionsTable.userId eq uId }
                .toList()

            val primarySub = existingSubs.firstOrNull()
            val totalUsed = existingSubs.sumOf { it[SubscriptionsTable.usedBytes] }
            val quota = primarySub?.get(SubscriptionsTable.quotaBytes)
            val expiresAtMs = existingSubs.maxOfOrNull { it[SubscriptionsTable.expiresAt] } ?: 0L
            val nowMs = Clock.System.now().toEpochMilliseconds()

            if (nowMs >= expiresAtMs) {
                return@dbQuery DeviceResolution.Expired("Subscription has expired")
            }
            if (quota != null && totalUsed >= quota) {
                return@dbQuery DeviceResolution.QuotaExceeded("Subscription traffic quota exceeded")
            }
            if (existingSubs.isNotEmpty() && existingSubs.all { it[SubscriptionsTable.status] == UserStatus.FROZEN.name }) {
                return@dbQuery DeviceResolution.Frozen("Subscription suspended by administrator")
            }

            // Check if device already registered
            val matchedSub = existingSubs.firstOrNull { it[SubscriptionsTable.deviceId] == cleanDeviceId }
            if (matchedSub != null) {
                val secret = matchedSub[SubscriptionsTable.sharedSecretHex]
                val ip = matchedSub[SubscriptionsTable.tunnelIp]
                val name = matchedSub[SubscriptionsTable.deviceName] ?: cleanDeviceName
                return@dbQuery DeviceResolution.Ready(
                    userId = uId,
                    userName = userName,
                    tunnelIp = ip,
                    sharedSecretHex = secret,
                    deviceName = name,
                    isNew = false
                )
            }

            // Claim initial placeholder slot if still unattached
            val unattachedPrimary = existingSubs.firstOrNull {
                it[SubscriptionsTable.deviceId] == "primary" || it[SubscriptionsTable.deviceId] == null
            }
            if (unattachedPrimary != null) {
                val subId = unattachedPrimary[SubscriptionsTable.id]
                SubscriptionsTable.update({ SubscriptionsTable.id eq subId }) {
                    it[SubscriptionsTable.deviceId] = cleanDeviceId
                    it[SubscriptionsTable.deviceName] = cleanDeviceName
                }
                val secret = unattachedPrimary[SubscriptionsTable.sharedSecretHex]
                val ip = unattachedPrimary[SubscriptionsTable.tunnelIp]
                return@dbQuery DeviceResolution.Ready(
                    userId = uId,
                    userName = userName,
                    tunnelIp = ip,
                    sharedSecretHex = secret,
                    deviceName = cleanDeviceName,
                    isNew = true
                )
            }

            // If not found, check limit (max 5 devices)
            if (existingSubs.size >= 5) {
                return@dbQuery DeviceResolution.LimitReached("Device limit reached (maximum 5)")
            }

            // Need new IP and secret
            DeviceResolution.NeedsAllocation(
                userId = uId,
                userName = userName,
                expiresAtMs = expiresAtMs,
                quotaBytes = quota
            )
        }

        return when (outcome) {
            null -> DeviceSubscriptionResult.Error("Subscription not found")
            is DeviceResolution.Expired -> DeviceSubscriptionResult.Error(outcome.message)
            is DeviceResolution.QuotaExceeded -> DeviceSubscriptionResult.Error(outcome.message)
            is DeviceResolution.Frozen -> DeviceSubscriptionResult.Error(outcome.message)
            is DeviceResolution.LimitReached -> DeviceSubscriptionResult.Error(outcome.message)
            is DeviceResolution.Ready -> {
                val profileName = outcome.userName
                val link = buildWhiteLink(profileName, outcome.sharedSecretHex)
                val userDto = listUsers().firstOrNull { it.id == outcome.userId }
                    ?: error("User not found")
                DeviceSubscriptionResult.Success(
                    user = userDto,
                    whiteLink = link,
                    deviceId = cleanDeviceId,
                    deviceName = outcome.deviceName,
                    tunnelIp = outcome.tunnelIp,
                    isNewDevice = outcome.isNew
                )
            }
            is DeviceResolution.NeedsAllocation -> {
                val newIp = allocateNextIp()
                val secretChars = CharArray(32) { KEY_CHARS[secureRandom.nextInt(KEY_CHARS.length)] }
                val newSecret = String(secretChars)

                dbQuery {
                    SubscriptionsTable.insertAndGetId {
                        it[SubscriptionsTable.userId] = outcome.userId
                        it[SubscriptionsTable.tunnelIp] = newIp
                        it[SubscriptionsTable.sharedSecretHex] = newSecret
                        it[SubscriptionsTable.status] = UserStatus.ACTIVE.name
                        it[SubscriptionsTable.expiresAt] = outcome.expiresAtMs
                        it[SubscriptionsTable.usedBytes] = 0L
                        it[SubscriptionsTable.quotaBytes] = outcome.quotaBytes
                        it[SubscriptionsTable.deviceId] = cleanDeviceId
                        it[SubscriptionsTable.deviceName] = cleanDeviceName
                    }
                }

                coreClient.upsertKey(newIp, newSecret)
                logger.info("[BACKEND] Registered new device '{}' (deviceId={}) for user '{}' with IP {}",
                    cleanDeviceName, cleanDeviceId, outcome.userName, newIp)

                val profileName = outcome.userName
                val link = buildWhiteLink(profileName, newSecret)
                val userDto = listUsers().firstOrNull { it.id == outcome.userId }
                    ?: error("User not found")
                DeviceSubscriptionResult.Success(
                    user = userDto,
                    whiteLink = link,
                    deviceId = cleanDeviceId,
                    deviceName = cleanDeviceName,
                    tunnelIp = newIp,
                    isNewDevice = true
                )
            }
        }
    }

    suspend fun getUserDevices(userId: Long): List<UserDeviceDto> = dbQuery {
        SubscriptionsTable.selectAll()
            .where { SubscriptionsTable.userId eq userId }
            .map { row ->
                UserDeviceDto(
                    id = row[SubscriptionsTable.id].value,
                    deviceId = row[SubscriptionsTable.deviceId],
                    deviceName = row[SubscriptionsTable.deviceName],
                    tunnelIp = row[SubscriptionsTable.tunnelIp],
                    usedBytes = row[SubscriptionsTable.usedBytes],
                    status = UserStatus.valueOf(row[SubscriptionsTable.status])
                )
            }
    }

    suspend fun reconcileActiveKeysWithCore(): Int {
        val nowMs = Clock.System.now().toEpochMilliseconds()
        val activeKeys = dbQuery {
            SubscriptionsTable.selectAll()
                .where { (SubscriptionsTable.status eq UserStatus.ACTIVE.name) and (SubscriptionsTable.expiresAt greater nowMs) }
                .map { it[SubscriptionsTable.tunnelIp] to it[SubscriptionsTable.sharedSecretHex] }
        }

        for ((ip, secret) in activeKeys) {
            coreClient.upsertKey(ip, secret)
        }
        logger.info("[BACKEND] Reconciled {} active key(s) into core data plane", activeKeys.size)
        return activeKeys.size
    }

    suspend fun syncStatsAndExpirations(stats: List<CorePeerStatsDto>) {
        updateTrafficStats(stats)
        checkAndRevokeExpirations()
    }

    suspend fun getOnlineSessions(): List<OnlineSessionDto> {
        val stats = coreClient.getStats()?.peers ?: return emptyList()
        if (stats.isEmpty()) return emptyList()

        val devicesByIp = dbQuery {
            (UsersTable innerJoin SubscriptionsTable)
                .selectAll()
                .associate { row ->
                    val ip = row[SubscriptionsTable.tunnelIp]
                    val uId = row[UsersTable.id].value
                    val uName = row[UsersTable.name]
                    val dName = row[SubscriptionsTable.deviceName]
                    ip to (uId to if (!dName.isNullOrBlank()) "$uName ($dName)" else uName)
                }
        }
        val nowMono = System.nanoTime()

        return stats.mapNotNull { peer ->
            val activeEndpoint = peer.endpoints.minByOrNull { it.lastSeenAgoSeconds }
            val lastSeenAgo = activeEndpoint?.lastSeenAgoSeconds
                ?: ((nowMono - peer.lastSeenNanos) / 1_000_000_000L).coerceAtLeast(0L)

            if (peer.endpoints.isEmpty() && lastSeenAgo > 120L) {
                return@mapNotNull null
            }

            val pair = devicesByIp[peer.tunnelIp]
            val realAddress = activeEndpoint?.address ?: "Unknown"
            val isMimic = activeEndpoint?.isWebRtcMimic ?: false

            OnlineSessionDto(
                userId = pair?.first ?: 0L,
                userName = pair?.second ?: "Unknown",
                tunnelIp = peer.tunnelIp,
                realAddress = realAddress,
                isWebRtcMimic = isMimic,
                lastSeenAgoSeconds = lastSeenAgo,
                bytesIn = peer.bytesIn,
                bytesOut = peer.bytesOut,
                activeChannelsCount = peer.endpoints.size
            )
        }
    }

    private suspend fun allocateNextIp(): String = dbQuery {
        val usedIps = SubscriptionsTable.selectAll().map { it[SubscriptionsTable.tunnelIp] }.toSet()
        // Pool: 10.8.0.2 .. 10.8.255.254
        for (b3 in 0..255) {
            for (b4 in 2..254) {
                val candidate = "10.8.$b3.$b4"
                if (!usedIps.contains(candidate)) {
                    return@dbQuery candidate
                }
            }
        }
        error("Exhausted tunnel IP address pool (10.8.0.0/16)")
    }

    fun buildWhiteLink(name: String, secretHex: String, mode: String = "auto"): String {
        val encodedName = URLEncoder.encode(name, "UTF-8")
        val portsParam = serverPorts.joinToString(",")
        val base = "white://$serverPublicHost:$serverPrimaryPort?ports=$portsParam&secret=$secretHex"
        val modePart = if (mode.equals("dns", ignoreCase = true) && dnsDomain.isNotBlank()) "&mode=dns" else ""
        val dnsPart = if (dnsDomain.isNotBlank()) {
            val encodedDomain = URLEncoder.encode(dnsDomain.trim(), "UTF-8")
            val resolvers = dnsResolversProvider().take(24)
            val resolversParam = if (resolvers.isNotEmpty()) {
                "&dns_resolvers=${URLEncoder.encode(resolvers.joinToString(","), "UTF-8")}"
            } else {
                ""
            }
            val syncUrl = URLEncoder.encode("http://$serverPublicHost:$backendPort/dns/resolvers", "UTF-8")
            "&dns_domain=$encodedDomain$resolversParam&dns_sync=$syncUrl&dns_auto_scan=1"
        } else {
            ""
        }
        return "$base$modePart$dnsPart#$encodedName"
    }

    companion object {
        private const val KEY_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    }
}
