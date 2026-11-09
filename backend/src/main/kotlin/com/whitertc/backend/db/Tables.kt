package com.whitertc.backend.db

import org.jetbrains.exposed.v1.core.dao.id.LongIdTable

object UsersTable : LongIdTable("users") {
    val name = varchar("name", 128)
    val createdAt = long("created_at")
    val subscriptionToken = varchar("subscription_token", 64).uniqueIndex().nullable().default(null)
}

object SubscriptionsTable : LongIdTable("subscriptions") {
    val userId = reference("user_id", UsersTable)
    val tunnelIp = varchar("tunnel_ip", 64).uniqueIndex()
    val sharedSecretHex = varchar("shared_secret_hex", 64)
    val status = varchar("status", 32)
    val expiresAt = long("expires_at")
    val usedBytes = long("used_bytes").default(0L)
    val quotaBytes = long("quota_bytes").nullable().default(null)
    val deviceId = varchar("device_id", 128).nullable().default(null)
    val deviceName = varchar("device_name", 128).nullable().default(null)
}
