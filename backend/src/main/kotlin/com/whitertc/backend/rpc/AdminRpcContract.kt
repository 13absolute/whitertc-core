package com.whitertc.backend.rpc

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Subscription status of a client.
 */
@Serializable
enum class UserStatus {
    ACTIVE,
    FROZEN,
    EXPIRED
}

/**
 * Public User Data Transfer Object.
 */
@Serializable
data class UserDto(
    val id: Long,
    val name: String,
    val tunnelIp: String,
    val status: UserStatus,
    val expiresAtMs: Long,
    val usedBytes: Long,
    val createdAtMs: Long,
    val quotaBytes: Long? = null,
    val subscriptionToken: String? = null,
    val subscriptionUrl: String? = null,
    val devicesCount: Int = 1
)

@Serializable
data class UserDeviceDto(
    val id: Long,
    val deviceId: String?,
    val deviceName: String?,
    val tunnelIp: String,
    val usedBytes: Long,
    val status: UserStatus
)

/**
 * Polymorphic RPC Requests received by the Backend Control Plane.
 */
@Serializable
sealed interface AdminRpcRequest {
    @Serializable
    @SerialName("create_user")
    data class CreateUser(
        val name: String,
        val days: Int = 30,
        val quotaGb: Int? = null
    ) : AdminRpcRequest

    @Serializable
    @SerialName("list_users")
    data object ListUsers : AdminRpcRequest

    @Serializable
    @SerialName("freeze_user")
    data class FreezeUser(
        val userId: Long
    ) : AdminRpcRequest

    @Serializable
    @SerialName("unfreeze_user")
    data class UnfreezeUser(
        val userId: Long
    ) : AdminRpcRequest

    @Serializable
    @SerialName("delete_user")
    data class DeleteUser(
        val userId: Long
    ) : AdminRpcRequest

    @Serializable
    @SerialName("get_server_info")
    data object GetServerInfo : AdminRpcRequest

    @Serializable
    @SerialName("create_backup")
    data class CreateBackup(
        val destinationDir: String? = null
    ) : AdminRpcRequest

    @Serializable
    @SerialName("get_online_sessions")
    data object GetOnlineSessions : AdminRpcRequest

    @Serializable
    @SerialName("set_quota")
    data class SetQuota(
        val userId: Long,
        val quotaGb: Int? = null
    ) : AdminRpcRequest
}

@Serializable
data class OnlineSessionDto(
    val userId: Long,
    val userName: String,
    val tunnelIp: String,
    val realAddress: String,
    val isWebRtcMimic: Boolean,
    val lastSeenAgoSeconds: Long,
    val bytesIn: Long,
    val bytesOut: Long,
    val activeChannelsCount: Int
)

/**
 * Polymorphic RPC Responses returned by the Backend Control Plane.
 */
@Serializable
sealed interface AdminRpcResponse {
    @Serializable
    @SerialName("user_created")
    data class UserCreated(
        val user: UserDto,
        val whiteLink: String,
        val subscriptionUrl: String? = null
    ) : AdminRpcResponse

    @Serializable
    @SerialName("user_list")
    data class UserList(
        val users: List<UserDto>
    ) : AdminRpcResponse

    @Serializable
    @SerialName("status_changed")
    data class StatusChanged(
        val userId: Long,
        val newStatus: UserStatus
    ) : AdminRpcResponse

    @Serializable
    @SerialName("quota_set")
    data class QuotaSet(
        val userId: Long,
        val quotaBytes: Long?
    ) : AdminRpcResponse

    @Serializable
    @SerialName("deleted")
    data class Deleted(
        val userId: Long
    ) : AdminRpcResponse

    @Serializable
    @SerialName("backup_created")
    data class BackupCreated(
        val filePath: String,
        val sizeBytes: Long
    ) : AdminRpcResponse

    @Serializable
    @SerialName("online_sessions")
    data class OnlineSessions(
        val sessions: List<OnlineSessionDto>
    ) : AdminRpcResponse

    @Serializable
    @SerialName("server_info")
    data class ServerInfo(
        val totalUsers: Int,
        val activeUsers: Int,
        val serverHost: String,
        val coreConnected: Boolean,
        val cpuUsagePercent: Double = 0.0,
        val ramUsedBytes: Long = 0L,
        val ramTotalBytes: Long = 0L,
        val diskUsedBytes: Long = 0L,
        val diskTotalBytes: Long = 0L,
        val uptimeSeconds: Long = 0L
    ) : AdminRpcResponse

    @Serializable
    @SerialName("error")
    data class Error(
        val message: String
    ) : AdminRpcResponse
}
