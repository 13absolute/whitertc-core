package com.whitertc.core.rpc

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class PeerEndpointDto(
    val address: String,
    val isWebRtcMimic: Boolean = false,
    val lastSeenAgoSeconds: Long = 0L
)

/**
 * Peer telemetry and traffic counters reported by the Dataplane Core.
 */
@Serializable
data class CorePeerStatsDto(
    val tunnelIp: String,
    val bytesIn: Long,
    val bytesOut: Long,
    val packetsIn: Long,
    val packetsOut: Long,
    val lastSeenNanos: Long,
    val endpoints: List<PeerEndpointDto> = emptyList()
)

/**
 * Polymorphic RPC commands sent from Control Plane (Backend) to Data Plane (Core).
 */
@Serializable
sealed interface CoreRpcRequest {
    @Serializable
    @SerialName("upsert_key")
    data class UpsertKey(
        val tunnelIp: String,
        val secretHex: String
    ) : CoreRpcRequest

    @Serializable
    @SerialName("revoke_key")
    data class RevokeKey(
        val tunnelIp: String
    ) : CoreRpcRequest

    @Serializable
    @SerialName("get_stats")
    data object GetStats : CoreRpcRequest

    @Serializable
    @SerialName("get_info")
    data object GetInfo : CoreRpcRequest
}

/**
 * Polymorphic responses sent from Data Plane (Core) back to Control Plane (Backend).
 */
@Serializable
sealed interface CoreRpcResponse {
    @Serializable
    @SerialName("ok")
    data object Ok : CoreRpcResponse

    @Serializable
    @SerialName("stats")
    data class Stats(
        val peers: List<CorePeerStatsDto>
    ) : CoreRpcResponse

    @Serializable
    @SerialName("server_info")
    data class ServerInfo(
        val publicHost: String,
        val listenPorts: List<Int>,
        val mtu: Int,
        val tunInterface: String
    ) : CoreRpcResponse

    @Serializable
    @SerialName("error")
    data class Error(
        val message: String
    ) : CoreRpcResponse
}
