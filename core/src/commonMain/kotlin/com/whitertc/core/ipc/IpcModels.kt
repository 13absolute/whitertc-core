package com.whitertc.core.ipc

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import com.whitertc.core.config.WhiteRtcConfig
import com.whitertc.core.protocol.WebRtcMimicFramer

@Serializable
sealed interface IpcMessage

@Serializable
sealed interface IpcCommand : IpcMessage {
    @Serializable
    @SerialName("Connect")
    data class Connect(
        val config: IpcVpnConfig,
        val sessions: List<IpcTurnSession>
    ) : IpcCommand

    @Serializable
    @SerialName("Disconnect")
    data object Disconnect : IpcCommand

    @Serializable
    @SerialName("GetStatus")
    data object GetStatus : IpcCommand

    @Serializable
    @SerialName("Restart")
    data class Restart(val reason: String = "client_requested") : IpcCommand
}

@Serializable
sealed interface IpcEvent : IpcMessage {
    @Serializable
    @SerialName("StatusChanged")
    data class StatusChanged(
        val state: String,
        val message: String = "",
        val daemonVersion: String = "1.0.0",
        val schemaVersion: Int = 1,
        val daemonStartTime: Long = 0L
    ) : IpcEvent

    @Serializable
    @SerialName("StatsUpdated")
    data class StatsUpdated(
        val bytesIn: Long = 0L,
        val bytesOut: Long = 0L,
        val packetsIn: Long = 0L,
        val packetsOut: Long = 0L,
        val pingMs: Long = 0L,
        val activeChannels: Int = 0,
        val totalChannels: Int = 0,
        val downlinkBps: Long = 0L,
        val uplinkBps: Long = 0L,
        val channels: List<IpcChannelTelemetry> = emptyList()
    ) : IpcEvent {
        companion object {
            fun empty(): StatsUpdated = StatsUpdated()
        }
    }
}

@Serializable
data class IpcChannelTelemetry(
    val index: Int,
    val port: Int,
    val isAudio: Boolean,
    val downlinkBps: Long,
    val uplinkBps: Long,
    val rttMs: Long,
    val isActive: Boolean
)

@Serializable
data class IpcVpnConfig(
    val serverHost: String,
    val serverPort: Int,
    val serverPorts: List<Int>,
    val sharedSecret: String,
    val turnHost: String,
    val turnPort: Int,
    val turnPassword: String,
    val vkToken: String,
    val callId: String,
    val tunnelSubnet: String,
    val mtu: Int,
    val parallelChannels: Int,
    val bypassLan: Boolean,
    val isDirectWebRtc: Boolean,
    val connectionMode: String,
    val routingMode: String,
    val routingPreset: String,
    val providerType: String,
    val signalingSource: String,
    val fallbackOnAnyFailure: Boolean,
    val seamlessMigrationEnabled: Boolean,
    val directProbeIntervalMs: Long,
    val unreachableHosts: List<String>,
    val reachableHosts: List<String>,
    val dnsDomain: String = "",
    val dnsResolvers: List<String> = emptyList(),
    val dnsStealthLabels: Boolean = false,
    val dnsMaxQps: Double = 0.0,
    val dnsAutoScan: Boolean = true,
    val dnsSyncUrl: String = ""
)

@Serializable
data class IpcTurnSession(
    val username: String,
    val password: String,
    val turnHost: String,
    val turnPort: Int,
    val callId: String
)

object IpcJson {
    val instance = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }
}
