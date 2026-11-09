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
    val serverPorts: List<Int> = emptyList(),
    val sharedSecret: String,
    val turnHost: String,
    val turnPort: Int,
    val turnPassword: String,
    val vkToken: String = "",
    val callId: String = "",
    val tunnelSubnet: String = "10.8.0.0/24",
    val mtu: Int = 1280,
    val parallelChannels: Int = 8,
    val bypassLan: Boolean = false,
    val isDirectWebRtc: Boolean = false,
    val connectionMode: String = WhiteRtcConfig.MODE_AUTO,
    val routingMode: String = "template",
    val routingPreset: String = WhiteRtcConfig.PRESET_ADAPTIVE,
    val providerType: String = WhiteRtcConfig.PROVIDER_DIRECT_WEBRTC,
    val signalingSource: String = "",
    val fallbackOnAnyFailure: Boolean = false,
    val seamlessMigrationEnabled: Boolean = true,
    val directProbeIntervalMs: Long = WhiteRtcConfig.DEFAULT_DIRECT_PROBE_INTERVAL_MS,
    val unreachableHosts: List<String> = emptyList(),
    val reachableHosts: List<String> = emptyList()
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
