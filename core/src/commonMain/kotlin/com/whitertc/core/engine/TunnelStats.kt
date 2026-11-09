package com.whitertc.core.engine

enum class ChannelMediaType(
    val codec: String,
    val rtpPayloadType: Int
) {
    AUDIO(codec = "OPUS", rtpPayloadType = 111),
    VIDEO(codec = "VP8", rtpPayloadType = 96)
}

data class ChannelTelemetry(
    val index: Int,
    val port: Int,
    val mediaType: ChannelMediaType,
    val downlinkBps: Long,
    val uplinkBps: Long,
    val rttMs: Long,
    val isActive: Boolean,
    val lostPackets: Int,
    val mtu: Int
)

data class TunnelStats(
    val bytesIn: Long = 0L,
    val bytesOut: Long = 0L,
    val packetsIn: Long = 0L,
    val packetsOut: Long = 0L,
    val pingMs: Long = 0L,
    val activeChannels: Int = 0,
    val totalChannels: Int = 0,
    val downlinkBps: Long = 0L,
    val uplinkBps: Long = 0L,
    val channels: List<ChannelTelemetry> = emptyList()
)

sealed interface TunnelStatus {
    data object Disconnected : TunnelStatus
    data class Connecting(val stage: String) : TunnelStatus
    data class Connected(val stats: TunnelStats) : TunnelStatus
    data class Error(val message: String) : TunnelStatus
}
