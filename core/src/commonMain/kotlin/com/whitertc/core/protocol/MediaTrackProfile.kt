package com.whitertc.core.protocol

import com.whitertc.core.engine.ChannelMediaType
import kotlinx.serialization.Serializable

/**
 * Emulated Media Track Profile for WebRTC UDP ports.
 * Pure Kotlin Multiplatform implementation.
 */
enum class MediaTrackProfile(
    val payloadType: Int,
    val clockRateHz: Int,
    val fps: Int,
    val isVideoVp8: Boolean,
    val minBitrateBps: Long,
    val maxBitrateBps: Long
) {
    OPUS_AUDIO(111, 48_000, 50, false, 32_000L, 256_000L),
    VP8_SIMULCAST_LOW(96, 90_000, 30, true, 150_000L, 1_500_000L),
    VP8_SIMULCAST_MID(96, 90_000, 30, true, 800_000L, 3_500_000L),
    VP8_SIMULCAST_HIGH(96, 90_000, 30, true, 2_000_000L, 8_000_000L),
    VP8_SCREEN_60FPS(96, 90_000, 60, true, 3_000_000L, 20_000_000L);

    val mediaType: ChannelMediaType get() = if (isVideoVp8) ChannelMediaType.VIDEO else ChannelMediaType.AUDIO


    companion object {
        /**
         * Resolves the WebRTC media track profile for a given striped UDP port index
         * as specified in RFC 8593 / Multipath TURN VPN Overlay:
         * - Ports 0, 1: OPUS_AUDIO (audio streams, TCP ACKs, interactive latency-critical packets)
         * - Port 2: VP8_SIMULCAST_LOW (low-res video layer)
         * - Ports 3, 6, 8, 11: VP8_SIMULCAST_MID (medium-res video layer)
         * - Ports 4, 9: VP8_SIMULCAST_HIGH (high-res video layer)
         * - Ports 5, 7, 10, etc.: VP8_SCREEN_60FPS (high-fps screen-sharing layer)
         */
        fun forPortIndex(portIndex: Int): MediaTrackProfile = when (portIndex) {
            0, 1 -> OPUS_AUDIO
            2 -> VP8_SIMULCAST_LOW
            3, 6, 8, 11 -> VP8_SIMULCAST_MID
            4, 9 -> VP8_SIMULCAST_HIGH
            else -> VP8_SCREEN_60FPS
        }
    }
}

/**
 * Selects whether WebRTC UDP channels mix Opus+VP8 or force a single codec across all ports.
 */
@Serializable
enum class MimicCodecMode(val cliId: String) {
    MIXED("mixed"),
    OPUS_ONLY("opus"),
    VP8_ONLY("vp8");

    fun resolveForPort(portIndex: Int): MediaTrackProfile = when (this) {
        MIXED -> MediaTrackProfile.forPortIndex(portIndex)
        OPUS_ONLY -> MediaTrackProfile.OPUS_AUDIO
        VP8_ONLY -> if (portIndex < 2) MediaTrackProfile.VP8_SIMULCAST_MID else MediaTrackProfile.forPortIndex(portIndex)
    }

    companion object {
        fun fromCliId(id: String?): MimicCodecMode =
            entries.firstOrNull { it.cliId.equals(id?.trim(), ignoreCase = true) } ?: MIXED
    }
}
