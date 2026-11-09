package com.whitertc.core.reliability

import com.whitertc.core.provider.RelayPacingProfile

/**
 * Underlying transport network mode for WhiteRTC multiplexed tunnels.
 */
enum class TransportMode {
    /** Pure end-to-end WebRTC mimicry directly between client and VPS ports (SRTP, STUN, Covert DTLS). */
    DIRECT_WEBRTC,

    /** Rate-limited RFC 5766 TURN relay through VKontakte infrastructure (*.turn.vk.me, ChannelData). */
    VK_CALLS_RELAY,

    /** Generic rate-limited RFC 5766 TURN relay (e.g. standard Coturn). */
    STANDARD_TURN
}

/**
 * Declarative configuration profile for WhiteRTC transport engines and schedulers.
 * Encapsulates pacing, token-bucket limits, multipath striping, wire overhead, FEC, and supervision.
 */
data class TransportProfileConfig(
    val mode: TransportMode,

    // --- 1. Pacing & Rate Limiting ---
    val channelRateBps: Double,
    val bucketCapacityBytes: Double,
    val deficitFloorBytes: Double,
    val rateFloorBps: Double,
    val rateCeilingBps: Double,
    val rateStepBps: Double,
    val safetyGamma: Double = 0.90,

    // --- 2. Multipath & Flowlet Scheduling ---
    val flowletQuantumBytes: Int,
    val applyTrackSteering: Boolean,
    val useClusters: Boolean,
    val recommendedChannels: Int,

    // --- 3. Wire Framing & Overhead ---
    val wireOverheadBytes: Int,
    val mtu: Int,

    // --- 4. Reliability & Forward Error Correction ---
    val defaultFecMode: TarotFecMode,
    val autoAdaptFec: Boolean,

    // --- 5. Supervision & Feedback ---
    val enableConsentKeepalive: Boolean,
    val enableRtcpFeedback: Boolean,
    val staleTimeoutNanos: Long
) {
    fun toRelayPacingProfile(): RelayPacingProfile = RelayPacingProfile(
        channelRateBps = channelRateBps,
        bucketCapacityBytes = bucketCapacityBytes,
        recommendedChannels = recommendedChannels,
        safetyGamma = safetyGamma
    )
}

/**
 * Single source of truth resolver for transport profiles.
 */
object TransportProfileResolver {

    /**
     * Direct WebRTC Profile: Unthrottled high-throughput peer-to-VPS communication.
     * Peak 250 Mbps per channel, 256 KB burst, 32 KB flowlet quantum, Opus/VP8 track steering,
     * FEC disabled on clean wire (0% overhead), consent keepalives, and RTCP feedback loop.
     */
    val DirectWebRtcProfile = TransportProfileConfig(
        mode = TransportMode.DIRECT_WEBRTC,
        channelRateBps = 31_250_000.0, // 250 Mbps per channel
        bucketCapacityBytes = 262_144.0, // 256 KB burst
        deficitFloorBytes = -262_144.0, // -256 KB deficit floor
        rateFloorBps = 3_125_000.0, // 25 Mbps floor
        rateCeilingBps = 31_250_000.0, // 250 Mbps ceiling
        rateStepBps = 100_000.0, // 100 KB/s step
        safetyGamma = 0.90,
        flowletQuantumBytes = 32_768, // 32 KB flowlet quantum (prevents TCP OoO)
        applyTrackSteering = true, // Opus Audio vs VP8 Video port steering
        useClusters = false, // All ports on single VPS, no artificial cluster split
        recommendedChannels = 8,
        wireOverheadBytes = 48, // Pure SRTP (no TURN ChannelData header)
        mtu = 1360,
        defaultFecMode = TarotFecMode.DISABLED, // 0% overhead on clean link
        autoAdaptFec = true,
        enableConsentKeepalive = true,
        enableRtcpFeedback = true,
        staleTimeoutNanos = 30_000_000_000L // 30s multipath timeout
    )

    /**
     * VK Calls Relay Profile: Strict hardware-policer compliant profile for VKontakte TURN relays.
     * Capped at 247 KB/s per channel with 10.5 KB CBS bucket capacity, 8.96 KB flowlet quantum,
     * cluster routing for 15ms/60ms latency divergence, 84-byte wire overhead, and 2D Staggered FEC.
     */
    val VkCallsRelayProfile = TransportProfileConfig(
        mode = TransportMode.VK_CALLS_RELAY,
        channelRateBps = 247_000.0, // 247 KB/s (~1.976 Mbps per channel)
        bucketCapacityBytes = 10_500.0, // 10.5 KB hardware policer bucket
        deficitFloorBytes = -4_500.0, // -4.5 KB strict deficit clamp
        rateFloorBps = 200_000.0, // 200 KB/s floor
        rateCeilingBps = 247_000.0, // 247 KB/s ceiling
        rateStepBps = 10_000.0, // 10 KB/s step
        safetyGamma = 0.90,
        flowletQuantumBytes = 8_960, // 8.96 KB (~8 packets of 1120B)
        applyTrackSteering = false,
        useClusters = true, // Cluster A (15ms) vs Cluster B (60ms) for VK datacenters
        recommendedChannels = 24,
        wireOverheadBytes = 84, // 4B ChannelData + 31B VP8 SRTP + margins
        mtu = 1280,
        defaultFecMode = TarotFecMode.STAGGERED_2D_STANDARD, // 34% overhead to recover policer drops
        autoAdaptFec = false,
        enableConsentKeepalive = false,
        enableRtcpFeedback = false,
        staleTimeoutNanos = 5_000_000_000L // 5s timeout
    )

    /**
     * Standard TURN Profile: Generic RFC 5766 TURN relay.
     */
    val StandardTurnProfile = TransportProfileConfig(
        mode = TransportMode.STANDARD_TURN,
        channelRateBps = 247_000.0,
        bucketCapacityBytes = 10_500.0,
        deficitFloorBytes = -4_500.0,
        rateFloorBps = 200_000.0,
        rateCeilingBps = 247_000.0,
        rateStepBps = 10_000.0,
        safetyGamma = 0.90,
        flowletQuantumBytes = 8_960,
        applyTrackSteering = false,
        useClusters = false,
        recommendedChannels = 9,
        wireOverheadBytes = 84,
        mtu = 1280,
        defaultFecMode = TarotFecMode.STAGGERED_2D_STANDARD,
        autoAdaptFec = false,
        enableConsentKeepalive = false,
        enableRtcpFeedback = false,
        staleTimeoutNanos = 5_000_000_000L
    )

    fun resolve(mode: TransportMode): TransportProfileConfig = when (mode) {
        TransportMode.DIRECT_WEBRTC -> DirectWebRtcProfile
        TransportMode.VK_CALLS_RELAY -> VkCallsRelayProfile
        TransportMode.STANDARD_TURN -> StandardTurnProfile
    }
}
