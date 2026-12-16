package com.whitertc.core.reliability

import com.whitertc.core.protocol.WebRtcMimicFramer
import com.whitertc.core.provider.RelayPacingProfile

/**
 * Underlying transport network tier for WhiteRTC multiplexed tunnels.
 * Transmitted in-band via TurnMuxFrame header (byte 10).
 */
enum class TransportTier(val wireId: Byte) {
    /** Pure end-to-end WebRTC mimicry directly between client and VPS ports (SRTP, STUN, Covert DTLS). */
    TIER_DIRECT(0x01),

    /** Strict hardware-policer limited relay (e.g. VKontakte, 247 KB/s, 2D FEC, optional clusters). */
    TIER_CONSTRAINED(0x02),

    /** High-throughput enterprise relay (e.g. SaluteJazz, modern Coturn, 2.5 MB/s = 20 Mbps, adaptive FEC). */
    TIER_BALANCED(0x03),

    /** Uncapped high-performance enterprise relay (5.0 MB/s = 40 Mbps, 128 KB burst). */
    TIER_PERFORMANCE(0x04),

    /** Multi-resolver UDP/53 DNS tunnel with stream-packing and internal ARQ. */
    TIER_DNS_TUNNEL(0x05);

    companion object {
        fun fromWireId(id: Byte): TransportTier? = when (id.toInt() and 0x0F) {
            0x01 -> TIER_DIRECT
            0x02 -> TIER_CONSTRAINED
            0x03 -> TIER_BALANCED
            0x04 -> TIER_PERFORMANCE
            0x05 -> TIER_DNS_TUNNEL
            else -> null
        }
    }
}

/**
 * Declarative configuration profile for WhiteRTC transport engines and schedulers.
 * Encapsulates pacing, token-bucket limits, multipath striping, wire overhead, FEC, and supervision.
 */
data class TransportProfileConfig(
    val tier: TransportTier,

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
        tier = TransportTier.TIER_DIRECT,
        channelRateBps = 31_250_000.0, // 250 Mbps per channel
        bucketCapacityBytes = 262_144.0, // 256 KB burst
        deficitFloorBytes = -262_144.0, // -256 KB deficit floor
        rateFloorBps = 250_000.0, // 2 Mbps per-channel floor so pacer can track real residential links
        rateCeilingBps = 31_250_000.0, // 250 Mbps ceiling
        rateStepBps = 100_000.0, // 100 KB/s step
        safetyGamma = 0.90,
        flowletQuantumBytes = 32_768, // 32 KB flowlet quantum (prevents TCP OoO)
        applyTrackSteering = true, // Opus Audio vs VP8 Video port steering
        useClusters = false, // All ports on single VPS, no artificial cluster split
        recommendedChannels = 8,
        wireOverheadBytes = 48, // Pure SRTP (no TURN ChannelData header)
        mtu = WebRtcMimicFramer.RECOMMENDED_TUN_MTU,
        defaultFecMode = TarotFecMode.DISABLED, // 0% overhead on clean link
        autoAdaptFec = true,
        enableConsentKeepalive = true,
        enableRtcpFeedback = true,
        staleTimeoutNanos = 30_000_000_000L // 30s multipath timeout
    )

    /**
     * Constrained Relay Profile: Strict hardware-policer compliant profile for rate-limited TURN relays (e.g. VKontakte).
     * Capped at 247 KB/s per channel with 10.5 KB CBS bucket capacity, 8.96 KB flowlet quantum,
     * optional dynamic cluster routing for latency divergence, 84-byte wire overhead, and 2D Staggered FEC.
     */
    val ConstrainedRelayProfile = TransportProfileConfig(
        tier = TransportTier.TIER_CONSTRAINED,
        channelRateBps = 247_000.0, // 247 KB/s (~1.976 Mbps per channel)
        bucketCapacityBytes = 10_500.0, // 10.5 KB hardware policer bucket
        deficitFloorBytes = -4_500.0, // -4.5 KB strict deficit clamp
        rateFloorBps = 200_000.0, // 200 KB/s floor
        rateCeilingBps = 247_000.0, // 247 KB/s ceiling
        rateStepBps = 10_000.0, // 10 KB/s step
        safetyGamma = 0.90,
        flowletQuantumBytes = 8_960, // 8.96 KB (~8 packets of 1120B)
        applyTrackSteering = false,
        useClusters = true, // Enables dynamic cluster partition if latency divergence >= 20ms
        recommendedChannels = 24,
        wireOverheadBytes = 84, // 4B ChannelData + 31B VP8 SRTP + margins
        mtu = WebRtcMimicFramer.RECOMMENDED_TUN_MTU,
        defaultFecMode = TarotFecMode.STAGGERED_2D_STANDARD, // 34% overhead to recover policer drops
        autoAdaptFec = false,
        enableConsentKeepalive = false,
        enableRtcpFeedback = false,
        staleTimeoutNanos = 5_000_000_000L // 5s timeout
    )

    /**
     * Balanced Relay Profile: High-throughput enterprise relay (e.g. SaluteJazz, standard Coturn).
     * 2.5 MB/s (20 Mbps) per channel, 64 KB token bucket, 16 KB flowlet quantum,
     * uniform single-pool scheduling (no cluster split needed), 0% default FEC (adaptive on loss).
     */
    val BalancedRelayProfile = TransportProfileConfig(
        tier = TransportTier.TIER_BALANCED,
        channelRateBps = 2_500_000.0, // 2.5 MB/s (20 Mbps per channel)
        bucketCapacityBytes = 65_536.0, // 64 KB burst capacity
        deficitFloorBytes = -65_536.0,
        rateFloorBps = 500_000.0, // 4 Mbps floor
        rateCeilingBps = 5_000_000.0, // 40 Mbps ceiling
        rateStepBps = 50_000.0,
        safetyGamma = 0.90,
        flowletQuantumBytes = 16_384, // 16 KB flowlet quantum
        applyTrackSteering = false,
        useClusters = false, // Single unified pool for uniform enterprise relays
        recommendedChannels = 8,
        wireOverheadBytes = 84,
        mtu = WebRtcMimicFramer.RECOMMENDED_TUN_MTU,
        defaultFecMode = TarotFecMode.DISABLED, // 0% overhead on clean link
        autoAdaptFec = true,
        enableConsentKeepalive = false,
        enableRtcpFeedback = false,
        staleTimeoutNanos = 10_000_000_000L
    )

    /**
     * Performance Relay Profile: Uncapped high-performance enterprise relay.
     * 5.0 MB/s (40 Mbps) per channel, 128 KB token bucket, 32 KB flowlet quantum.
     */
    val PerformanceRelayProfile = TransportProfileConfig(
        tier = TransportTier.TIER_PERFORMANCE,
        channelRateBps = 5_000_000.0, // 5.0 MB/s (40 Mbps per channel)
        bucketCapacityBytes = 131_072.0, // 128 KB burst capacity
        deficitFloorBytes = -131_072.0,
        rateFloorBps = 1_000_000.0,
        rateCeilingBps = 10_000_000.0,
        rateStepBps = 100_000.0,
        safetyGamma = 0.90,
        flowletQuantumBytes = 32_768,
        applyTrackSteering = false,
        useClusters = false,
        recommendedChannels = 8,
        wireOverheadBytes = 84,
        mtu = WebRtcMimicFramer.RECOMMENDED_TUN_MTU,
        defaultFecMode = TarotFecMode.DISABLED,
        autoAdaptFec = true,
        enableConsentKeepalive = false,
        enableRtcpFeedback = false,
        staleTimeoutNanos = 10_000_000_000L
    )

    val DnsTunnelProfile = TransportProfileConfig(
        tier = TransportTier.TIER_DNS_TUNNEL,
        channelRateBps = 1_500_000.0, // ~12 Mbps aggregate target across up to 24 resolvers
        bucketCapacityBytes = 32_768.0, // 32 KB burst for DNS stream ring buffer
        deficitFloorBytes = -16_384.0,
        rateFloorBps = 100_000.0,
        rateCeilingBps = 2_000_000.0,
        rateStepBps = 25_000.0,
        safetyGamma = 0.90,
        flowletQuantumBytes = 24_576, // 24 KB flowlet quantum suited for multi-resolver RTT variance
        applyTrackSteering = false,
        useClusters = false,
        recommendedChannels = 16,
        wireOverheadBytes = 44, // 16B TurnMuxFrame + 28B Noise (no RTP mimicry inside DNS)
        mtu = WebRtcMimicFramer.RECOMMENDED_TUN_MTU,
        defaultFecMode = TarotFecMode.DISABLED, // Selective-Repeat ARQ handles reliability inside DnsStreamSession
        autoAdaptFec = false,
        enableConsentKeepalive = false,
        enableRtcpFeedback = false,
        staleTimeoutNanos = 45_000_000_000L
    )

    fun resolve(tier: TransportTier): TransportProfileConfig = when (tier) {
        TransportTier.TIER_DIRECT -> DirectWebRtcProfile
        TransportTier.TIER_CONSTRAINED -> ConstrainedRelayProfile
        TransportTier.TIER_BALANCED -> BalancedRelayProfile
        TransportTier.TIER_PERFORMANCE -> PerformanceRelayProfile
        TransportTier.TIER_DNS_TUNNEL -> DnsTunnelProfile
    }
}
