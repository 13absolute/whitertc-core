package com.whitertc.core.provider

import com.whitertc.core.reliability.TransportProfileResolver
import com.whitertc.core.reliability.TransportTier
import com.whitertc.core.turn.ResolvedTurnSession

/**
 * Pacing and rate-limiting profile supplied by a [RelayProvider] to WhiteRTC core.
 */
data class RelayPacingProfile(
    val channelRateBps: Double,
    val bucketCapacityBytes: Double,
    val recommendedChannels: Int,
    val safetyGamma: Double = 0.90
) {
    companion object {
        const val DIRECT_POLICER_RATE_BPS = 31_250_000.0

        /**
         * Direct WebRTC mode: 250.0 Mbps per subflow, 256 KB burst, 8 channels.
         */
        val Direct = RelayPacingProfile(
            channelRateBps = DIRECT_POLICER_RATE_BPS,
            bucketCapacityBytes = 262_144.0,
            recommendedChannels = 8,
            safetyGamma = 0.90
        )

        /**
         * Standard rate-limited WebRTC TURN relay (VK Calls / hardware-policed relays): 247 KB/s per subflow, 10.5 KB burst.
         */
        val StandardTurn = RelayPacingProfile(
            channelRateBps = 247_000.0,
            bucketCapacityBytes = 10_500.0,
            recommendedChannels = 24,
            safetyGamma = 0.90
        )

        /**
         * Balanced corporate/domestic TURN relay (SaluteJazz / Sber): 2.5 MB/s per subflow, 64 KB burst.
         */
        val BalancedTurn = RelayPacingProfile(
            channelRateBps = 2_500_000.0,
            bucketCapacityBytes = 65_536.0,
            recommendedChannels = 8,
            safetyGamma = 0.90
        )

        /**
         * Uncapped private TURN relay (e.g. private Coturn on 10G uplink): 10 MB/s per subflow, 128 KB burst.
         */
        val UncappedTurn = RelayPacingProfile(
            channelRateBps = 10_000_000.0,
            bucketCapacityBytes = 131_072.0,
            recommendedChannels = 4,
            safetyGamma = 0.90
        )
    }
}

/**
 * Network probe target used to verify connectivity under whitelist/censorship restrictions.
 */
sealed interface ProbeTarget {
    data class Dns(val host: String, val domain: String, val port: Int = 53) : ProbeTarget
    data class Http(val url: String) : ProbeTarget
    data class Stun(val host: String, val port: Int) : ProbeTarget
}

/**
 * Optional multi-channel streaming and pacing capabilities supplied by a [RelayProvider].
 */
data class RelayChannelConfig(
    val range: IntRange,
    val step: Int = 1,
    val defaultChannels: Int = range.first,
    val bandwidthKbpsPerChannel: Int? = null,
    val pacingDescription: String? = null
)

/**
 * Contract for pluggable relay providers in WhiteRTC.
 * Encapsulates dynamic session discovery, pacing parameters, and domestic probing endpoints.
 */
interface RelayProvider {
    val providerId: String
    val displayName: String
    val badgeLabel: String
    val transportTier: TransportTier get() = TransportTier.TIER_CONSTRAINED
    val pacingProfile: RelayPacingProfile get() = TransportProfileResolver.resolve(transportTier).toRelayPacingProfile()
    val probeEndpoints: List<ProbeTarget>
    val placeholderExample: String? get() = null

    /**
     * Multi-channel multiplexing capabilities. Null if provider does not support configurable parallel streams.
     */
    val channelConfig: RelayChannelConfig? get() = null

    fun canHandle(source: String): Boolean

    /**
     * Validates connection source format.
     * Returns null if valid, or an error string describing the issue.
     */
    fun validateSource(source: String): String? = null

    suspend fun resolve(
        source: String,
        count: Int,
        onProgress: (resolvedCount: Int, total: Int, stage: String) -> Unit = { _, _, _ -> }
    ): List<ResolvedTurnSession>
}
