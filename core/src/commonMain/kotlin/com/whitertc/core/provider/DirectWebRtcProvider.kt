package com.whitertc.core.provider

import com.whitertc.core.turn.ResolvedTurnSession

/**
 * Built-in provider for direct WebRTC transport to private VPS servers.
 */
object DirectWebRtcProvider : RelayProvider {
    override val providerId: String = "direct_webrtc"
    override val displayName: String = "Main Server (Direct WebRTC)"
    override val badgeLabel: String = ""
    override val pacingProfile: RelayPacingProfile = RelayPacingProfile.Direct
    override val probeEndpoints: List<ProbeTarget> = emptyList()

    override fun canHandle(source: String): Boolean {
        return source.isEmpty() || source.equals("direct", ignoreCase = true)
    }

    override suspend fun resolve(
        source: String,
        count: Int,
        onProgress: (resolvedCount: Int, total: Int, stage: String) -> Unit
    ): List<ResolvedTurnSession> {
        return listOf(
            ResolvedTurnSession(
                callId = "direct",
                username = "",
                password = "",
                turnUrls = emptyList(),
                stunUrls = emptyList(),
                primaryTurnAddress = null
            )
        )
    }
}
