package com.whitertc.core.turn

/**
 * Resolves dynamic signaling sources (e.g. VK Calls, OK.ru, Direct WebRTC) into TURN sessions.
 */
interface SignalingResolver {
    /**
     * Resolves [source] into a list of [count] [ResolvedTurnSession] instances.
     *
     * @param providerType Provider identifier (e.g. WhiteRtcConfig.PROVIDER_VK_CALLS).
     * @param source Join link, room hash, or endpoint URL.
     * @param count Target number of multiplexed sessions/channels to allocate.
     * @param onProgress Callback receiving current progress updates.
     */
    suspend fun resolve(
        providerType: String,
        source: String,
        count: Int,
        onProgress: (resolvedCount: Int, total: Int, stage: String) -> Unit = { _, _, _ -> }
    ): List<ResolvedTurnSession>
}
