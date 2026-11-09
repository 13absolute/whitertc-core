package com.whitertc.core.turn

/**
 * Parsed TURN credentials and endpoint topology obtained from WebRTC signaling (VK Calls / OK CDN).
 * Pure Kotlin Multiplatform model.
 */
data class ResolvedTurnSession(
    val callId: String,
    val username: String,
    val password: String,
    val turnUrls: List<String>,
    val stunUrls: List<String>,
    val primaryTurnAddress: Pair<String, Int>?,
    val turnAddresses: List<Pair<String, Int>> = primaryTurnAddress?.let { listOf(it) } ?: emptyList()
) {
    /**
     * Backward-compatible 6-argument constructor for dynamically loaded relay plugins (e.g. provider-vk).
     */
    constructor(
        callId: String,
        username: String,
        password: String,
        turnUrls: List<String>,
        stunUrls: List<String>,
        primaryTurnAddress: Pair<String, Int>?
    ) : this(
        callId = callId,
        username = username,
        password = password,
        turnUrls = turnUrls,
        stunUrls = stunUrls,
        primaryTurnAddress = primaryTurnAddress,
        turnAddresses = primaryTurnAddress?.let { listOf(it) } ?: emptyList()
    )
}

open class RelayResolverException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

@Deprecated("Use RelayResolverException instead", ReplaceWith("RelayResolverException"))
typealias VkCallsResolverException = RelayResolverException
