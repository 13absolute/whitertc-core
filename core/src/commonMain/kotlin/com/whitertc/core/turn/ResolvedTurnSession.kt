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
)

open class RelayResolverException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

@Deprecated("Use RelayResolverException instead", ReplaceWith("RelayResolverException"))
typealias VkCallsResolverException = RelayResolverException
