package com.whitertc.core.turn

import kotlinx.coroutines.coroutineScope
import com.whitertc.core.provider.RelayProviderRegistry

/**
 * Standard Multiplatform implementation of [SignalingResolver].
 * Resolves sessions via [RelayProviderRegistry] using registered built-in or plugin providers.
 */
object DefaultSignalingResolver : SignalingResolver {

    override suspend fun resolve(
        providerType: String,
        source: String,
        count: Int,
        onProgress: (resolvedCount: Int, total: Int, stage: String) -> Unit
    ): List<ResolvedTurnSession> = coroutineScope {
        val provider = RelayProviderRegistry.get(providerType)
            ?: RelayProviderRegistry.findProvider(source)

        if (provider != null) {
            return@coroutineScope provider.resolve(
                source = source,
                count = count,
                onProgress = onProgress
            )
        }

        // Fallback for standard direct / empty sources
        if (source.isBlank() || source.equals("direct", ignoreCase = true)) {
            return@coroutineScope listOf(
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

        throw IllegalStateException("No relay provider registered for providerType='$providerType' or source='$source'. Please install or enable the required relay plugin.")
    }
}
