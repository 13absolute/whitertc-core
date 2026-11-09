package com.whitertc.core.provider

import com.whitertc.core.concurrency.synchronized

/**
 * Thread-safe registry for WhiteRTC relay providers.
 * Core built-in providers (DirectWebRtc, StandardTurn) are registered by default.
 * External plugins register their implementations dynamically at startup or runtime.
 */
object RelayProviderRegistry {
    private val lock = Any()
    private val providers = mutableMapOf<String, RelayProvider>()

    /**
     * Optional platform-specific HTTP requester hook (e.g. for Android VpnService underlying network binding).
     */
    var customHttpRequester: (suspend (url: String) -> String)? = null

    init {
        register(DirectWebRtcProvider)
        register(StandardTurnRelayProvider)
    }

    fun register(provider: RelayProvider) {
        synchronized(lock) {
            providers[provider.providerId] = provider
        }
    }

    fun unregister(providerId: String) {
        synchronized(lock) {
            providers.remove(providerId)
        }
    }

    fun get(providerId: String): RelayProvider? {
        return synchronized(lock) { providers[providerId] }
    }

    fun findProvider(source: String): RelayProvider? {
        return synchronized(lock) {
            providers.values.firstOrNull { it.canHandle(source) }
        }
    }

    fun allProviders(): List<RelayProvider> {
        return synchronized(lock) { providers.values.toList() }
    }

    fun getBadge(source: String, fallbackProviderId: String? = null): String? {
        val trimmed = source.trim()
        return synchronized(lock) {
            val matchedProvider = if (trimmed.isNotEmpty()) {
                providers.values.firstOrNull { it.canHandle(trimmed) && it != DirectWebRtcProvider }
            } else {
                null
            }
            val provider = matchedProvider ?: fallbackProviderId?.let { providers[it] }
            provider?.badgeLabel?.takeIf { it.isNotBlank() }
        }
    }

    fun matchAndValidate(source: String): RelayValidationResult? {
        val trimmed = source.trim()
        if (trimmed.isEmpty()) return null
        return synchronized(lock) {
            val provider = providers.values.firstOrNull { it.canHandle(trimmed) && it != DirectWebRtcProvider }
                ?: return@synchronized null
            RelayValidationResult(
                provider = provider,
                badgeLabel = provider.badgeLabel,
                errorMessage = provider.validateSource(trimmed)
            )
        }
    }

    fun hasRelayProviders(): Boolean {
        return synchronized(lock) {
            providers.values.any { it != DirectWebRtcProvider }
        }
    }

    fun getPlaceholderHint(): String {
        return synchronized(lock) {
            val examples = providers.values
                .filter { it != DirectWebRtcProvider }
                .mapNotNull { it.placeholderExample }
                .filter { it.isNotBlank() }
            if (examples.isNotEmpty()) {
                examples.joinToString(" or ")
            } else {
                "turn://user:pass@host:port"
            }
        }
    }
}

data class RelayValidationResult(
    val provider: RelayProvider,
    val badgeLabel: String,
    val errorMessage: String?
)

