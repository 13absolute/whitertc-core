package com.whitertc.core.provider

import com.whitertc.core.turn.ResolvedTurnSession

/**
 * Built-in provider for standard RFC 5766 TURN relays (Coturn, cloud relays, private servers).
 * Accepts turn://[username:password@]host[:port] URLs.
 */
object StandardTurnRelayProvider : RelayProvider {
    override val providerId: String = "standard_turn"
    override val displayName: String = "TURN RFC 5766"
    override val badgeLabel: String = "+TURN"
    override val pacingProfile: RelayPacingProfile = RelayPacingProfile.StandardTurn
    override val probeEndpoints: List<ProbeTarget> = emptyList()
    override val placeholderExample: String = "turn://user:pass@host:port"

    override fun canHandle(source: String): Boolean {
        return source.startsWith("turn:", ignoreCase = true) ||
                source.startsWith("turns:", ignoreCase = true)
    }

    override fun validateSource(source: String): String? {
        val cleanUrl = source.removePrefix("turn:").removePrefix("turns:").removePrefix("//")
        val hostPortPart = cleanUrl.split("@").lastOrNull()?.substringBefore('/')
        val host = hostPortPart?.substringBefore(':')?.trim()
        if (host.isNullOrBlank()) {
            return "TURN host address not specified (turn://[user:pass@]host[:port])"
        }
        if (hostPortPart.contains(':')) {
            val portStr = hostPortPart.substringAfter(':').trim()
            val port = portStr.toIntOrNull()
            if (port == null || port !in 1..65535) {
                return "Invalid TURN port (1-65535)"
            }
        }
        return null
    }

    override suspend fun resolve(
        source: String,
        count: Int,
        onProgress: (resolvedCount: Int, total: Int, stage: String) -> Unit
    ): List<ResolvedTurnSession> {
        val targetCount = count.coerceIn(1, 16)
        val cleanUrl = source.removePrefix("turn:").removePrefix("turns:").removePrefix("//")
        val userInfoAndHost = cleanUrl.split("@")
        val (username, password) = if (userInfoAndHost.size > 1) {
            val userPass = userInfoAndHost[0].split(":")
            userPass.getOrElse(0) { "" } to userPass.getOrElse(1) { "" }
        } else {
            "" to ""
        }
        val hostPort = userInfoAndHost.last().split(":")
        val host = hostPort.getOrElse(0) { "127.0.0.1" }
        val port = hostPort.getOrNull(1)?.toIntOrNull() ?: 3478

        val session = ResolvedTurnSession(
            callId = "std_turn_$host",
            username = username,
            password = password,
            turnUrls = listOf("turn:$host:$port"),
            stunUrls = listOf("stun:$host:$port"),
            primaryTurnAddress = host to port
        )
        return List(targetCount) { session }
    }
}
