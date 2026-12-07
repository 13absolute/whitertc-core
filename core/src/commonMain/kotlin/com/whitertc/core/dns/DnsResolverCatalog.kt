package com.whitertc.core.dns

import kotlinx.serialization.Serializable

@Serializable
data class DnsResolverEndpoint(
    val host: String,
    val port: Int
) {
    val label: String get() = "$host:$port"

    companion object {
        const val DEFAULT_PORT = 53

        fun parse(spec: String, defaultPort: Int = DEFAULT_PORT): DnsResolverEndpoint? {
            val trimmed = spec.trim()
            if (trimmed.isEmpty()) return null
            if (trimmed.startsWith("[")) {
                val closeBracket = trimmed.indexOf(']')
                if (closeBracket <= 1) return null
                val host = trimmed.substring(1, closeBracket)
                val portPart = trimmed.substring(closeBracket + 1)
                val port = if (portPart.startsWith(":")) {
                    portPart.substring(1).toIntOrNull() ?: return null
                } else {
                    defaultPort
                }
                return if (port in 1..65535) DnsResolverEndpoint(host, port) else null
            }
            val colonIdx = trimmed.lastIndexOf(':')
            return if (colonIdx > 0 && trimmed.indexOf(':') == colonIdx) {
                val host = trimmed.substring(0, colonIdx).trim()
                val port = trimmed.substring(colonIdx + 1).trim().toIntOrNull() ?: return null
                if (host.isNotEmpty() && port in 1..65535) DnsResolverEndpoint(host, port) else null
            } else {
                DnsResolverEndpoint(trimmed, defaultPort)
            }
        }

        fun parseList(csvOrLines: String, defaultPort: Int = DEFAULT_PORT): List<DnsResolverEndpoint> {
            return csvOrLines.split(',', '\n', ';', ' ')
                .mapNotNull { parse(it, defaultPort) }
                .distinct()
        }
    }
}

/**
 * Built-in seed catalog of geographically and operator-diverse public recursive DNS resolvers.
 * Used as an offline fallback alongside OS/DHCP resolvers and server-synced resolver updates.
 */
object DefaultDnsResolvers {
    val SEED_HOSTS: List<String> = listOf(
        // Round-robin interleaved public resolvers prioritizing high-capacity, EDNS-clean operators
        "84.200.69.80",    // DNS.WATCH #1
        "195.46.39.39",    // SafeDNS #1
        "208.67.222.222",  // OpenDNS #1
        "9.9.9.9",         // Quad9 #1
        "156.154.70.1",    // UltraDNS #1
        "8.26.56.26",      // Comodo #1
        "64.6.64.6",       // Verisign #1
        "91.239.100.100",  // UncensoredDNS #1
        "4.2.2.1",         // Level3 #1
        "77.88.8.8",       // Yandex #1
        "185.228.168.9",   // CleanBrowsing #1
        "194.242.2.2",     // Mullvad #1
        "101.101.101.101", // Quad101 #1
        "74.82.42.42",     // Hurricane Electric
        "130.59.31.248",   // SWITCH #1
        "185.222.222.222", // DNS.SB #1
        "1.1.1.1",         // Cloudflare #1
        "8.8.8.8",         // Google #1
        // Secondary operator endpoints (interleaved)
        "84.200.70.40",    // DNS.WATCH #2
        "195.46.39.40",    // SafeDNS #2
        "208.67.220.220",  // OpenDNS #2
        "149.112.112.112", // Quad9 #2
        "156.154.71.1",    // UltraDNS #2
        "8.20.247.20",     // Comodo #2
        "64.6.65.6",       // Verisign #2
        "89.233.43.71",    // UncensoredDNS #2
        "4.2.2.2",         // Level3 #2
        "77.88.8.1",       // Yandex #2
        "185.228.169.9",   // CleanBrowsing #2
        "193.19.108.2",    // LibreDNS
        "101.102.103.104", // Quad101 #2
        "130.59.31.251",   // SWITCH #2
        "45.11.45.11",     // DNS.SB #2
        "1.0.0.1",         // Cloudflare #2
        "8.8.4.4",         // Google #2
        // Additional reserve pool for live bad-slot replacement
        "208.67.222.220",  // OpenDNS #3
        "208.67.220.222",  // OpenDNS #4
        "156.154.70.5",    // UltraDNS #3
        "156.154.71.5",    // UltraDNS #4
        "9.9.9.10",        // Quad9 #3
        "149.112.112.10",  // Quad9 #4
        "4.2.2.3",         // Level3 #3
        "4.2.2.4",         // Level3 #4
        "77.88.8.88",      // Yandex #3
        "77.88.8.2",       // Yandex #4
        "185.228.168.168", // CleanBrowsing #3
        "185.228.169.168", // CleanBrowsing #4
        "45.90.28.0",      // NextDNS #1
        "45.90.30.0",      // NextDNS #2
        "194.242.2.3",     // Mullvad #2
        "76.76.19.19",     // Alternate DNS #1
        "76.223.122.150",  // Alternate DNS #2
        "94.140.14.14",    // AdGuard #1 (verified against TXT truncation in scanner)
        "94.140.15.15",    // AdGuard #2
        "76.76.2.0",       // ControlD #1
        "76.76.10.0"       // ControlD #2
    )

    fun seedEndpoints(port: Int = DnsResolverEndpoint.DEFAULT_PORT): List<DnsResolverEndpoint> =
        SEED_HOSTS.map { DnsResolverEndpoint(host = it, port = port) }

    fun mergeCandidates(
        configured: List<DnsResolverEndpoint>,
        cached: List<DnsResolverEndpoint>,
        systemResolvers: List<DnsResolverEndpoint>,
        includeSeedFallback: Boolean = true
    ): List<DnsResolverEndpoint> {
        val merged = LinkedHashSet<DnsResolverEndpoint>()
        merged.addAll(configured)
        merged.addAll(systemResolvers)
        merged.addAll(cached)
        if (includeSeedFallback) {
            merged.addAll(seedEndpoints())
        }
        return merged.toList()
    }
}
