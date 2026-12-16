package com.whitertc.core.config

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import com.whitertc.core.ipc.IpcVpnConfig
import com.whitertc.core.protocol.MimicCodecMode
import com.whitertc.core.protocol.WebRtcMimicFramer
import com.whitertc.core.provider.RelayProviderRegistry

@Serializable
data class WhiteRtcConfig(
    val serverHost: String,
    val serverPorts: List<Int> = DEFAULT_SERVER_PORTS,
    val sharedSecret: String,
    val providerType: String = PROVIDER_DIRECT_WEBRTC,
    val signalingSource: String = "",
    val parallelChannels: Int = DEFAULT_CHANNELS,
    val tunnelSubnet: String = DEFAULT_TUNNEL_SUBNET,
    val mtu: Int = WebRtcMimicFramer.RECOMMENDED_TUN_MTU,
    val name: String? = null,
    val consentTimeoutMs: Long = DEFAULT_CONSENT_TIMEOUT_MS,
    val connectionMode: String = MODE_AUTO,
    val turnHost: String? = null,
    val turnPort: Int = 3478,
    val turnUsername: String? = null,
    val turnPassword: String? = null,
    val directProbeIntervalMs: Long = DEFAULT_DIRECT_PROBE_INTERVAL_MS,
    val routingPreset: String = PRESET_ADAPTIVE,
    val fallbackOnAnyFailure: Boolean = false,
    val seamlessMigrationEnabled: Boolean = true,
    val unreachableHosts: List<String> = DEFAULT_UNREACHABLE_HOSTS,
    val reachableHosts: List<String> = DEFAULT_REACHABLE_HOSTS,
    val dnsDomain: String = "",
    val dnsResolvers: List<String> = emptyList(),
    val dnsStealthLabels: Boolean = false,
    val dnsMaxQps: Double = 0.0,
    val dnsAutoScan: Boolean = true,
    val dnsSyncUrl: String = "",
    val mimicCodecMode: MimicCodecMode = MimicCodecMode.MIXED
) {
    val serverPort: Int get() = serverPorts.firstOrNull() ?: 3478
    val directChannelCount: Int get() = if (serverPorts.size > 1) serverPorts.size else parallelChannels
    val relayChannelCount: Int get() = parallelChannels
    fun targetChannelCount(isDirect: Boolean): Int = if (isDirect) directChannelCount else relayChannelCount
    val hasDnsTunnelConfig: Boolean get() = dnsDomain.isNotBlank()

    fun toIpcVpnConfig(): IpcVpnConfig {
        val registeredProvider = RelayProviderRegistry.get(providerType)
        val isDnsMode = connectionMode.equals(MODE_DNS, ignoreCase = true) ||
            providerType.equals(PROVIDER_DNS_TUNNEL, ignoreCase = true)
        val canRelay = !isDnsMode && providerType != PROVIDER_DIRECT_WEBRTC && (
            signalingSource.isNotBlank() || (registeredProvider != null && registeredProvider.canHandle(signalingSource))
        )
        val isDirect = !isDnsMode && !connectionMode.equals(MODE_TURN, ignoreCase = true) && !canRelay
        val effectiveProvider = when {
            isDnsMode -> PROVIDER_DNS_TUNNEL
            isDirect -> PROVIDER_DIRECT_WEBRTC
            providerType != PROVIDER_DIRECT_WEBRTC && providerType.isNotBlank() -> providerType
            else -> PROVIDER_STANDARD_TURN
        }
        return IpcVpnConfig(
            serverHost = serverHost,
            serverPort = serverPort,
            serverPorts = serverPorts,
            sharedSecret = sharedSecret,
            turnHost = if (isDirect) serverHost else (turnHost ?: serverHost),
            turnPort = if (isDirect) serverPort else turnPort,
            turnPassword = turnPassword ?: "",
            vkToken = "",
            callId = if (isDirect) "direct" else "",
            tunnelSubnet = tunnelSubnet,
            mtu = mtu,
            parallelChannels = parallelChannels,
            bypassLan = false,
            isDirectWebRtc = isDirect,
            connectionMode = connectionMode.lowercase(),
            routingMode = when (connectionMode.lowercase()) {
                MODE_DIRECT -> "direct"
                MODE_TURN -> "relay"
                MODE_DNS -> "dns"
                else -> "template"
            },
            routingPreset = routingPreset,
            providerType = effectiveProvider,
            signalingSource = signalingSource,
            fallbackOnAnyFailure = fallbackOnAnyFailure,
            seamlessMigrationEnabled = seamlessMigrationEnabled,
            directProbeIntervalMs = directProbeIntervalMs,
            unreachableHosts = unreachableHosts,
            reachableHosts = reachableHosts,
            dnsDomain = dnsDomain,
            dnsResolvers = dnsResolvers,
            dnsStealthLabels = dnsStealthLabels,
            dnsMaxQps = dnsMaxQps,
            dnsAutoScan = dnsAutoScan,
            dnsSyncUrl = dnsSyncUrl
        )
    }

    fun toJson(): String {
        return configJson.encodeToString(this)
    }

    fun toUrl(includeNameFragment: Boolean = true): String {
        val queryParts = mutableListOf<String>()
        if (serverPorts != DEFAULT_SERVER_PORTS) {
            queryParts.add("ports=${serverPorts.joinToString(",")}")
        }
        queryParts.add("secret=${urlEncode(sharedSecret)}")
        if (providerType != PROVIDER_DIRECT_WEBRTC) {
            queryParts.add("provider=${urlEncode(providerType)}")
        }
        if (signalingSource.isNotBlank()) {
            queryParts.add("signaling=${urlEncode(signalingSource)}")
        }
        if (parallelChannels != DEFAULT_CHANNELS) {
            queryParts.add("channels=$parallelChannels")
        }
        if (mtu != WebRtcMimicFramer.RECOMMENDED_TUN_MTU) {
            queryParts.add("mtu=$mtu")
        }
        if (connectionMode != MODE_AUTO) {
            queryParts.add("mode=${urlEncode(connectionMode)}")
        }
        if (routingPreset != PRESET_ADAPTIVE) {
            queryParts.add("preset=${urlEncode(routingPreset)}")
        }
        if (fallbackOnAnyFailure) {
            queryParts.add("fallback_all=1")
        }
        if (!seamlessMigrationEnabled) {
            queryParts.add("seamless=0")
        }
        if (!turnHost.isNullOrBlank()) {
            queryParts.add("turnHost=${urlEncode(turnHost)}")
            if (turnPort != 3478) queryParts.add("turnPort=$turnPort")
            if (!turnUsername.isNullOrBlank()) queryParts.add("turnUser=${urlEncode(turnUsername)}")
            if (!turnPassword.isNullOrBlank()) queryParts.add("turnPass=${urlEncode(turnPassword)}")
        }
        if (dnsDomain.isNotBlank()) {
            queryParts.add("dns_domain=${urlEncode(dnsDomain)}")
            if (dnsResolvers.isNotEmpty()) {
                queryParts.add("dns_resolvers=${urlEncode(dnsResolvers.joinToString(","))}")
            }
            if (dnsStealthLabels) queryParts.add("dns_stealth=1")
            if (dnsMaxQps > 0.0) queryParts.add("dns_max_qps=$dnsMaxQps")
            if (!dnsAutoScan) queryParts.add("dns_auto_scan=0")
            if (dnsSyncUrl.isNotBlank()) queryParts.add("dns_sync=${urlEncode(dnsSyncUrl)}")
        }

        val base = "$SCHEME://$serverHost:$serverPort?${queryParts.joinToString("&")}"
        return if (includeNameFragment && !name.isNullOrBlank()) {
            "$base#${urlEncode(name)}"
        } else {
            base
        }
    }

    @OptIn(ExperimentalEncodingApi::class)
    fun toBase64Url(includeNameFragment: Boolean = true): String {
        val jsonBytes = toJson().encodeToByteArray()
        val base64 = Base64.UrlSafe.encode(jsonBytes)
        val base = "$SCHEME://$base64"
        return if (includeNameFragment && !name.isNullOrBlank()) {
            "$base#${urlEncode(name)}"
        } else {
            base
        }
    }

    companion object {
        const val SCHEME = "white"
        const val PROVIDER_DIRECT_WEBRTC = "direct_webrtc"
        const val PROVIDER_STANDARD_TURN = "standard_turn"
        const val PROVIDER_VK_CALLS = "vk_calls"
        const val PROVIDER_DNS_TUNNEL = "dns_tunnel"
        const val MODE_AUTO = "auto"
        const val MODE_DIRECT = "direct"
        const val MODE_TURN = "turn"
        const val MODE_DNS = "dns"
        const val PRESET_ADAPTIVE = "adaptive"
        const val PRESET_DIRECT_ONLY = "direct"
        const val PRESET_RELAY_ONLY = "relay"
        const val PRESET_CUSTOM = "custom"
        const val DEFAULT_CHANNELS = 8
        const val DEFAULT_TUNNEL_SUBNET = "10.8.0.0/24"
        val DEFAULT_SERVER_PORTS = listOf(3478, 7882) + (50001..50022).toList()
        /** RFC 7675 Section 5.1: If 30 seconds pass without STUN Consent confirmation, consent expires. */
        const val DEFAULT_CONSENT_TIMEOUT_MS = 30_000L
        /** Periodic probe interval to detect if direct VPS connectivity has recovered while on TURN fallback. */
        const val DEFAULT_DIRECT_PROBE_INTERVAL_MS = 15_000L
        val DEFAULT_UNREACHABLE_HOSTS = listOf("connectivitycheck.gstatic.com", "google.com", "captive.apple.com")
        val DEFAULT_REACHABLE_HOSTS = listOf("vk.com", "yandex.ru", "gosuslugi.ru")

        val configJson = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
            prettyPrint = false
        }

        fun sample(): WhiteRtcConfig = WhiteRtcConfig(
            serverHost = "127.0.0.1",
            serverPorts = DEFAULT_SERVER_PORTS,
            sharedSecret = "whitertc-secret-key-32b-long!!",
            name = "Sample Node"
        )

        fun fromJson(jsonStr: String): WhiteRtcConfig {
            return configJson.decodeFromString(jsonStr)
        }

        @OptIn(ExperimentalEncodingApi::class)
        fun fromUrl(rawUrl: String): WhiteRtcConfig {
            val trimmed = rawUrl.trim()
            val lower = trimmed.lowercase()
            val schemePrefix = when {
                lower.startsWith("white://") -> "white://"
                else -> throw IllegalArgumentException(
                    "Invalid WhiteRTC URL scheme. Expected starting with 'white://': $trimmed"
                )
            }

            val withoutScheme = trimmed.substring(schemePrefix.length)
            val fragmentIndex = withoutScheme.indexOf('#')
            val fragmentName = if (fragmentIndex >= 0) {
                urlDecode(withoutScheme.substring(fragmentIndex + 1)).trim().ifBlank { null }
            } else null

            val body = if (fragmentIndex >= 0) withoutScheme.substring(0, fragmentIndex) else withoutScheme

            // 1. Try decoding as Base64 JSON
            if (!body.contains("?") && !body.contains(":") && body.length > 10) {
                try {
                    val decodedBytes = Base64.UrlSafe.decode(body)
                    val parsed = fromJson(decodedBytes.decodeToString())
                    return if (fragmentName != null && parsed.name == null) {
                        parsed.copy(name = fragmentName)
                    } else {
                        parsed
                    }
                } catch (_: Exception) {
                    // Fallback to standard URL parsing
                }
            }

            // 2. Parse standard URL with Host, Port and Query params
            val questionIdx = body.indexOf('?')
            val hostAndPort = if (questionIdx >= 0) body.substring(0, questionIdx) else body
            val queryString = if (questionIdx >= 0) body.substring(questionIdx + 1) else ""

            val host: String
            val port: Int
            if (hostAndPort.contains(":")) {
                val parts = hostAndPort.split(":", limit = 2)
                host = parts[0].trim()
                port = parts[1].trim().toIntOrNull() ?: 3478
            } else {
                host = hostAndPort.trim()
                port = 3478
            }

            val queryParams = parseQueryParams(queryString)

            val parsedPorts = queryParams["ports"]?.let { parsePorts(it) }
                ?: (if (port != 3478) listOf(port) + DEFAULT_SERVER_PORTS.drop(1) else DEFAULT_SERVER_PORTS)

            val secret = queryParams["secret"] ?: ""
            val provider = queryParams["provider"] ?: PROVIDER_DIRECT_WEBRTC
            val signaling = queryParams["signaling"] ?: ""
            val channels = queryParams["channels"]?.toIntOrNull() ?: DEFAULT_CHANNELS
            val subnet = queryParams["subnet"] ?: DEFAULT_TUNNEL_SUBNET
            val mtu = queryParams["mtu"]?.toIntOrNull() ?: WebRtcMimicFramer.RECOMMENDED_TUN_MTU
            val mode = queryParams["mode"] ?: MODE_AUTO
            val preset = queryParams["preset"] ?: when (mode) {
                MODE_DIRECT -> PRESET_DIRECT_ONLY
                MODE_TURN -> PRESET_RELAY_ONLY
                else -> PRESET_ADAPTIVE
            }
            val fallbackAll = queryParams["fallback_all"] == "1" || queryParams["fallback_all"] == "true"
            val seamless = queryParams["seamless"] != "0" && queryParams["seamless"] != "false"
            val turnH = queryParams["turnHost"]
            val turnP = queryParams["turnPort"]?.toIntOrNull() ?: 3478
            val turnU = queryParams["turnUser"]
            val turnPass = queryParams["turnPass"]
            val dnsDom = queryParams["dns_domain"] ?: ""
            val dnsRes = queryParams["dns_resolvers"]
                ?.split(",")
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?: emptyList()
            val dnsStealth = queryParams["dns_stealth"] == "1" || queryParams["dns_stealth"] == "true"
            val dnsQps = queryParams["dns_max_qps"]?.toDoubleOrNull() ?: 0.0
            val dnsAuto = queryParams["dns_auto_scan"] != "0" && queryParams["dns_auto_scan"] != "false"
            val dnsSync = queryParams["dns_sync"] ?: ""

            val effectiveName = fragmentName ?: queryParams["name"]?.ifBlank { null }

            return WhiteProxyConfig(
                serverHost = host,
                serverPorts = parsedPorts,
                sharedSecret = secret,
                providerType = provider,
                signalingSource = signaling,
                parallelChannels = channels,
                tunnelSubnet = subnet,
                mtu = mtu,
                name = effectiveName,
                connectionMode = mode,
                turnHost = turnH,
                turnPort = turnP,
                turnUsername = turnU,
                turnPassword = turnPass,
                routingPreset = preset,
                fallbackOnAnyFailure = fallbackAll,
                seamlessMigrationEnabled = seamless,
                dnsDomain = dnsDom,
                dnsResolvers = dnsRes,
                dnsStealthLabels = dnsStealth,
                dnsMaxQps = dnsQps,
                dnsAutoScan = dnsAuto,
                dnsSyncUrl = dnsSync
            )
        }

        fun parsePorts(portsSpec: String): List<Int> {
            val result = mutableListOf<Int>()
            val tokens = portsSpec.split(",")
            for (token in tokens) {
                val trimmed = token.trim()
                if (trimmed.isEmpty()) continue
                if (trimmed.contains("-")) {
                    val rangeParts = trimmed.split("-", limit = 2)
                    val start = rangeParts[0].trim().toIntOrNull()
                    val end = rangeParts[1].trim().toIntOrNull()
                    if (start != null && end != null && start <= end) {
                        for (p in start..end) {
                            result.add(p)
                        }
                    }
                } else {
                    trimmed.toIntOrNull()?.let { result.add(it) }
                }
            }
            return if (result.isNotEmpty()) result else listOf(3478)
        }

        private fun parseQueryParams(query: String): Map<String, String> {
            if (query.isBlank()) return emptyMap()
            val map = mutableMapOf<String, String>()
            val pairs = query.split("&")
            for (pair in pairs) {
                if (pair.isBlank()) continue
                val eqIdx = pair.indexOf('=')
                if (eqIdx > 0) {
                    val key = pair.substring(0, eqIdx).trim()
                    val value = urlDecode(pair.substring(eqIdx + 1).trim())
                    map[key] = value
                } else {
                    map[pair.trim()] = ""
                }
            }
            return map
        }

        private fun urlEncode(value: String): String {
            val sb = StringBuilder()
            val bytes = value.encodeToByteArray()
            for (b in bytes) {
                val c = b.toInt() and 0xFF
                if ((c in 'a'.code..'z'.code) || (c in 'A'.code..'Z'.code) || (c in '0'.code..'9'.code) ||
                    c == '-'.code || c == '_'.code || c == '.'.code || c == '~'.code) {
                    sb.append(c.toChar())
                } else {
                    sb.append('%')
                    val hex = c.toString(16).uppercase()
                    if (hex.length == 1) sb.append('0')
                    sb.append(hex)
                }
            }
            return sb.toString()
        }

        private fun urlDecode(value: String): String {
            val bytes = mutableListOf<Byte>()
            var i = 0
            while (i < value.length) {
                when (val c = value[i]) {
                    '+' -> {
                        bytes.add(' '.code.toByte())
                        i++
                    }
                    '%' -> {
                        if (i + 2 < value.length) {
                            val hex = value.substring(i + 1, i + 3)
                            val byteVal = hex.toIntOrNull(16)
                            if (byteVal != null) {
                                bytes.add(byteVal.toByte())
                                i += 3
                                continue
                            }
                        }
                        bytes.add('%'.code.toByte())
                        i++
                    }
                    else -> {
                        bytes.addAll(c.toString().encodeToByteArray().toList())
                        i++
                    }
                }
            }
            return bytes.toByteArray().decodeToString()
        }
    }
}

typealias WhiteProxyConfig = WhiteRtcConfig
