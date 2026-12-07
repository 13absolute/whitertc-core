package com.whitertc.server.config

import java.io.File
import java.net.HttpURLConnection
import java.net.URI
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.slf4j.LoggerFactory
import com.whitertc.core.protocol.WebRtcMimicFramer

@Serializable
data class ServerJsonConfig(
    val publicHost: String? = null,
    val listenPorts: List<Int>? = null,
    val portRanges: List<String>? = null,
    val sharedSecret: String? = null,
    val stunSecret: String? = null,
    val coreSecret: String? = null,
    val tunInterface: String? = null,
    val serverTunIp: String? = null,
    val clientTunSubnet: String? = null,
    val mtu: Int? = null,
    val httpPort: Int? = null,
    val httpHost: String? = null,
    val workerThreads: Int? = null,
    val sessionInactivityTimeoutMs: Long? = null,
    val devMode: Boolean? = null,
    val devLogPath: String? = null,
    val dnsEnabled: Boolean? = null,
    val dnsPort: Int? = null,
    val dnsDomain: String? = null,
    val dnsEnableTcp: Boolean? = null
)

data class ServerConfig(
    val publicHost: String = resolvePublicHost(null),
    val listenPorts: List<Int> = parseListenPorts(),
    val listenPort: Int = listenPorts.firstOrNull() ?: 3478,
    val tunInterface: String = System.getenv("WHITE_PROXY_TUN_IFACE") ?: "tun0",
    val serverTunIp: String = System.getenv("WHITE_PROXY_SERVER_IP") ?: "10.8.0.1",
    val clientTunSubnet: String = System.getenv("WHITE_PROXY_SUBNET") ?: "10.8.0.0/24",
    val sharedSecret: String = System.getenv("WHITE_PROXY_SECRET") ?: "whitertc-secret-key-32b-long!!",
    val stunSecret: String = System.getenv("WHITE_PROXY_STUN_SECRET") ?: sharedSecret,
    val coreSecret: String = System.getenv("WHITE_PROXY_CORE_SECRET") ?: stunSecret,
    val mtu: Int = System.getenv("WHITE_PROXY_MTU")?.toIntOrNull() ?: WebRtcMimicFramer.RECOMMENDED_TUN_MTU,
    val workerThreads: Int = Runtime.getRuntime().availableProcessors(),
    val sessionInactivityTimeoutMs: Long = 60_000L,
    val devMode: Boolean = System.getenv("WHITE_PROXY_DEV_MODE")?.lowercase() in listOf("true", "1", "yes"),
    val devLogPath: String = System.getenv("WHITE_PROXY_DEV_LOG") ?: "/opt/whitertc/data/dev.log",
    val httpPort: Int = System.getenv("WHITE_PROXY_HTTP_PORT")?.toIntOrNull() ?: 8089,
    val httpHost: String = System.getenv("WHITE_PROXY_HTTP_HOST") ?: (if (devMode) "0.0.0.0" else "127.0.0.1"),
    val dnsDomain: String = System.getenv("WHITE_PROXY_DNS_DOMAIN")?.trim().orEmpty(),
    val dnsEnabled: Boolean = (System.getenv("WHITE_PROXY_DNS_ENABLED")?.lowercase() in listOf("true", "1", "yes")) || dnsDomain.isNotBlank(),
    val dnsPort: Int = System.getenv("WHITE_PROXY_DNS_PORT")?.toIntOrNull() ?: 53,
    val dnsEnableTcp: Boolean = System.getenv("WHITE_PROXY_DNS_TCP")?.lowercase() !in listOf("false", "0", "no")
) {
    constructor(
        listenPort: Int,
        publicHost: String = resolvePublicHost(null),
        tunInterface: String = System.getenv("WHITE_PROXY_TUN_IFACE") ?: "tun0",
        serverTunIp: String = System.getenv("WHITE_PROXY_SERVER_IP") ?: "10.8.0.1",
        clientTunSubnet: String = System.getenv("WHITE_PROXY_SUBNET") ?: "10.8.0.0/24",
        sharedSecret: String = System.getenv("WHITE_PROXY_SECRET") ?: "whitertc-secret-key-32b-long!!",
        stunSecret: String = System.getenv("WHITE_PROXY_STUN_SECRET") ?: sharedSecret,
        coreSecret: String = System.getenv("WHITE_PROXY_CORE_SECRET") ?: stunSecret,
        mtu: Int = System.getenv("WHITE_PROXY_MTU")?.toIntOrNull() ?: WebRtcMimicFramer.RECOMMENDED_TUN_MTU,
        workerThreads: Int = Runtime.getRuntime().availableProcessors(),
        sessionInactivityTimeoutMs: Long = 60_000L,
        devMode: Boolean = System.getenv("WHITE_PROXY_DEV_MODE")?.lowercase() in listOf("true", "1", "yes"),
        devLogPath: String = System.getenv("WHITE_PROXY_DEV_LOG") ?: "/opt/whitertc/data/dev.log",
        httpPort: Int = System.getenv("WHITE_PROXY_HTTP_PORT")?.toIntOrNull() ?: 8089,
        httpHost: String = System.getenv("WHITE_PROXY_HTTP_HOST") ?: (if (devMode) "0.0.0.0" else "127.0.0.1")
    ) : this(
        publicHost = publicHost,
        listenPorts = listOf(listenPort),
        listenPort = listenPort,
        tunInterface = tunInterface,
        serverTunIp = serverTunIp,
        clientTunSubnet = clientTunSubnet,
        sharedSecret = sharedSecret,
        stunSecret = stunSecret,
        coreSecret = coreSecret,
        mtu = mtu,
        workerThreads = workerThreads,
        sessionInactivityTimeoutMs = sessionInactivityTimeoutMs,
        httpPort = httpPort,
        httpHost = httpHost
    )

    companion object {
        private val logger = LoggerFactory.getLogger(ServerConfig::class.java)

        val DEFAULT_PORTS: List<Int> = listOf(3478, 7882) + (50001..50022).toList()

        val jsonFormat: Json = Json {
            ignoreUnknownKeys = true
            prettyPrint = true
            isLenient = true
        }

        fun parsePortExpression(expr: String): List<Int> {
            return expr.split(",")
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .flatMap { item ->
                    if (item.contains("-")) {
                        val parts = item.split("-").map { it.trim() }
                        val start = parts.getOrNull(0)?.toIntOrNull()
                        val end = parts.getOrNull(1)?.toIntOrNull()
                        if (start != null && end != null && start in 1..65535 && end in 1..65535 && start <= end) {
                            start..end
                        } else emptyList()
                    } else {
                        val p = item.toIntOrNull()
                        if (p != null && p in 1..65535) listOf(p) else emptyList()
                    }
                }
        }

        fun parseListenPorts(): List<Int> {
            val envPorts = System.getenv("WHITE_PROXY_PORTS")
            if (!envPorts.isNullOrBlank()) {
                val parsed = parsePortExpression(envPorts)
                if (parsed.isNotEmpty()) return parsed.distinct()
            }
            val singlePort = System.getenv("WHITE_PROXY_PORT")?.toIntOrNull()
            return if (singlePort != null) {
                (listOf(singlePort) + DEFAULT_PORTS).distinct()
            } else {
                DEFAULT_PORTS
            }
        }

        fun load(args: Array<String> = emptyArray()): ServerConfig {
            var explicitConfigPath: String? = null
            for (i in args.indices) {
                val arg = args[i]
                when {
                    arg == "--config" || arg == "-c" -> {
                        explicitConfigPath = args.getOrNull(i + 1)
                    }
                    arg.startsWith("--config=") -> {
                        explicitConfigPath = arg.substringAfter("--config=")
                    }
                    arg.startsWith("-c=") -> {
                        explicitConfigPath = arg.substringAfter("-c=")
                    }
                }
            }

            val candidateFiles = mutableListOf<File>()
            if (!explicitConfigPath.isNullOrBlank()) {
                candidateFiles.add(File(explicitConfigPath))
            }

            val envConfig = System.getenv("WHITE_PROXY_CONFIG")
            if (!envConfig.isNullOrBlank()) {
                candidateFiles.add(File(envConfig))
            }

            candidateFiles.add(File("./config.json"))
            candidateFiles.add(File("/opt/whitertc/config.json"))
            candidateFiles.add(File("/etc/whitertc/config.json"))

            val configFile = candidateFiles.firstOrNull { it.exists() && it.isFile }
            val isDevArg = args.contains("--dev")
            val devLogArg = args.firstOrNull { it.startsWith("--dev-log=") }?.substringAfter("--dev-log=")

            val baseConfig = if (configFile != null) {
                logger.info("Found server JSON config file: {}", configFile.absolutePath)
                try {
                    val content = configFile.readText(Charsets.UTF_8)
                    val json = jsonFormat.decodeFromString<ServerJsonConfig>(content)
                    from(json)
                } catch (e: Exception) {
                    logger.error("Failed to parse config file ${configFile.absolutePath}: ${e.message}. Falling back to defaults.", e)
                    ServerConfig()
                }
            } else {
                logger.info("No config.json found at search paths. Using environment variables and built-in defaults.")
                ServerConfig()
            }

            return baseConfig.copy(
                devMode = if (isDevArg) true else baseConfig.devMode,
                devLogPath = devLogArg ?: baseConfig.devLogPath
            )
        }

        fun from(json: ServerJsonConfig): ServerConfig {
            val combinedPorts = mutableListOf<Int>()
            json.listenPorts?.let { combinedPorts.addAll(it) }
            json.portRanges?.forEach { rangeExpr ->
                combinedPorts.addAll(parsePortExpression(rangeExpr))
            }

            val envPorts = System.getenv("WHITE_PROXY_PORTS")
            if (combinedPorts.isEmpty() && !envPorts.isNullOrBlank()) {
                combinedPorts.addAll(parsePortExpression(envPorts))
            }

            val resolvedPorts = if (combinedPorts.isNotEmpty()) {
                combinedPorts.distinct().sorted()
            } else {
                parseListenPorts()
            }

            val sharedSecret = json.sharedSecret
                ?: System.getenv("WHITE_PROXY_SECRET")
                ?: "whitertc-secret-key-32b-long!!"

            val stunSecret = json.stunSecret
                ?: System.getenv("WHITE_PROXY_STUN_SECRET")
                ?: sharedSecret

            val coreSecret = json.coreSecret
                ?: System.getenv("WHITE_PROXY_CORE_SECRET")
                ?: stunSecret

            val publicHost = resolvePublicHost(json.publicHost)

            val tunInterface = json.tunInterface
                ?: System.getenv("WHITE_PROXY_TUN_IFACE")
                ?: "tun0"

            val serverTunIp = json.serverTunIp
                ?: System.getenv("WHITE_PROXY_SERVER_IP")
                ?: "10.8.0.1"

            val clientTunSubnet = json.clientTunSubnet
                ?: System.getenv("WHITE_PROXY_SUBNET")
                ?: "10.8.0.0/24"

            val mtu = json.mtu
                ?: System.getenv("WHITE_PROXY_MTU")?.toIntOrNull()
                ?: 1280

            val workerThreads = json.workerThreads
                ?: Runtime.getRuntime().availableProcessors()

            val sessionInactivityTimeoutMs = json.sessionInactivityTimeoutMs
                ?: 60_000L

            val httpPort = json.httpPort
                ?: System.getenv("WHITE_PROXY_HTTP_PORT")?.toIntOrNull()
                ?: 8089

            val devMode = json.devMode
                ?: (System.getenv("WHITE_PROXY_DEV_MODE")?.lowercase() in listOf("true", "1", "yes"))

            val httpHost = json.httpHost
                ?: System.getenv("WHITE_PROXY_HTTP_HOST")
                ?: (if (devMode) "0.0.0.0" else "127.0.0.1")

            val devLogPath = json.devLogPath
                ?: System.getenv("WHITE_PROXY_DEV_LOG")
                ?: "/opt/whitertc/data/dev.log"

            val dnsDomain = (json.dnsDomain ?: System.getenv("WHITE_PROXY_DNS_DOMAIN") ?: "").trim()
            val dnsEnabled = json.dnsEnabled
                ?: ((System.getenv("WHITE_PROXY_DNS_ENABLED")?.lowercase() in listOf("true", "1", "yes")) || dnsDomain.isNotBlank())
            val dnsPort = json.dnsPort
                ?: System.getenv("WHITE_PROXY_DNS_PORT")?.toIntOrNull()
                ?: 53
            val dnsEnableTcp = json.dnsEnableTcp
                ?: (System.getenv("WHITE_PROXY_DNS_TCP")?.lowercase() !in listOf("false", "0", "no"))

            return ServerConfig(
                publicHost = publicHost,
                listenPorts = resolvedPorts,
                listenPort = resolvedPorts.firstOrNull() ?: 3478,
                tunInterface = tunInterface,
                serverTunIp = serverTunIp,
                clientTunSubnet = clientTunSubnet,
                sharedSecret = sharedSecret,
                stunSecret = stunSecret,
                coreSecret = coreSecret,
                mtu = mtu,
                workerThreads = workerThreads,
                sessionInactivityTimeoutMs = sessionInactivityTimeoutMs,
                httpPort = httpPort,
                httpHost = httpHost,
                devMode = devMode,
                devLogPath = devLogPath,
                dnsDomain = dnsDomain,
                dnsEnabled = dnsEnabled,
                dnsPort = dnsPort,
                dnsEnableTcp = dnsEnableTcp
            )
        }

        fun resolvePublicHost(explicitHost: String?): String {
            if (!explicitHost.isNullOrBlank()) return explicitHost.trim()
            val envHost = System.getenv("WHITE_PROXY_PUBLIC_HOST") ?: System.getenv("PUBLIC_HOST")
            if (!envHost.isNullOrBlank()) return envHost.trim()
            return tryDetectPublicIp() ?: "127.0.0.1"
        }

        private fun tryDetectPublicIp(): String? {
            val providers = listOf(
                "https://api.ipify.org",
                "https://ifconfig.me/ip",
                "https://icanhazip.com"
            )
            for (urlStr in providers) {
                try {
                    val url = URI(urlStr).toURL()
                    val conn = url.openConnection() as HttpURLConnection
                    conn.connectTimeout = 1500
                    conn.readTimeout = 1500
                    conn.requestMethod = "GET"
                    if (conn.responseCode == 200) {
                        val ip = conn.inputStream.bufferedReader().use { it.readText() }.trim()
                        if (ip.isNotEmpty() && ip.length <= 45 && !ip.contains(" ") && !ip.contains("<")) {
                            logger.info("Auto-detected public IP: {}", ip)
                            return ip
                        }
                    }
                } catch (_: Exception) {
                    // Try next provider
                }
            }
            return null
        }

        fun generateDefaultJson(): String {
            val sample = ServerJsonConfig(
                publicHost = null,
                listenPorts = DEFAULT_PORTS,
                portRanges = listOf("50001-50006"),
                sharedSecret = "whitertc-secret-key-32b-long!!",
                stunSecret = "whitertc-secret-key-32b-long!!",
                coreSecret = "WhiteRtcWebRtcStunPasswordDefault2026",
                tunInterface = "tun0",
                serverTunIp = "10.8.0.1",
                clientTunSubnet = "10.8.0.0/24",
                mtu = 1280,
                httpPort = 8089,
                httpHost = "127.0.0.1",
                workerThreads = Runtime.getRuntime().availableProcessors(),
                sessionInactivityTimeoutMs = 60_000L
            )
            return jsonFormat.encodeToString(sample)
        }
    }
}

