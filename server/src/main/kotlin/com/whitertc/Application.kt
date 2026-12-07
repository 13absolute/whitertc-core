package com.whitertc

import java.io.File
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.call
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.request.receiveStream
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondOutputStream
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import com.whitertc.core.dns.DnsDomain
import com.whitertc.core.rpc.CoreRpcRequest
import com.whitertc.core.rpc.CoreRpcResponse
import com.whitertc.server.config.ServerConfig
import com.whitertc.server.net.DnsServer
import com.whitertc.server.net.TurnEpollServer
import com.whitertc.server.router.DnsDataplaneAdapter
import com.whitertc.server.router.TurnDataplaneRouter
import com.whitertc.server.session.ClientSessionManager
import com.whitertc.server.test.TwampUdpReflector
import com.whitertc.server.tun.LinuxNetworkSetup
import com.whitertc.server.tun.LinuxTunDevice
import com.whitertc.server.tun.TunDevice
import com.whitertc.server.tun.VirtualLoopbackTun
import org.slf4j.LoggerFactory

private val logger = LoggerFactory.getLogger("WhiteRtcServer")

fun main(args: Array<String>) {
    if (args.contains("--init-config")) {
        val targetPath = args.getOrNull(args.indexOf("--init-config") + 1) ?: "./config.json"
        File(targetPath).writeText(ServerConfig.generateDefaultJson(), Charsets.UTF_8)
        println("Generated default configuration template at $targetPath")
        return
    }

    val config = ServerConfig.load(args)
    logger.info("Starting WhiteRTC Server on ${config.listenPorts.size} ports: ${config.listenPorts.joinToString(", ")} (MTU: ${config.mtu}, HTTP port: ${config.httpPort}, DevMode: ${config.devMode}${if (config.devMode) " -> ${config.devLogPath}" else ""})")
    val secretBytes = config.sharedSecret.toByteArray(Charsets.UTF_8).copyOf(32)

    val tunDevice: TunDevice = try {
        val dev = LinuxTunDevice.open(config.tunInterface)
        LinuxNetworkSetup.configureTunAndNat(
            interfaceName = config.tunInterface,
            serverIpWithCidr = "${config.serverTunIp}/24",
            clientSubnet = config.clientTunSubnet,
            mtu = config.mtu
        )
        dev
    } catch (e: Exception) {
        logger.warn("Could not open Linux /dev/net/tun (${e.message}). Falling back to VirtualLoopbackTun.")
        VirtualLoopbackTun(config.tunInterface)
    }

    val sessionManager = ClientSessionManager(secretBytes, configuredPorts = config.listenPorts)
    val router = TurnDataplaneRouter(config, tunDevice, sessionManager)
    router.start()

    val epollServer = TurnEpollServer(
        listenPorts = config.listenPorts,
        workerThreads = config.workerThreads
    )
    epollServer.start { ctx, msg ->
        router.processInboundPacket(ctx, msg)
    }

    var dnsServer: DnsServer? = null
    if (config.dnsEnabled && config.dnsDomain.isNotBlank()) {
        try {
            val dnsDomain = DnsDomain(config.dnsDomain)
            val dnsAdapter = DnsDataplaneAdapter(dnsDomain, sessionManager, router)
            dnsServer = DnsServer(
                listenPort = config.dnsPort,
                enableTcp = config.dnsEnableTcp,
                workerThreads = config.workerThreads
            ).apply {
                start { queryBytes -> dnsAdapter.processDnsQuery(queryBytes) }
            }
            logger.info(
                "DNS tunnel listener active on port {} for domain {}",
                dnsServer.actualUdpPort,
                dnsDomain.normalized
            )
        } catch (e: Exception) {
            logger.error("Failed to start DNS tunnel listener on port ${config.dnsPort}: ${e.message}", e)
        }
    }

    var ktorServer: io.ktor.server.engine.EmbeddedServer<*, *>? = null
    var twampReflector: TwampUdpReflector? = null

    if (config.devMode) {
        twampReflector = TwampUdpReflector(8625).apply { start() }
    }

    Runtime.getRuntime().addShutdownHook(Thread {
        logger.info("Shutting down WhiteRTC server...")
        try { twampReflector?.close() } catch (_: Exception) {}
        try { ktorServer?.stop(1000, 2000) } catch (_: Exception) {}
        try { dnsServer?.close() } catch (_: Exception) {}
        epollServer.close()
        router.close()
    })

    try {
        val server = embeddedServer(Netty, port = config.httpPort, host = config.httpHost) {
            routing {
                if (config.devMode) {
                    get("/speedtest/download") {
                        val sizeMb = call.request.queryParameters["sizeMb"]?.toIntOrNull()?.coerceIn(1, 100) ?: 10
                        val totalBytes = sizeMb.toLong() * 1024L * 1024L
                        val chunk = ByteArray(64 * 1024)
                        call.response.headers.append(HttpHeaders.ContentLength, totalBytes.toString())
                        call.respondOutputStream(
                            contentType = ContentType.Application.OctetStream,
                            status = HttpStatusCode.OK
                        ) {
                            var written = 0L
                            while (written < totalBytes) {
                                val toWrite = minOf(chunk.size.toLong(), totalBytes - written).toInt()
                                write(chunk, 0, toWrite)
                                written += toWrite
                                flush()
                            }
                        }
                    }
                    post("/speedtest/upload") {
                        val contentLength = call.request.headers[HttpHeaders.ContentLength]?.toLongOrNull() ?: Long.MAX_VALUE
                        val startNs = System.nanoTime()
                        var totalBytes = 0L
                        val buffer = ByteArray(64 * 1024)
                        val stream = call.receiveStream()
                        while (totalBytes < contentLength) {
                            val toRead = minOf(buffer.size.toLong(), contentLength - totalBytes).toInt()
                            val read = stream.read(buffer, 0, toRead)
                            if (read < 0) break
                            totalBytes += read
                        }
                        val elapsedSec = maxOf(0.0001, (System.nanoTime() - startNs) / 1_000_000_000.0)
                        val mbps = (totalBytes * 8.0) / (elapsedSec * 1_000_000.0)
                        logger.info("[SPEEDTEST] Upload test complete: totalBytes={} in {}s -> {} Mbps", totalBytes, "%.3f".format(elapsedSec), "%.2f".format(mbps))
                        call.respondText(
                            """{"bytes":$totalBytes,"durationSec":$elapsedSec,"mbps":$mbps}""",
                            ContentType.Application.Json
                        )
                    }
                }
                post("/core/rpc") {
                    val adminSecretHeader = call.request.headers["X-Core-Secret"]
                    if (adminSecretHeader != config.coreSecret && adminSecretHeader != config.stunSecret && adminSecretHeader != config.sharedSecret) {
                        val err = CoreRpcResponse.Error("Unauthorized: invalid X-Core-Secret")
                        call.respondText(Json.encodeToString<CoreRpcResponse>(err), ContentType.Application.Json, HttpStatusCode.Unauthorized)
                        return@post
                    }

                    val bodyText = call.receiveText()
                    val request = runCatching {
                        Json.decodeFromString<CoreRpcRequest>(bodyText)
                    }.getOrElse { e ->
                        val err = CoreRpcResponse.Error("Malformed RPC request: ${e.message}")
                        call.respondText(Json.encodeToString<CoreRpcResponse>(err), ContentType.Application.Json, HttpStatusCode.BadRequest)
                        return@post
                    }

                    val response: CoreRpcResponse = when (request) {
                        is CoreRpcRequest.UpsertKey -> {
                            try {
                                val ipInt = ClientSessionManager.ipToInt(request.tunnelIp)
                                val secretBytes = if (request.secretHex.length == 64) {
                                    hexToBytes(request.secretHex)
                                } else {
                                    request.secretHex.toByteArray(Charsets.UTF_8).copyOf(32)
                                }
                                sessionManager.upsertKey(ipInt, secretBytes)
                                logger.info("[CORE-RPC] Upserted key for tunnel IP {}", request.tunnelIp)
                                CoreRpcResponse.Ok
                            } catch (e: Exception) {
                                CoreRpcResponse.Error("Failed to upsert key: ${e.message}")
                            }
                        }
                        is CoreRpcRequest.RevokeKey -> {
                            try {
                                val ipInt = ClientSessionManager.ipToInt(request.tunnelIp)
                                sessionManager.revokeKey(ipInt)
                                logger.info("[CORE-RPC] Revoked key for tunnel IP {}", request.tunnelIp)
                                CoreRpcResponse.Ok
                            } catch (e: Exception) {
                                CoreRpcResponse.Error("Failed to revoke key: ${e.message}")
                            }
                        }
                        is CoreRpcRequest.GetStats -> {
                            CoreRpcResponse.Stats(sessionManager.getStats())
                        }
                        is CoreRpcRequest.GetInfo -> {
                            CoreRpcResponse.ServerInfo(
                                publicHost = config.publicHost,
                                listenPorts = config.listenPorts,
                                mtu = config.mtu,
                                tunInterface = config.tunInterface
                            )
                        }
                    }

                    call.respondText(Json.encodeToString<CoreRpcResponse>(response), ContentType.Application.Json)
                }
            }
        }.start(wait = false)
        ktorServer = server
        logger.info("Auxiliary HTTP server listening on port {}", config.httpPort)
    } catch (e: Exception) {
        logger.warn("Could not start auxiliary HTTP server on port {}: {}. VPN dataplane remains fully operational.", config.httpPort, e.message)
    }

    Thread.currentThread().join()
}

private fun hexToBytes(hex: String): ByteArray {
    val clean = hex.trim()
    val result = ByteArray(clean.length / 2)
    for (i in result.indices) {
        val index = i * 2
        result[i] = clean.substring(index, index + 2).toInt(16).toByte()
    }
    return result
}