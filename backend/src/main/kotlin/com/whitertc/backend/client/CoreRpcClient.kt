package com.whitertc.backend.client

import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.contentType
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import com.whitertc.core.rpc.CoreRpcRequest
import com.whitertc.core.rpc.CoreRpcResponse

interface CoreClient {
    suspend fun upsertKey(tunnelIp: String, secretHex: String): Boolean
    suspend fun revokeKey(tunnelIp: String): Boolean
    suspend fun getStats(): CoreRpcResponse.Stats?
    suspend fun getServerInfo(): CoreRpcResponse.ServerInfo?
}

class CoreRpcClient(
    private val coreRpcUrl: String,
    private val coreSecret: String,
    private val httpClient: HttpClient = HttpClient(CIO)
) : CoreClient {

    private suspend fun callCore(request: CoreRpcRequest): CoreRpcResponse? {
        return runCatching {
            val response = httpClient.post(coreRpcUrl) {
                contentType(ContentType.Application.Json)
                header("X-Core-Secret", coreSecret)
                setBody(Json.encodeToString<CoreRpcRequest>(request))
            }
            val text = response.bodyAsText()
            Json.decodeFromString<CoreRpcResponse>(text)
        }.getOrNull()
    }

    override suspend fun upsertKey(tunnelIp: String, secretHex: String): Boolean {
        val resp = callCore(CoreRpcRequest.UpsertKey(tunnelIp, secretHex))
        return resp is CoreRpcResponse.Ok
    }

    override suspend fun revokeKey(tunnelIp: String): Boolean {
        val resp = callCore(CoreRpcRequest.RevokeKey(tunnelIp))
        return resp is CoreRpcResponse.Ok
    }

    override suspend fun getStats(): CoreRpcResponse.Stats? {
        val resp = callCore(CoreRpcRequest.GetStats)
        return resp as? CoreRpcResponse.Stats
    }

    override suspend fun getServerInfo(): CoreRpcResponse.ServerInfo? {
        val resp = callCore(CoreRpcRequest.GetInfo)
        return resp as? CoreRpcResponse.ServerInfo
    }
}
