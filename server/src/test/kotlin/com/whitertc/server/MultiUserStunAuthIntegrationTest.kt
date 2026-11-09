package com.whitertc.server

import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.asBufferView
import com.whitertc.core.protocol.StunCodec
import com.whitertc.server.config.ServerConfig
import com.whitertc.server.net.TurnEpollServer
import com.whitertc.server.router.TurnDataplaneRouter
import com.whitertc.server.session.ClientSessionManager
import com.whitertc.server.tun.VirtualLoopbackTun

class MultiUserStunAuthIntegrationTest {

    @Test
    fun testMultiUserCustomKeyStunHandshake() {
        val testPort = 58231
        val defaultServerSecret = "default-server-secret-key-32b!!".toByteArray(Charsets.UTF_8).copyOf(32)
        val config = ServerConfig(
            listenPort = testPort,
            sharedSecret = "default-server-secret-key-32b!!",
            stunSecret = "default-server-secret-key-32b!!"
        )

        val virtualTun = VirtualLoopbackTun()
        val sessionManager = ClientSessionManager(defaultServerSecret)
        val router = TurnDataplaneRouter(config, virtualTun, sessionManager)
        router.start()

        val server = TurnEpollServer(listenPort = testPort, workerThreads = 1)
        server.start { ctx, msg ->
            router.processInboundPacket(ctx, msg)
        }

        try {
            // Регистрация отдельного пользователя в системе (как делает whitertc-admin / SubscriptionService)
            val userTunnelIpStr = "10.8.0.2"
            val userTunnelIpInt = ClientSessionManager.ipToInt(userTunnelIpStr)
            val userSecretBytes = "user-test-custom-secret-key-32!".toByteArray(Charsets.UTF_8).copyOf(32)
            sessionManager.upsertKey(userTunnelIpInt, userSecretBytes)

            // Клиент (приложение) подключается, используя ключ из своей ссылки
            val clientChannel = DatagramChannel.open()
            clientChannel.configureBlocking(false)
            clientChannel.connect(InetSocketAddress("127.0.0.1", testPort))

            val txId = ByteArray(12) { (it + 1).toByte() }
            val reqBuf = ByteBuffer.allocate(512)
            val reqLen = StunCodec.createIceBindingRequest(
                serverUfrag = "whiteproxy-client",
                clientUfrag = "whiteproxy-server",
                serverIcePwd = userSecretBytes,
                transactionId = txId,
                priority = 0x6e0000ffL,
                tieBreaker = 0x1122334455667788L,
                targetBuffer = reqBuf.asBufferView()
            )
            reqBuf.position(0).limit(reqLen)
            clientChannel.write(reqBuf)

            // Ожидание ответа от сервера: сервер ОБЯЗАН принять ключ зарегистрированного пользователя и вернуть BINDING_SUCCESS
            val respBuf = ByteBuffer.allocate(512)
            val deadline = System.currentTimeMillis() + 1000L
            var readBytes = -1
            while (System.currentTimeMillis() < deadline) {
                respBuf.clear()
                readBytes = clientChannel.read(respBuf)
                if (readBytes > 0) break
                Thread.sleep(20)
            }

            assertTrue(
                readBytes > 0,
                "Сервер обязан принять STUN Binding Request с ключом зарегистрированного пользователя, а не сбрасывать его"
            )

            respBuf.flip()
            val decoded = StunCodec.decodeMessage(respBuf.asBufferView(), 0, readBytes)
            assertNotNull(decoded, "Ответ сервера должен быть валидным STUN сообщением")
            assertEquals(
                StunCodec.BINDING_SUCCESS,
                decoded.messageType,
                "Тип ответа сервера должен быть BINDING_SUCCESS"
            )
            assertEquals(
                txId.toList(),
                decoded.transactionId.toList(),
                "Transaction ID ответа должен совпадать с запросом"
            )

            clientChannel.close()
        } finally {
            server.close()
            router.close()
        }
    }
}
