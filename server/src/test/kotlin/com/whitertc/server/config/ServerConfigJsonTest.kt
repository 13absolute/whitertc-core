package com.whitertc.server.config

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ServerConfigJsonTest {

    @Test
    fun testParsePortExpressionSingleAndRanges() {
        val expr = "3478, 7882, 50001-50004, 9000"
        val ports = ServerConfig.parsePortExpression(expr)
        assertEquals(listOf(3478, 7882, 50001, 50002, 50003, 50004, 9000), ports)
    }

    @Test
    fun testDecodeServerJsonConfigWithRanges() {
        val jsonStr = """
            {
                "listenPorts": [3478, 7882],
                "portRanges": ["50001-50003", "9000"],
                "sharedSecret": "my-custom-noise-key-32-chars-long",
                "mtu": 1280,
                "httpPort": 9090
            }
        """.trimIndent()

        val json = ServerConfig.jsonFormat.decodeFromString<ServerJsonConfig>(jsonStr)
        val config = ServerConfig.from(json)

        assertEquals(listOf(3478, 7882, 9000, 50001, 50002, 50003), config.listenPorts)
        assertEquals("my-custom-noise-key-32-chars-long", config.sharedSecret)
        assertEquals("my-custom-noise-key-32-chars-long", config.stunSecret)
        assertEquals(1280, config.mtu)
        assertEquals(9090, config.httpPort)
    }

    @Test
    fun testLoadFromConfigFileViaCliArg() {
        val tempFile = File.createTempFile("white_proxy_test_config", ".json")
        try {
            tempFile.writeText(
                """
                {
                    "listenPorts": [443, 8443],
                    "sharedSecret": "super-secret-key-for-test-32b!!",
                    "mtu": 1280
                }
                """.trimIndent()
            )

            val config = ServerConfig.load(arrayOf("--config", tempFile.absolutePath))
            assertEquals(listOf(443, 8443), config.listenPorts)
            assertEquals("super-secret-key-for-test-32b!!", config.sharedSecret)
            assertEquals(1280, config.mtu)
        } finally {
            tempFile.delete()
        }
    }

    @Test
    fun testGenerateDefaultJsonIsValid() {
        val jsonStr = ServerConfig.generateDefaultJson()
        assertTrue(jsonStr.contains("listenPorts"))
        assertTrue(jsonStr.contains("sharedSecret"))

        val decoded = ServerConfig.jsonFormat.decodeFromString<ServerJsonConfig>(jsonStr)
        val config = ServerConfig.from(decoded)
        assertTrue(config.listenPorts.contains(3478))
        assertEquals(1280, config.mtu)
    }
}
