package com.whitertc.core.config

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class WhiteRtcConfigModeTest {

    @Test
    fun testDefaultConfigModeIsAuto() {
        val config = WhiteRtcConfig(
            serverHost = "1.2.3.4",
            sharedSecret = "test-secret"
        )
        assertEquals(WhiteRtcConfig.MODE_AUTO, config.connectionMode)
        assertTrue(config.toIpcVpnConfig().isDirectWebRtc)
    }

    @Test
    fun testUrlSerializationAndParsingForModes() {
        val directConfig = WhiteRtcConfig(
            serverHost = "10.0.0.1",
            sharedSecret = "secret123",
            connectionMode = WhiteRtcConfig.MODE_DIRECT
        )
        val directUrl = directConfig.toUrl()
        assertTrue(directUrl.contains("mode=direct"))
        val parsedDirect = WhiteRtcConfig.fromUrl(directUrl)
        assertEquals(WhiteRtcConfig.MODE_DIRECT, parsedDirect.connectionMode)
        assertTrue(parsedDirect.toIpcVpnConfig().isDirectWebRtc)

        val turnConfig = WhiteRtcConfig(
            serverHost = "10.0.0.1",
            sharedSecret = "secret123",
            connectionMode = WhiteRtcConfig.MODE_TURN,
            turnHost = "turn.example.com",
            turnPort = 3478,
            turnUsername = "turnuser",
            turnPassword = "turnpassword"
        )
        val turnUrl = turnConfig.toUrl()
        assertTrue(turnUrl.contains("mode=turn"))
        assertTrue(turnUrl.contains("turnHost=turn.example.com"))
        assertTrue(turnUrl.contains("turnUser=turnuser"))
        assertTrue(turnUrl.contains("turnPass=turnpassword"))

        val parsedTurn = WhiteRtcConfig.fromUrl(turnUrl)
        assertEquals(WhiteRtcConfig.MODE_TURN, parsedTurn.connectionMode)
        assertEquals("turn.example.com", parsedTurn.turnHost)
        assertEquals(3478, parsedTurn.turnPort)
        assertEquals("turnuser", parsedTurn.turnUsername)
        assertEquals("turnpassword", parsedTurn.turnPassword)
        assertFalse(parsedTurn.toIpcVpnConfig().isDirectWebRtc)
    }

    @Test
    fun testJsonSerializationPreservesAllFields() {
        val original = WhiteRtcConfig(
            serverHost = "192.168.1.1",
            serverPorts = listOf(3478, 50001),
            sharedSecret = "long-shared-secret-key-32b-length",
            connectionMode = WhiteRtcConfig.MODE_TURN,
            turnHost = "relay.whitertc.internal",
            turnPort = 34780,
            turnUsername = "user1",
            turnPassword = "pass1"
        )
        val json = original.toJson()
        val parsed = WhiteRtcConfig.fromJson(json)

        assertEquals(original.serverHost, parsed.serverHost)
        assertEquals(original.serverPorts, parsed.serverPorts)
        assertEquals(original.sharedSecret, parsed.sharedSecret)
        assertEquals(original.connectionMode, parsed.connectionMode)
        assertEquals(original.turnHost, parsed.turnHost)
        assertEquals(original.turnPort, parsed.turnPort)
        assertEquals(original.turnUsername, parsed.turnUsername)
        assertEquals(original.turnPassword, parsed.turnPassword)
    }
}
