package com.whitertc.core.config

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class WhiteRtcConfigTest {

    @Test
    fun testToUrlNeverContainsInternalSubnet() {
        val cfg = WhiteRtcConfig(
            serverHost = "vpn.example.com",
            serverPorts = listOf(3478, 7882),
            sharedSecret = "secret123",
            tunnelSubnet = "10.8.0.7/24",
            name = "TestNode"
        )
        val url = cfg.toUrl()
        assertFalse(url.contains("subnet="), "toUrl must never include subnet parameter")
        assertFalse(url.contains("10.8.0.7"), "toUrl must never leak internal subnet IP")
    }

    @Test
    fun testDefaultConfigJsonRoundTrip() {
        val original = WhiteRtcConfig(
            serverHost = "192.168.1.100",
            serverPorts = listOf(3478, 7882, 50001, 50002),
            sharedSecret = "super-secret-key-12345",
            name = "Test Node"
        )
        val json = original.toJson()
        val parsed = WhiteRtcConfig.fromJson(json)

        assertEquals(original, parsed)
    }

    @Test
    fun testUrlRoundTrip() {
        val original = WhiteRtcConfig(
            serverHost = "vpn.example.com",
            serverPorts = listOf(3478, 7882, 50001, 50002, 50003),
            sharedSecret = "secret-pass-with spaces & symbols!",
            providerType = WhiteRtcConfig.PROVIDER_DIRECT_WEBRTC,
            parallelChannels = 5,
            name = "Direct WebRTC Cluster"
        )

        val url = original.toUrl()
        assertTrue(url.startsWith("white://vpn.example.com:3478?"))
        assertTrue(url.endsWith("#Direct%20WebRTC%20Cluster") || url.endsWith("#Direct+WebRTC+Cluster") || url.contains("Direct%20WebRTC%20Cluster"))

        val parsed = WhiteRtcConfig.fromUrl(url)
        assertEquals(original.serverHost, parsed.serverHost)
        assertEquals(original.serverPort, parsed.serverPort)
        assertEquals(original.serverPorts, parsed.serverPorts)
        assertEquals(original.sharedSecret, parsed.sharedSecret)
        assertEquals(original.parallelChannels, parsed.parallelChannels)
        assertEquals("Direct WebRTC Cluster", parsed.name)
    }

    @Test
    fun testBase64UrlRoundTrip() {
        val original = WhiteRtcConfig(
            serverHost = "10.0.0.1",
            serverPorts = listOf(443, 3478),
            sharedSecret = "b64secret",
            name = "Base64 Node"
        )

        val b64Url = original.toBase64Url()
        assertTrue(b64Url.startsWith("white://"))

        val parsed = WhiteRtcConfig.fromUrl(b64Url)
        assertEquals(original.serverHost, parsed.serverHost)
        assertEquals(original.serverPort, parsed.serverPort)
        assertEquals(original.serverPorts, parsed.serverPorts)
        assertEquals(original.sharedSecret, parsed.sharedSecret)
        assertEquals("Base64 Node", parsed.name)
    }

    @Test
    fun testPortRangeParsing() {
        val ports = WhiteRtcConfig.parsePorts("3478, 7882, 50001-50004, 50006")
        assertEquals(listOf(3478, 7882, 50001, 50002, 50003, 50004, 50006), ports)
    }

    @Test
    fun testInvalidUrlSchemeThrows() {
        assertFailsWith<IllegalArgumentException> {
            WhiteRtcConfig.fromUrl("http://example.com:3478")
        }
    }

    @Test
    fun testToIpcVpnConfigConversion() {
        val config = WhiteRtcConfig(
            serverHost = "1.2.3.4",
            serverPorts = listOf(3478, 7882),
            sharedSecret = "sec",
            parallelChannels = 4
        )
        val ipcConfig = config.toIpcVpnConfig()
        assertEquals("1.2.3.4", ipcConfig.serverHost)
        assertEquals(3478, ipcConfig.serverPort)
        assertEquals(listOf(3478, 7882), ipcConfig.serverPorts)
        assertEquals("sec", ipcConfig.sharedSecret)
        assertEquals(4, ipcConfig.parallelChannels)
        assertTrue(ipcConfig.isDirectWebRtc)
    }
}
