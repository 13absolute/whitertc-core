package com.whitertc.core.config

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class RoutingConfigIntegrationTest {

    @Test
    fun testDefaultRoutingParameters() {
        val config = WhiteRtcConfig(
            serverHost = "1.2.3.4",
            serverPorts = listOf(3478),
            sharedSecret = "secret"
        )
        assertEquals(WhiteRtcConfig.PRESET_ADAPTIVE, config.routingPreset)
        assertFalse(config.fallbackOnAnyFailure)
        assertTrue(config.seamlessMigrationEnabled)

        val url = config.toUrl()
        assertFalse(url.contains("preset="))
        assertFalse(url.contains("fallback_all="))
        assertFalse(url.contains("seamless="))

        val parsed = WhiteRtcConfig.fromUrl(url)
        assertEquals(WhiteRtcConfig.PRESET_ADAPTIVE, parsed.routingPreset)
        assertFalse(parsed.fallbackOnAnyFailure)
        assertTrue(parsed.seamlessMigrationEnabled)
    }

    @Test
    fun testCustomRoutingParametersSerializationAndParsing() {
        val config = WhiteRtcConfig(
            serverHost = "1.2.3.4",
            serverPorts = listOf(3478),
            sharedSecret = "secret",
            routingPreset = WhiteRtcConfig.PRESET_CUSTOM,
            fallbackOnAnyFailure = true,
            seamlessMigrationEnabled = false
        )

        val url = config.toUrl()
        assertTrue(url.contains("preset=custom"))
        assertTrue(url.contains("fallback_all=1"))
        assertTrue(url.contains("seamless=0"))

        val parsed = WhiteRtcConfig.fromUrl(url)
        assertEquals(WhiteRtcConfig.PRESET_CUSTOM, parsed.routingPreset)
        assertTrue(parsed.fallbackOnAnyFailure)
        assertFalse(parsed.seamlessMigrationEnabled)
    }

    @Test
    fun testPresetInferredFromConnectionModeWhenOmitted() {
        val directUrl = "white://1.2.3.4:3478?secret=secret&mode=direct"
        val parsedDirect = WhiteRtcConfig.fromUrl(directUrl)
        assertEquals(WhiteRtcConfig.PRESET_DIRECT_ONLY, parsedDirect.routingPreset)

        val turnUrl = "white://1.2.3.4:3478?secret=secret&mode=turn"
        val parsedTurn = WhiteRtcConfig.fromUrl(turnUrl)
        assertEquals(WhiteRtcConfig.PRESET_RELAY_ONLY, parsedTurn.routingPreset)
    }
}
