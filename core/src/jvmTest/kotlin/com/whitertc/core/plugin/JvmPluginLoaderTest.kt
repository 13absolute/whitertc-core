package com.whitertc.core.plugin

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.provider.RelayProviderRegistry

class JvmPluginLoaderTest {

    @Test
    fun testDynamicLoadVkCallsPluginJar() {
        val jarFile = File("../provider-vk/build/libs/provider-vk-desktop.jar")
        val candidate = if (jarFile.exists()) jarFile else File("provider-vk/build/libs/provider-vk-desktop.jar")

        if (!candidate.exists()) {
            println("[SKIP] provider-vk-desktop.jar not yet built in test environment")
            return
        }

        val result = JvmPluginLoader.loadPluginJar(candidate)
        assertTrue(result.isSuccess, "Plugin loading must succeed: ${result.exceptionOrNull()?.message}")

        val providers = result.getOrThrow()
        assertTrue(providers.isNotEmpty(), "At least one provider must be loaded from JAR")

        val vkProvider = providers.firstOrNull { it.providerId == "vk_calls" }
        assertNotNull(vkProvider, "Provider 'vk_calls' must be present")
        assertEquals(247_000.0, vkProvider.pacingProfile.channelRateBps)
        assertEquals(10_500.0, vkProvider.pacingProfile.bucketCapacityBytes)
        assertEquals(9, vkProvider.pacingProfile.recommendedChannels)

        // Verify registry lookup
        val registered = RelayProviderRegistry.get("vk_calls")
        assertNotNull(registered, "vk_calls must be registered in RelayProviderRegistry")
        assertEquals(vkProvider, registered)

        val handled = RelayProviderRegistry.findProvider("https://vk.com/call/join/test12345")
        assertNotNull(handled, "findProvider must return VK provider for VK call URL")
        assertEquals("vk_calls", handled.providerId)
    }

    @Test
    fun testDynamicLoadVkCallsUniversalPluginApk() {
        val apkFile = File("../provider-vk/build/outputs/plugin/provider-vk-android.apk")
        val candidate = if (apkFile.exists()) apkFile else File("provider-vk/build/outputs/plugin/provider-vk-android.apk")

        if (!candidate.exists()) {
            println("[SKIP] provider-vk-android.apk not yet built in test environment")
            return
        }

        // Unregister previous so we verify clean load from APK
        RelayProviderRegistry.unregister("vk_calls")

        val result = JvmPluginLoader.loadPluginFile(candidate)
        assertTrue(result.isSuccess, "Universal APK plugin loading must succeed: ${result.exceptionOrNull()?.message}")

        val providers = result.getOrThrow()
        assertTrue(providers.isNotEmpty(), "At least one provider must be loaded from APK")

        val vkProvider = providers.firstOrNull { it.providerId == "vk_calls" }
        assertNotNull(vkProvider, "Provider 'vk_calls' must be present from APK")
        assertEquals(247_000.0, vkProvider.pacingProfile.channelRateBps)

        val registered = RelayProviderRegistry.get("vk_calls")
        assertNotNull(registered, "vk_calls from APK must be registered in RelayProviderRegistry")
        assertEquals(vkProvider, registered)
    }
}
