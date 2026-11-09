package com.whitertc.core.plugin

import java.io.File
import java.io.FileOutputStream
import java.net.URLClassLoader
import java.util.ServiceLoader
import java.util.zip.ZipFile
import com.whitertc.core.logging.WhiteLogger
import com.whitertc.core.provider.RelayProvider
import com.whitertc.core.provider.RelayProviderRegistry

/**
 * Dynamic plugin loader for JVM environments (Desktop App & Daemon).
 * Loads WhiteRTC provider plugins from external JAR and Universal APK files
 * using URLClassLoader and Java SPI (META-INF/services).
 */
object JvmPluginLoader {
    private const val SPI_DESCRIPTOR_PATH = "META-INF/services/com.whitertc.core.provider.RelayProvider"
    private val loadedPlugins = mutableMapOf<String, File>()

    /**
     * Loads a single plugin file (.jar, .apk, .wtp) and registers any discovered [RelayProvider] implementations.
     */
    fun loadPluginFile(pluginFile: File): Result<List<RelayProvider>> = runCatching {
        if (!pluginFile.exists() || !pluginFile.canRead()) {
            throw IllegalArgumentException("Plugin file does not exist or cannot be read: ${pluginFile.absolutePath}")
        }

        val parentLoader = RelayProvider::class.java.classLoader
        val loaded = mutableListOf<RelayProvider>()

        // 1. Direct load via URLClassLoader (works for both standard JARs and APKs containing root .class files)
        val ucl = URLClassLoader(arrayOf(pluginFile.toURI().toURL()), parentLoader)
        val serviceLoader = ServiceLoader.load(RelayProvider::class.java, ucl)
        for (provider in serviceLoader) {
            RelayProviderRegistry.register(provider)
            loadedPlugins[provider.providerId] = pluginFile
            loaded.add(provider)
        }

        // 2. Direct SPI descriptor lookup inside the archive if ServiceLoader missed it
        if (loaded.isEmpty()) {
            runCatching {
                ZipFile(pluginFile).use { zip ->
                    val entry = zip.getEntry(SPI_DESCRIPTOR_PATH)
                    if (entry != null) {
                        zip.getInputStream(entry).bufferedReader().useLines { lines ->
                            lines.map { it.trim() }
                                .filter { it.isNotEmpty() && !it.startsWith("#") }
                                .forEach { className ->
                                    try {
                                        val clazz = ucl.loadClass(className)
                                        val instance = clazz.getDeclaredConstructor().newInstance() as? RelayProvider
                                        if (instance != null) {
                                            RelayProviderRegistry.register(instance)
                                            loadedPlugins[instance.providerId] = pluginFile
                                            loaded.add(instance)
                                        }
                                    } catch (_: Throwable) {
                                        // Ignore non-instantiable class
                                    }
                                }
                        }
                    }
                }
            }
        }

        // 3. Fallback for nested classes.jar inside an APK (if .class files were not unpacked to root)
        if (loaded.isEmpty()) {
            runCatching {
                ZipFile(pluginFile).use { zip ->
                    val nestedJarEntry = zip.getEntry("classes.jar")
                    if (nestedJarEntry != null) {
                        val tempJar = File.createTempFile("whitertc_nested_", ".jar")
                        tempJar.deleteOnExit()
                        zip.getInputStream(nestedJarEntry).use { input ->
                            FileOutputStream(tempJar).use { output -> input.copyTo(output) }
                        }
                        val nestedResult = loadPluginFile(tempJar)
                        nestedResult.getOrNull()?.let { nestedProviders ->
                            nestedProviders.forEach { provider ->
                                loadedPlugins[provider.providerId] = pluginFile
                                loaded.add(provider)
                            }
                        }
                    }
                }
            }
        }

        if (loaded.isEmpty()) {
            throw IllegalArgumentException("No valid RelayProvider implementations found in ${pluginFile.name}")
        }

        WhiteLogger.i("JvmPluginLoader") { "Dynamically registered plugin(s) from ${pluginFile.name}: ${loaded.map { it.providerId }}" }
        loaded
    }

    /**
     * Backwards-compatible alias for [loadPluginFile].
     */
    fun loadPluginJar(jarFile: File): Result<List<RelayProvider>> = loadPluginFile(jarFile)

    /**
     * Scans the specified directory for all plugin files (.jar, .apk, .wtp) and loads each.
     */
    fun loadPluginsFromDir(dir: File): List<RelayProvider> {
        if (!dir.exists() || !dir.isDirectory) {
            return emptyList()
        }
        val pluginFiles = dir.listFiles { file ->
            file.isFile && (
                file.name.endsWith(".jar", ignoreCase = true) ||
                file.name.endsWith(".apk", ignoreCase = true) ||
                file.name.endsWith(".wtp", ignoreCase = true)
            )
        } ?: return emptyList()

        val allLoaded = mutableListOf<RelayProvider>()
        for (file in pluginFiles) {
            loadPluginFile(file).onSuccess { allLoaded.addAll(it) }
        }
        return allLoaded
    }

    /**
     * Loads plugins automatically from default platform locations on startup.
     * Supported locations:
     * - ./plugins (local directory relative to binary)
     * - ~/.whitertc/plugins (user home on Linux / macOS / Windows)
     * - %ProgramData%\WhiteRTC\plugins (system-wide on Windows)
     */
    fun loadDefaultPlugins(): List<RelayProvider> {
        val loaded = mutableListOf<RelayProvider>()

        // 1. Load built-in / classpath plugins via standard Java SPI
        try {
            val classLoaders = listOfNotNull(
                Thread.currentThread().contextClassLoader,
                RelayProvider::class.java.classLoader,
                JvmPluginLoader::class.java.classLoader
            ).distinct()

            for (cl in classLoaders) {
                val serviceLoader = ServiceLoader.load(RelayProvider::class.java, cl)
                for (provider in serviceLoader) {
                    RelayProviderRegistry.register(provider)
                    loaded.add(provider)
                }
            }
        } catch (_: Throwable) {
        }

        // 2. Scan filesystem plugin directories
        val searchDirs = mutableListOf<File>()

        // A. Explicit system property if provided (-Dwhitertc.plugins.dir=...)
        val sysPropDir = System.getProperty("whitertc.plugins.dir", "")
        if (sysPropDir.isNotBlank()) {
            searchDirs.add(File(sysPropDir))
        }

        // B. Local working directory / relative paths
        searchDirs.add(File("plugins"))
        searchDirs.add(File("../plugins"))

        // C. Application installation root directory (e.g. /opt/whitertc-daemon/plugins)
        val codeSource = JvmPluginLoader::class.java.protectionDomain?.codeSource?.location
        if (codeSource != null) {
            runCatching {
                val jarFile = File(codeSource.toURI())
                val appDir = jarFile.parentFile?.parentFile // .../lib/core-jvm.jar -> .../
                if (appDir != null) {
                    searchDirs.add(File(appDir, "plugins"))
                }
            }
        }

        // D. User home directory (~/.whitertc/plugins)
        val userHome = System.getProperty("user.home", "")
        if (userHome.isNotBlank()) {
            searchDirs.add(File(userHome, ".whitertc/plugins"))
        }

        // E. System-wide directories
        val os = System.getProperty("os.name", "").lowercase()
        if (os.contains("win")) {
            val programData = System.getenv("ProgramData") ?: "C:\\ProgramData"
            searchDirs.add(File(File(programData, "WhiteRTC"), "plugins"))
        } else {
            searchDirs.add(File("/etc/whitertc/plugins"))
        }

        for (dir in searchDirs.distinct()) {
            if (dir.exists() && dir.isDirectory) {
                loaded.addAll(loadPluginsFromDir(dir))
            }
        }
        return loaded.distinctBy { it.providerId }
    }

    /**
     * Copies an external plugin file (.jar or .apk) to ~/.whitertc/plugins and loads it.
     */
    fun installPlugin(pluginFile: File): Result<List<RelayProvider>> = runCatching {
        val userHome = System.getProperty("user.home", "")
        val targetDir = if (userHome.isNotBlank()) {
            File(userHome, ".whitertc/plugins").apply { mkdirs() }
        } else {
            File("plugins").apply { mkdirs() }
        }
        val targetFile = File(targetDir, pluginFile.name)
        pluginFile.copyTo(targetFile, overwrite = true)
        loadPluginFile(targetFile).getOrThrow()
    }

    /**
     * Unregisters a provider from RelayProviderRegistry and removes its backing file.
     */
    fun deletePlugin(providerId: String): Boolean {
        val file = loadedPlugins.remove(providerId) ?: run {
            val userHome = System.getProperty("user.home", "")
            val dirs = listOfNotNull(
                File("plugins"),
                if (userHome.isNotBlank()) File(userHome, ".whitertc/plugins") else null
            )
            val candidateFiles = dirs.flatMap { dir ->
                dir.listFiles { f ->
                    f.isFile && (
                        f.name.endsWith(".jar", ignoreCase = true) ||
                        f.name.endsWith(".apk", ignoreCase = true) ||
                        f.name.endsWith(".wtp", ignoreCase = true)
                    )
                }?.toList() ?: emptyList()
            }
            candidateFiles.firstOrNull { f ->
                loadPluginFile(f).getOrNull()?.any { it.providerId == providerId } == true
            }
        }
        RelayProviderRegistry.unregister(providerId)
        return file?.delete() ?: true
    }
}
