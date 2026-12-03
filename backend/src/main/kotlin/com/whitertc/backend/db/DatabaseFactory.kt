package com.whitertc.backend.db

import java.io.File
import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.flywaydb.core.Flyway
import org.flywaydb.core.api.Location
import org.flywaydb.core.api.ResourceProvider
import org.flywaydb.core.api.resource.LoadableResource
import org.flywaydb.core.internal.resource.classpath.ClassPathResource
import org.jetbrains.exposed.v1.core.Transaction
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.transactions.suspendTransaction
import org.sqlite.SQLiteConfig

object DatabaseFactory {
    private lateinit var dataSource: HikariDataSource

    var isSqlite: Boolean = true
        private set

    var currentDbPath: String = "./data/white_proxy.db"
        private set

    fun init(dbPath: String = "./data/white_proxy.db") {
        currentDbPath = dbPath
        if (::dataSource.isInitialized && !dataSource.isClosed) {
            return
        }

        val dbFile = File(dbPath)
        dbFile.parentFile?.mkdirs()

        val jdbcUrl = "jdbc:sqlite:$dbPath"
        isSqlite = true

        val hikariConfig = HikariConfig().apply {
            this.jdbcUrl = jdbcUrl
            driverClassName = "org.sqlite.JDBC"
            maximumPoolSize = 10
            minimumIdle = 1
            connectionInitSql = "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=30000; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;"

            val sqliteConfig = SQLiteConfig().apply {
                setJournalMode(SQLiteConfig.JournalMode.WAL)
                setSynchronous(SQLiteConfig.SynchronousMode.NORMAL)
                setBusyTimeout(30000)
                enforceForeignKeys(true)
            }
            dataSourceProperties = sqliteConfig.toProperties().apply {
                setProperty("mmap_size", "30000000000")
                setProperty("cache_size", "-10000")
            }
            validate()
        }

        // 1. Создаем DataSource для запуска Flyway миграций (1 соединение для безопасного DDL)
        val flywayHikariConfig = HikariConfig().apply {
            this.jdbcUrl = hikariConfig.jdbcUrl
            driverClassName = hikariConfig.driverClassName
            maximumPoolSize = 1
            connectionInitSql = hikariConfig.connectionInitSql
            hikariConfig.dataSourceProperties.forEach { (key, value) ->
                addDataSourceProperty(key.toString(), value)
            }
        }
        val flywayDataSource = HikariDataSource(flywayHikariConfig)

        try {
            val flyway = Flyway.configure()
                .dataSource(flywayDataSource)
                .resourceProvider(ClasspathMigrationResourceProvider())
                .baselineOnMigrate(true)
                .baselineVersion("0")
                .load()
            flyway.repair()
            flyway.migrate()
        } catch (e: Exception) {
            System.err.println("Flyway migration failed: ${e.message}")
            throw e
        } finally {
            flywayDataSource.close()
        }

        // 2. Создаем DataSource для Exposed
        val exposedHikariConfig = HikariConfig().apply {
            this.jdbcUrl = hikariConfig.jdbcUrl
            driverClassName = hikariConfig.driverClassName
            maximumPoolSize = hikariConfig.maximumPoolSize
            minimumIdle = hikariConfig.minimumIdle
            connectionInitSql = hikariConfig.connectionInitSql
            isAutoCommit = true
            hikariConfig.dataSourceProperties.forEach { (key, value) ->
                addDataSourceProperty(key.toString(), value)
            }
        }

        dataSource = HikariDataSource(exposedHikariConfig)
        Database.connect(dataSource)
    }

    suspend fun createBackup(targetFile: File): Boolean = withContext(Dispatchers.IO) {
        targetFile.parentFile?.mkdirs()
        if (targetFile.exists()) {
            targetFile.delete()
        }
        val escapedPath = targetFile.absolutePath.replace("'", "''")
        sqliteDbMutex.withLock {
            try {
                dataSource.connection.use { conn ->
                    conn.createStatement().use { stmt ->
                        stmt.execute("VACUUM INTO '$escapedPath';")
                    }
                }
                targetFile.exists() && targetFile.length() > 0
            } catch (_: Exception) {
                false
            }
        }
    }

    fun close() {
        if (::dataSource.isInitialized && !dataSource.isClosed) {
            dataSource.close()
        }
    }
}

private class ClasspathMigrationResourceProvider(
    private val classLoader: ClassLoader = Thread.currentThread().contextClassLoader
        ?: DatabaseFactory::class.java.classLoader
) : ResourceProvider {
    private val location = Location("classpath:db/migration")

    private val migrationFiles: List<String> by lazy {
        val stream = classLoader.getResourceAsStream("db/migration/migrations.index")
            ?: return@lazy emptyList()
        stream.bufferedReader(Charsets.UTF_8).useLines { lines ->
            lines.map { it.trim() }.filter { it.isNotEmpty() }.toList()
        }
    }

    override fun getResource(name: String): LoadableResource? {
        val normalized = name.removePrefix("classpath:").removePrefix("/")
        val path = if (normalized.startsWith("db/migration/")) normalized else "db/migration/$normalized"
        val resource = ClassPathResource(location, path, classLoader, Charsets.UTF_8)
        return if (resource.exists()) resource else null
    }

    override fun getResources(prefix: String, suffixes: Array<out String>): Collection<LoadableResource> {
        return migrationFiles.mapNotNull { fileName ->
            val matchesPrefix = fileName.startsWith(prefix)
            val matchesSuffix = suffixes.isEmpty() || suffixes.any { fileName.endsWith(it) }
            if (matchesPrefix && matchesSuffix) {
                ClassPathResource(location, "db/migration/$fileName", classLoader, Charsets.UTF_8)
                    .takeIf { it.exists() }
            } else {
                null
            }
        }
    }
}

private val sqliteDbMutex = Mutex()

suspend fun <T> dbQuery(
    block: suspend Transaction.() -> T
): T = withContext(Dispatchers.IO) {
    if (DatabaseFactory.isSqlite) {
        sqliteDbMutex.withLock {
            suspendTransaction {
                block()
            }
        }
    } else {
        suspendTransaction {
            block()
        }
    }
}
