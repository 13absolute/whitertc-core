import com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar

plugins {
    alias(libs.plugins.kotlinJvm)
    alias(libs.plugins.ktor)
    alias(libs.plugins.koin.compiler)
    alias(libs.plugins.kotlin.serialization)
    id("org.graalvm.buildtools.native")
}

group = "com.whitertc"
version = "1.0.0"

application {
    mainClass = "com.whitertc.backend.BackendApplicationKt"
}

ktor {
    fatJar {
        archiveFileName.set("backend-all.jar")
    }
}

tasks.named<Copy>("processResources") {
    val migrationDir = file("src/main/resources/db/migration")
    inputs.dir(migrationDir)
    doLast {
        val outDir = destinationDir.resolve("db/migration")
        outDir.mkdirs()
        val sqlFiles = migrationDir.listFiles { f -> f.isFile && f.name.endsWith(".sql") }
            ?.map { it.name }
            ?.sorted()
            ?: emptyList()
        outDir.resolve("migrations.index").writeText(sqlFiles.joinToString("\n") + "\n")
    }
}

tasks.named<ShadowJar>("shadowJar") {
    archiveFileName.set("backend-all.jar")
    mergeServiceFiles()
    filesMatching("META-INF/services/**") {
        duplicatesStrategy = DuplicatesStrategy.INCLUDE
    }
}

kotlin {
    jvmToolchain(21)
}

graalvmNative {
    binaries {
        named("main") {
            imageName.set("whitertc-backend")
            mainClass.set("com.whitertc.backend.BackendApplicationKt")
            buildArgs.addAll(
                "--no-fallback",
                "-O3",
                "-march=compatibility",
                "-H:+ReportExceptionStackTraces",
                "--enable-native-access=ALL-UNNAMED",
                "--enable-url-protocols=http,https",
                "-H:+UnlockExperimentalVMOptions"
            )
        }
    }
    toolchainDetection.set(false)
}

koinCompiler {
    userLogs = true
    debugLogs = false
    unsafeDslChecks = false
}

dependencies {
    api(project(":core"))
    implementation(libs.logback)
    implementation(libs.ktor.serverCore)
    implementation(libs.ktor.serverNetty)
    implementation(libs.ktor.client.core)
    implementation(libs.ktor.client.cio)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.datetime)
    implementation(libs.kotlinx.coroutines.core)

    // Exposed ORM & Database
    implementation(libs.exposed.core)
    implementation(libs.exposed.jdbc)
    implementation(libs.exposed.dao)
    implementation(libs.exposed.kotlin.datetime)
    implementation(libs.sqlite.jdbc)
    implementation(libs.hikaricp)
    implementation(libs.flyway.core)

    // Koin
    implementation(libs.koin.ktor)
    implementation(libs.koin.logger.slf4j)
    implementation(libs.koin.annotations)
    implementation(libs.koin.core)

    // Telegram Bot & QR Code Generation
    implementation(libs.kotlin.telegram.bot)
    implementation(libs.retrofit.core)
    implementation(libs.zxing.core)

    testImplementation(libs.ktor.serverTestHost)
    testImplementation(libs.kotlin.testJunit)
    testImplementation(libs.kotlinx.coroutines.test)
}

tasks.register<JavaExec>("admin") {
    group = "application"
    description = "Runs the WhiteRTC Admin CLI"
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set("com.whitertc.backend.cli.WhiteAdminCliKt")
    standardInput = System.`in`
    if (project.hasProperty("args")) {
        args((project.property("args") as String).split(" "))
    }
}
