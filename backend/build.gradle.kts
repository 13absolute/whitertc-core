import com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar

plugins {
    alias(libs.plugins.kotlinJvm)
    alias(libs.plugins.ktor)
    alias(libs.plugins.koin.compiler)
    alias(libs.plugins.kotlin.serialization)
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
    implementation(libs.zxing.javase)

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
