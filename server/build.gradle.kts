plugins {
    alias(libs.plugins.kotlinJvm)
    alias(libs.plugins.ktor)
    alias(libs.plugins.koin.compiler)
    alias(libs.plugins.kotlin.serialization)
    id("org.graalvm.buildtools.native")
}

group = "com.whitertc"
version = "1.0.6"

application {
    mainClass = "com.whitertc.ApplicationKt"
}

kotlin {
    jvmToolchain(21)
}

graalvmNative {
    binaries {
        named("main") {
            imageName.set("white-proxy-server")
            mainClass.set("com.whitertc.ApplicationKt")
            buildArgs.addAll(
                "--no-fallback",
                "-O3",
                "-march=compatibility",
                "-H:+ReportExceptionStackTraces",
                "--enable-native-access=ALL-UNNAMED",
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
    implementation("io.netty:netty-transport-native-epoll:4.2.17.Final:linux-x86_64")
    implementation(libs.kotlinx.serialization.json)

    // Koin
    implementation(libs.koin.ktor)
    implementation(libs.koin.logger.slf4j)
    implementation(libs.koin.annotations)
    implementation(libs.koin.core)

    testImplementation(libs.ktor.serverTestHost)
    testImplementation(libs.kotlin.testJunit)
}