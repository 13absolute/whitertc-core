# WhiteRTC Core 🛡️

<p align="left">
  <strong>English</strong> • <a href="README.ru.md">Русский</a>
</p>

Core protocol library, server dataplane, and control plane for the WhiteRTC high-performance Layer 3 VPN overlay based on WebRTC media transport architecture.

[![JitPack](https://jitpack.io/v/13absolute/whitertc-core.svg)](https://jitpack.io/#13absolute/whitertc-core)

---

## 📦 Architecture & Modules

This repository contains the foundational components of the WhiteRTC ecosystem:

* **`:core`** — Kotlin Multiplatform (KMP) protocol library (JVM, Android, Linux X64, iOS, macOS):
  * RFC 7983 demultiplexed WebRTC media framing (STUN, DTLS, SRTP Opus/VP8 encapsulation)
  * ChaCha20-Poly1305 / AES-128-GCM high-throughput authenticated encryption (AEAD)
  * Multipath L3 packet fragmentation, flowlet scheduler, and jitter reordering buffers
  * High-performance user-space tunnel engine (`WhiteTunnelEngine`)
  * Dynamic Relay Provider SPI (`RelayProvider`, `TurnSessionCredentials`)
* **`:server`** — High-performance GraalVM native AOT L3 egress dataplane and Linux TUN router.
* **`:backend`** — Control plane service (Ktor, Exposed ORM, SQLite/PostgreSQL, Telegram Bot, Subscription Management, and RPC).
* **`whitertc-admin`** — Python CLI administrative utility for user, quota, and server lifecycle management.

---

## ⚡ 1-Minute Production Server Deployment

Deploy the complete WhiteRTC server stack (Native Core + Backend + CLI Admin) on any fresh Linux VPS (Ubuntu, Debian, AlmaLinux, Rocky):

```bash
curl -sSL https://raw.githubusercontent.com/13absolute/whitertc-core/main/install.sh | sudo bash
```

### With Telegram Bot Integration:
```bash
curl -sSL https://raw.githubusercontent.com/13absolute/whitertc-core/main/install.sh | sudo TG_BOT_TOKEN="your_token" TG_ADMIN_ID="your_chat_id" bash
```

> **Firewall Note:** Ensure inbound UDP traffic on ports `3478` and `50001-50008` (multipath pool) as well as your backend RPC port are allowed by your hosting provider / UFW.

---

## 🚀 Adding `:core` to your Gradle Project (via JitPack)

### 1. Add JitPack repository

In your root `settings.gradle.kts`:
```kotlin
dependencyResolutionManagement {
    repositories {
        mavenCentral()
        google()
        maven("https://jitpack.io")
    }
}
```

### 2. Add dependency

In your module's `build.gradle.kts`:
```kotlin
kotlin {
    sourceSets {
        commonMain.dependencies {
            implementation("com.github.13absolute.whitertc-core:core:1.0.3")
        }
    }
}
```

---

## 🛠️ Building from Source

### Prerequisites
* JDK 21+ (OpenJDK or GraalVM JDK 21/25)
* Linux x86_64 (for server native image & POSIX bindings)

### Build Core Library
```bash
./gradlew :core:assemble
```

### Publish Core to Local Maven Cache
```bash
./gradlew :core:publishToMavenLocal -x test
```

### Build Native Server
```bash
./build_server_native.sh
```

### Build Backend (Fat JAR)
```bash
./gradlew :backend:buildFatJar
```

### Deploy to Production VPS
```bash
./deploy_vps.sh <vps_ssh_alias>
```

---

## 📄 License & Terms of Use

This project is licensed under the terms of the **[PolyForm Noncommercial License 1.0.0](LICENSE)**.

> **Summary:**
> You are free to inspect, study, test, modify, and build upon this software for **personal, research, and non-commercial purposes**.
> Any commercial use, monetization, closed-source commercial redistribution, or using this software in commercial services is strictly prohibited without explicit commercial licensing from the author.