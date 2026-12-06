# WhiteRTC Core 🛡️

<p align="left">
  <a href="README.md">English</a> • <strong>Русский</strong>
</p>

Базовая библиотека протокола, серверный датаплейн и управляющий слой (control plane) для высокопроизводительного L3 VPN-оверлея WhiteRTC на базе архитектуры медиатранспорта WebRTC.

[![JitPack](https://jitpack.io/v/13absolute/whitertc-core.svg)](https://jitpack.io/#13absolute/whitertc-core)

---

## 📦 Архитектура и модули

Этот репозиторий содержит базовые компоненты экосистемы WhiteRTC:

* **`:core`** — библиотека протокола на Kotlin Multiplatform (KMP) (JVM, Android, Linux X64, iOS, macOS):
  * Демультиплексированный фрейминг медиаданных RFC 7983 WebRTC (инкапсуляция STUN, DTLS, SRTP Opus/VP8)
  * Высокоскоростное аутентифицированное шифрование (AEAD) ChaCha20-Poly1305 / AES-128-GCM
  * Многопутевая (multipath) фрагментация L3-пакетов, flowlet-планировщик и буферы устранения джиттера
  * Высокопроизводительный движок туннелирования в пространстве пользователя (`WhiteTunnelEngine`)
  * Интерфейс динамических провайдеров реле (SPI: `RelayProvider`, `TurnSessionCredentials`)
* **`:server`** — высокопроизводительный нативный шлюз L3 egress (GraalVM native AOT) и маршрутизатор Linux TUN.
* **`:backend`** — сервис панели управления (Ktor, Exposed ORM, SQLite/PostgreSQL, Telegram-бот, управление подписками и RPC).
* **`whitertc-admin`** — консольная утилита (Python CLI) для управления пользователями, квотами и жизненным циклом сервера.

---

## ⚡ Развертывание продакшн-сервера за 1 минуту

Развертывание полного серверного стека WhiteRTC (Native Core + Backend + CLI Admin) на любом чистом Linux VPS (Ubuntu, Debian, AlmaLinux, Rocky):

```bash
curl -sSL https://raw.githubusercontent.com/13absolute/whitertc-core/main/install.sh | sudo bash
```

### С интеграцией Telegram-бота:
```bash
curl -sSL https://raw.githubusercontent.com/13absolute/whitertc-core/main/install.sh | sudo TG_BOT_TOKEN="ваш_токен" TG_ADMIN_ID="ваш_chat_id" bash
```

> **Примечание по фаерволу:** Убедитесь, что входящий UDP-трафик на портах `3478` и `50001-50008` (пул многопутевого соединения), а также порт RPC бэкенда разрешены в вашем хостинг-провайдере / UFW.

---

## 🚀 Подключение `:core` в проект Gradle (через JitPack)

### 1. Добавьте репозиторий JitPack

В корневой файл `settings.gradle.kts`:
```kotlin
dependencyResolutionManagement {
    repositories {
        mavenCentral()
        google()
        maven("https://jitpack.io")
    }
}
```

### 2. Добавьте зависимость

В `build.gradle.kts` вашего модуля:
```kotlin
kotlin {
    sourceSets {
        commonMain.dependencies {
            implementation("com.github.13absolute.whitertc-core:core:1.0.2")
        }
    }
}
```

---

## 🛠️ Сборка из исходников

### Требования
* JDK 21+ (OpenJDK или GraalVM JDK 21/25)
* Linux x86_64 (для нативной сборки сервера и POSIX-биндингов)

### Сборка библиотеки Core
```bash
./gradlew :core:assemble
```

### Публикация Core в локальный кэш Maven
```bash
./gradlew :core:publishToMavenLocal -x test
```

### Сборка нативного сервера
```bash
./build_server_native.sh
```

### Сборка бэкенда (Fat JAR)
```bash
./gradlew :backend:buildFatJar
```

### Деплой на продакшн VPS
```bash
./deploy_vps.sh <vps_ssh_alias>
```

---

## 📱 Несколько устройств и подписки (`/sub/{token}`)

* **Прямая ссылка `white://...&secret=...`** привязана к одному `tunnelIp` и одной криптосессии — при одновременном подключении с двух устройств они будут выбивать друг друга.
* **Для одновременной работы с нескольких устройств (ПК + телефон и т.д., до 5 устройств)** используйте **подписочную ссылку** `http://<host>:<port>/sub/<token>`: сервер автоматически выделит каждому устройству отдельный `tunnelIp` и `secret`.

Подробнее см. [docs/MULTI_DEVICE_AND_SUBSCRIPTIONS.md](docs/MULTI_DEVICE_AND_SUBSCRIPTIONS.md).

---

## 📄 Лицензия и условия использования

Этот проект распространяется на условиях лицензии **[PolyForm Noncommercial License 1.0.0](LICENSE)**.

> **Краткая суть:**
> Вы можете свободно изучать, исследовать, тестировать, модифицировать код и делать форки в **личных, образовательных и некоммерческих целях**.
> Любое коммерческое использование, монетизация или включение в коммерческие продукты и сервисы строго запрещены без получения коммерческой лицензии от правообладателя.
