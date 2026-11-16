# WhiteRTC Protocol & Cryptography Audit Backlog

Этот документ фиксирует результаты внешнего технического аудита протокольного и криптографического стека WhiteRTC, а также конкретный план доработок и устранения архитектурного долга.

---

## 1. Сводка замечаний

| № | Область | RFC / Стандарт | Критичность | Текущее состояние |
|---|---|---|---|---|
| **1** | **ChaCha20 Nonce Uniqueness** | **RFC 8439** | 🟢 **Устранено** | Реализована KMP-деривация однонаправленных ключей HKDF-SHA256 (`Hkdf.kt`, RFC 5869) и разделение пространства Nonce (`0x00` uplink / `0x80` downlink). Покрыто тестами. |
| **2** | **Экспорт ключей SRTP (EKM)** | **RFC 5705** | 🟢 **Устранено** | Расчет через честный ECDH P-256 `pre_master_secret` и TLS 1.2 `master_secret` по RFC 5705 / RFC 5764. |
| **3** | **Проверка DTLS Finished** | **RFC 5246, RFC 6347** | 🟢 **Устранено** | Расшифровка AES-128-GCM Epoch 1, расчет `verify_data = PRF(master_secret, label, transcriptHash)` и сверка в константном времени с отправкой Alert 0x33 `decrypt_error` при сбое. |
| **4** | **Собственный DTLS Handshake** | **RFC 6347** | 🟢 **Низко (Архитектура)** | Кастомная KMP-реализация без C/Go-зависимостей (Pion / BoringSSL). |
| **5** | **Кодек-префиксы и Framing** | **RFC 3711, RFC 7741** | 🟢 **Дизайн (DPI компромисс)** | Префиксы кодеков (Opus TOC, VP8 Descriptor) открыты для мимикрии перед шифротекстом, нарушая каноничный SRTP. |

---

## 2. Детальный разбор и статус устранения

### ✅ Задача 1: Гарантия уникальности Nonce в ChaCha20-Poly1305 (RFC 8439) [ВЫПОЛНЕНО]

* **Файлы:**
  * [`core/src/commonMain/kotlin/com/whitertc/core/crypto/Hkdf.kt`](file:///mnt/dev_nvme/dev/white_rtc_public/whitertc-core/core/src/commonMain/kotlin/com/whitertc/core/crypto/Hkdf.kt)
  * [`core/src/commonMain/kotlin/com/whitertc/core/crypto/NoiseTunnelSession.kt`](file:///mnt/dev_nvme/dev/white_rtc_public/whitertc-core/core/src/commonMain/kotlin/com/whitertc/core/crypto/NoiseTunnelSession.kt)
  * [`core/src/commonTest/kotlin/com/whitertc/core/crypto/HkdfTest.kt`](file:///mnt/dev_nvme/dev/white_rtc_public/whitertc-core/core/src/commonTest/kotlin/com/whitertc/core/crypto/HkdfTest.kt)
* **Статус:** **Устранено**.
* **Реализация:**
  1. Реализован чистый KMP модуль `Hkdf.kt` (RFC 5869: extract, expand, extractAndExpand). Проверены эталонные векторы Test Cases 1, 2, 3.
  2. Введены фабричные методы `NoiseTunnelSession.createClient` и `createServer`, выводящие раздельные ключи:
     * `client_write_key` (`"whitertc client to server key"`)
     * `server_write_key` (`"whitertc server to client key"`)
  3. Пространство Nonce разделено старшим байтом:
     * `0x00` — Uplink (клиент шифрует, сервер расшифровывает)
     * `0x80` — Downlink (сервер шифрует, клиент расшифровывает)
  4. Обновлены все точки создания сессий в `WhiteTunnelEngine` (клиент) и `ClientSessionManager` (сервер), а также интеграционные тесты. Синхронизировано в `White Proxy`.

---

### ✅ Задача 2: Приведение экспорта ключей к RFC 5705 (Keying Material Exporter)

* **Файл:** [`core/src/commonMain/kotlin/com/whitertc/core/protocol/CovertDtlsEngine.kt:769`](file:///mnt/dev_nvme/dev/white_rtc_public/whitertc-core/core/src/commonMain/kotlin/com/whitertc/core/protocol/CovertDtlsEngine.kt#L769)
* **Статус:** ИСПРАВЛЕНО (Февраль 2026)
* **Проблема:**
  В методе `finalizeAndTransitionToSrtp()` псевдослучайная функция вызывалась как:
  `tls12PrfSha256(secret = transcriptHash, seed = "EXTRACTOR-dtls_srtp" + clientRandom + serverRandom, outLen = 56)`.
  По стандарту RFC 5705 аргумент `secret` обязан быть полноценным `master_secret` сессии TLS, а не хешем транскрипта.
* **Реализованное решение:**
  1. Реализован кроссплатформенный метод `CryptoProvider.computeEcdhSharedSecret(privateKey, peerPublicPoint65)`:
     * На JVM: JCA `KeyFactory` ("EC") + `KeyAgreement` ("ECDH") с кэшированным `ECParameterSpec` и извлечением 32-байтовой аффинной координаты X.
     * На Native: скалярное умножение `Secp256r1.computeSharedSecret` (`scalarMultiply(d, peerX, peerY)`) с возвратом 32-байтовой координаты X.
  2. В `CovertDtlsEngine` реализован парсинг 65-байтового uncompressed EC-поинта пира:
     * На клиенте из `HS_SERVER_KEY_EXCHANGE` (Flight 2).
     * На сервере из `HS_CLIENT_KEY_EXCHANGE` (Flight 3).
  3. В `finalizeAndTransitionToSrtp()` вычисляется честный RFC 8422 ECDH `pre_master_secret`, деривируется 48-байтовый TLS 1.2 `master_secret` (RFC 5246) и экстрактируются 56 байт DTLS-SRTP ключей по RFC 5705 / RFC 5764.
  4. Протестировано в `CryptoProviderTest` (JVM + Native) и `CovertDtlsEngineTest`. Синхронизировано в `White Proxy`.

---

### 🟢 Задача 3: Валидация сообщения Finished (RFC 5246 §7.4.9)

* **Файл:** [`core/src/commonMain/kotlin/com/whitertc/core/protocol/CovertDtlsEngine.kt`](file:///mnt/dev_nvme/dev/white_rtc_public/whitertc-core/core/src/commonMain/kotlin/com/whitertc/core/protocol/CovertDtlsEngine.kt)
* **Статус:** 🟢 **ИСПРАВЛЕНО (Февраль 2026)**
* **Решение:**
  1. Реализован парсер входящих записей DTLS ContentType `0x16` (Handshake) с Epoch 1.
  2. Из заголовка полезной нагрузки извлекается 8-байтный `explicitNonce` (2 байта epoch + 6 байт sequence number), конструируется 12-байтный GCM IV (`serverRandom[0..3] + explicitNonce`) и 13-байтный AAD (RFC 5246 §6.2.3.3).
  3. Полезная нагрузка расшифровывается через `aes128GcmDecrypt`.
  4. Проверяется тип хэндшейка `0x14` (Finished) и длина 12 байт `verify_data`.
  5. `verify_data` пира валидируется через `constantTimeEquals` против ожидаемого локального значения `PRF(master_secret, finished_label, Hash(handshakeTranscript))`.
  6. При несовпадении или ошибке аутентификации движок немедленно отправляет Fatal Alert `decrypt_error` (0x02, 0x33), переходит в состояние `FAILED` и блокирует переход в SRTP.
  7. Валидные Finished сообщения добавляются в локальный `handshakeTranscript` в строгом соответствии с секвенцией RFC 5246.
  8. Добавлены тесты защиты от подделки Finished записей (Flight 3 и Flight 4) в `CovertDtlsEngineTest`. Синхронизировано в `White Proxy`.

---

### 🟢 Задача 4: Развитие кастомного DTLS Handshake (KMP vs Pion/BoringSSL)

* **Контекст:**
  Решение писать чистый KMP-стек было продиктовано требованиями кроссплатформенности (Android, JVM, Linux x86_64, в перспективе iOS/macOS) без таскания CGO (Pion) или громоздких JNI биндингов BoringSSL.
* **План развития:**
  1. Довести текущий чистый KMP-движок `CovertDtlsEngine` до 100% формального соответствия RFC 6347 (state machine, retransmit timer, HelloVerifyRequest cookie support).
  2. Вынести интерфейс `DtlsEngineProvider`, позволяющий на платформах с доступным C/Go рантаймом при желании подставлять нативный BoringSSL/Pion.

---

### 🟢 Задача 5: Документирование и опциональность кодек-префиксов (DPI Camouflage vs Strict SRTP)

* **Файл:** [`core/src/commonMain/kotlin/com/whitertc/core/protocol/WebRtcMimicFramer.kt`](file:///mnt/dev_nvme/dev/white_rtc_public/whitertc-core/core/src/commonMain/kotlin/com/whitertc/core/protocol/WebRtcMimicFramer.kt)
* **Контекст:**
  В чистом SRTP (RFC 3711) весь полезный груз после фиксированного RTP-заголовка и расширений зашифрован. В WhiteRTC префиксы VP8 (7B) и Opus (1B TOC) намеренно вынесены в открытый вид, чтобы эвристические анализаторы ТСПУ видели валидный заголовок медиакодека с низкой энтропией до шифротекста.
* **План:**
  1. Зафиксировать эту модель угроз в архитектурной документации как осознанное отклонение для обхода сигнатурных блокировок.
  2. Добавить флаг конфигурации `strictSrtpPayload: Boolean` (по умолчанию `false` для обхода ТСПУ, `true` для строгого соответствия RFC 3711).
