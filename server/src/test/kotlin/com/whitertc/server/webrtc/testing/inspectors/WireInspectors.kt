package com.whitertc.server.webrtc.testing.inspectors

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.CRC32
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

// ============================================================================
// 1. Классификатор первого байта по RFC 7983
// ============================================================================
enum class Rfc7983Protocol {
    STUN,         // 0..3
    ZRTP,         // 16..19
    DTLS,         // 20..63
    TURN_CHANNEL, // 64..79
    RTP_OR_RTCP,  // 128..191
    FORBIDDEN     // Любое другое значение -> мгновенный флаг для DPI/ТСПУ
}

object Rfc7983DemuxInspector {
    fun classifyFirstByte(firstByteUnsigned: Int): Rfc7983Protocol = when (firstByteUnsigned) {
        in 0..3 -> Rfc7983Protocol.STUN
        in 16..19 -> Rfc7983Protocol.ZRTP
        in 20..63 -> Rfc7983Protocol.DTLS
        in 64..79 -> Rfc7983Protocol.TURN_CHANNEL
        in 128..191 -> Rfc7983Protocol.RTP_OR_RTCP
        else -> Rfc7983Protocol.FORBIDDEN
    }
}

// ============================================================================
// 2. Инспектор STUN (RFC 8489) и безопасности MESSAGE-INTEGRITY / FINGERPRINT
// ============================================================================
data class StunAttribute(
    val type: Int,
    val length: Int,
    val value: ByteArray,
    val offsetInPacket: Int
)

data class ParsedStunMessage(
    val messageType: Int,
    val messageLength: Int,
    val magicCookie: Int,
    val transactionId: ByteArray,
    val attributes: List<StunAttribute>,
    val attributesAfterMessageIntegrity: List<StunAttribute>
)

object StunWireInspector {
    const val MAGIC_COOKIE = 0x2112A442
    const val FINGERPRINT_XOR_MASK = 0x5354554E
    const val ATTR_USERNAME = 0x0006
    const val ATTR_MESSAGE_INTEGRITY = 0x0008
    const val ATTR_MESSAGE_INTEGRITY_SHA256 = 0x001C
    const val ATTR_FINGERPRINT = 0x8028
    const val ATTR_ICE_CONTROLLED = 0x8029
    const val ATTR_ICE_CONTROLLING = 0x802A
    const val ATTR_PRIORITY = 0x0024
    const val ATTR_USE_CANDIDATE = 0x0025

    fun parse(raw: ByteArray): ParsedStunMessage {
        require(raw.size >= 20) { "STUN-пакет меньше минимального заголовка 20 байт: ${raw.size}" }
        val buf = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val type = buf.short.toInt() and 0xFFFF
        require((type and 0xC000) == 0) { "Первые два бита STUN-заголовка обязаны быть нулями (RFC 8489 §5)" }

        val length = buf.short.toInt() and 0xFFFF
        require(length % 4 == 0) { "Длина тела STUN должна быть кратна 4 байтам (выравнивание 32 бит): $length" }
        require(raw.size == 20 + length) { "Несовпадение поля Message Length ($length) и реального размера (${raw.size - 20})" }

        val cookie = buf.int
        require(cookie == MAGIC_COOKIE) {
            "Неверный STUN Magic Cookie: 0x${cookie.toString(16)}, ожидался 0x2112a442"
        }

        val txId = ByteArray(12)
        buf.get(txId)

        val attrs = mutableListOf<StunAttribute>()
        val trailingAfterIntegrity = mutableListOf<StunAttribute>()
        var seenIntegrity = false

        while (buf.remaining() >= 4) {
            val attrOffset = buf.position()
            val attrType = buf.short.toInt() and 0xFFFF
            val attrLen = buf.short.toInt() and 0xFFFF
            require(buf.remaining() >= attrLen) {
                "Атрибут 0x${attrType.toString(16)} выходит за границы пакета"
            }
            val attrVal = ByteArray(attrLen)
            buf.get(attrVal)

            val padding = (4 - (attrLen % 4)) % 4
            require(buf.remaining() >= padding) { "Недостаточно байт для 32-битного выравнивания атрибута" }
            buf.position(buf.position() + padding)

            val attr = StunAttribute(attrType, attrLen, attrVal, attrOffset)
            attrs.add(attr)
            if (seenIntegrity) {
                trailingAfterIntegrity.add(attr)
            }
            if (attrType == ATTR_MESSAGE_INTEGRITY || attrType == ATTR_MESSAGE_INTEGRITY_SHA256) {
                seenIntegrity = true
            }
        }

        return ParsedStunMessage(type, length, cookie, txId, attrs, trailingAfterIntegrity)
    }

    /**
     * Проверяет атрибут FINGERPRINT (CRC-32 по префиксу сообщения XOR 0x5354554e, RFC 8489).
     */
    fun verifyFingerprint(raw: ByteArray, parsed: ParsedStunMessage): Boolean {
        val fpAttr = parsed.attributes.lastOrNull { it.type == ATTR_FINGERPRINT } ?: return false
        if (fpAttr.length != 4) return false
        val expectedCrc = ByteBuffer.wrap(fpAttr.value).order(ByteOrder.BIG_ENDIAN).int

        val crc32 = CRC32()
        crc32.update(raw, 0, fpAttr.offsetInPacket)
        val computed = (crc32.value.toInt()) xor FINGERPRINT_XOR_MASK
        return computed == expectedCrc
    }

    /**
     * Проверяет MESSAGE-INTEGRITY (HMAC-SHA1) с обязательной перезаписью поля длины в заголовке
     * до конца самого атрибута MESSAGE-INTEGRITY (24 байта, без учета FINGERPRINT).
     */
    fun verifyMessageIntegrity(raw: ByteArray, parsed: ParsedStunMessage, icePassword: String): Boolean {
        val miAttr = parsed.attributes.firstOrNull { it.type == ATTR_MESSAGE_INTEGRITY } ?: return false
        if (miAttr.length != 20) return false

        val adjustedLength = (miAttr.offsetInPacket - 20) + 24
        val prefixCopy = raw.copyOfRange(0, miAttr.offsetInPacket)
        prefixCopy[2] = ((adjustedLength ushr 8) and 0xFF).toByte()
        prefixCopy[3] = (adjustedLength and 0xFF).toByte()

        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(icePassword.toByteArray(Charsets.UTF_8), "HmacSHA1"))
        val computedHmac = mac.doFinal(prefixCopy)
        return computedHmac.contentEquals(miAttr.value)
    }
}

// ============================================================================
// 3. Инспектор записей и хендшейков DTLS 1.2 / 1.3 (RFC 6347 / RFC 9147)
// ============================================================================
data class DtlsRecordHeader(
    val contentType: Int,      // 20=CCS, 21=Alert, 22=Handshake, 23=AppData, 24=Heartbeat
    val version: Int,          // 0xFEFF (1.0), 0xFEFD (1.2), 0xFEFC (1.3)
    val epoch: Int,
    val sequenceNumber: Long,  // 48-битный номер записи
    val length: Int,
    val payload: ByteArray
)

data class DtlsClientHelloInfo(
    val clientVersion: Int,
    val random: ByteArray,
    val sessionId: ByteArray,
    val cookie: ByteArray,
    val cipherSuites: List<Int>,
    val compressionMethods: List<Int>,
    val extensions: Map<Int, ByteArray>,
    val extensionOrder: List<Int>,
    val srtpProfiles: List<Int>
) {
    /**
     * Генерирует строку отпечатка в стиле JA3D для проверки уникальности и рандомизации.
     * Формат: Version,Ciphers,Extensions,EllipticCurves(0x000a),EllipticCurveFormats(0x000b)
     */
    fun toJa3dFingerprint(): String {
        val greaseMask = setOf(
            0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
            0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa
        )
        val cleanCiphers = cipherSuites.filterNot { it in greaseMask }.joinToString("-")
        val cleanExts = extensionOrder.filterNot { it in greaseMask }.joinToString("-")

        val groupsExt = extensions[0x000A]
        val groupsStr = if (groupsExt != null && groupsExt.size >= 2) {
            val buf = ByteBuffer.wrap(groupsExt).order(ByteOrder.BIG_ENDIAN)
            val listLen = buf.short.toInt() and 0xFFFF
            val groups = mutableListOf<Int>()
            while (buf.remaining() >= 2 && groups.size * 2 < listLen) {
                val g = buf.short.toInt() and 0xFFFF
                if (g !in greaseMask) groups.add(g)
            }
            groups.joinToString("-")
        } else ""

        val formatsExt = extensions[0x000B]
        val formatsStr = if (formatsExt != null && formatsExt.isNotEmpty()) {
            val len = formatsExt[0].toInt() and 0xFF
            (1..minOf(len, formatsExt.size - 1)).map { formatsExt[it].toInt() and 0xFF }.joinToString("-")
        } else ""

        return "$clientVersion,$cleanCiphers,$cleanExts,$groupsStr,$formatsStr"
    }

    fun toJa3dMd5(): String {
        val md5 = MessageDigest.getInstance("MD5").digest(toJa3dFingerprint().toByteArray(Charsets.US_ASCII))
        return md5.joinToString("") { "%02x".format(it) }
    }
}

object DtlsWireInspector {
    const val CONTENT_CHANGE_CIPHER_SPEC = 20
    const val CONTENT_ALERT = 21
    const val CONTENT_HANDSHAKE = 22
    const val CONTENT_APPLICATION_DATA = 23

    const val HANDSHAKE_CLIENT_HELLO = 1
    const val HANDSHAKE_SERVER_HELLO = 2
    const val HANDSHAKE_HELLO_VERIFY_REQUEST = 3

    const val EXT_SUPPORTED_GROUPS = 0x000A
    const val EXT_EC_POINT_FORMATS = 0x000B
    const val EXT_SIGNATURE_ALGORITHMS = 0x000D
    const val EXT_USE_SRTP = 0x000E
    const val EXT_ALPN = 0x0010
    const val EXT_EXTENDED_MASTER_SECRET = 0x0017
    const val EXT_SUPPORTED_VERSIONS = 0x002B
    const val EXT_CONNECTION_ID = 0x0036
    const val EXT_RENEGOTIATION_INFO = 0xFF01

    /**
     * Разбирает одну или несколько DTLS-записей (13-байтовый заголовок), упакованных в UDP-датаграмму.
     */
    fun parseRecords(datagram: ByteArray): List<DtlsRecordHeader> {
        val records = mutableListOf<DtlsRecordHeader>()
        val buf = ByteBuffer.wrap(datagram).order(ByteOrder.BIG_ENDIAN)
        while (buf.remaining() >= 13) {
            val type = buf.get().toInt() and 0xFF
            val version = buf.short.toInt() and 0xFFFF
            val epoch = buf.short.toInt() and 0xFFFF
            val seqHigh = (buf.short.toLong() and 0xFFFFL) shl 32
            val seqLow = buf.int.toLong() and 0xFFFFFFFFL
            val seq = seqHigh or seqLow
            val len = buf.short.toInt() and 0xFFFF
            require(buf.remaining() >= len) {
                "Длина записи DTLS ($len) превышает остаток UDP-пакета (${buf.remaining()})"
            }
            val payload = ByteArray(len)
            buf.get(payload)
            records.add(DtlsRecordHeader(type, version, epoch, seq, len, payload))
        }
        require(buf.remaining() == 0) { "Хвостовые байты (${buf.remaining()}) после записей DTLS" }
        return records
    }

    /**
     * Извлекает и парсит ClientHello из записи Handshake (epoch 0).
     */
    fun parseClientHello(recordPayload: ByteArray): DtlsClientHelloInfo? {
        if (recordPayload.size < 12) return null
        val buf = ByteBuffer.wrap(recordPayload).order(ByteOrder.BIG_ENDIAN)
        val msgType = buf.get().toInt() and 0xFF
        if (msgType != HANDSHAKE_CLIENT_HELLO) return null

        val totalLen = ((buf.get().toInt() and 0xFF) shl 16) or
            ((buf.get().toInt() and 0xFF) shl 8) or
            (buf.get().toInt() and 0xFF)
        val messageSeq = buf.short.toInt() and 0xFFFF
        val fragOffset = ((buf.get().toInt() and 0xFF) shl 16) or
            ((buf.get().toInt() and 0xFF) shl 8) or
            (buf.get().toInt() and 0xFF)
        val fragLen = ((buf.get().toInt() and 0xFF) shl 16) or
            ((buf.get().toInt() and 0xFF) shl 8) or
            (buf.get().toInt() and 0xFF)

        if (fragOffset != 0 || fragLen < totalLen || buf.remaining() < fragLen) {
            return null
        }

        val clientVersion = buf.short.toInt() and 0xFFFF
        val random = ByteArray(32).also { buf.get(it) }
        val sessionIdLen = buf.get().toInt() and 0xFF
        val sessionId = ByteArray(sessionIdLen).also { buf.get(it) }
        val cookieLen = buf.get().toInt() and 0xFF
        val cookie = ByteArray(cookieLen).also { buf.get(it) }

        val cipherBytesLen = buf.short.toInt() and 0xFFFF
        require(cipherBytesLen % 2 == 0) { "Длина списка Cipher Suites должна быть четной" }
        val ciphers = (0 until cipherBytesLen / 2).map { buf.short.toInt() and 0xFFFF }

        val compMethodsLen = buf.get().toInt() and 0xFF
        val compMethods = (0 until compMethodsLen).map { buf.get().toInt() and 0xFF }

        val extensions = linkedMapOf<Int, ByteArray>()
        val extOrder = mutableListOf<Int>()
        val srtpProfiles = mutableListOf<Int>()

        if (buf.remaining() >= 2) {
            val extsTotalLen = buf.short.toInt() and 0xFFFF
            val extEnd = buf.position() + extsTotalLen
            while (buf.position() + 4 <= extEnd) {
                val extType = buf.short.toInt() and 0xFFFF
                val extLen = buf.short.toInt() and 0xFFFF
                val extData = ByteArray(extLen).also { buf.get(it) }
                extensions[extType] = extData
                extOrder.add(extType)

                if (extType == EXT_USE_SRTP && extData.size >= 2) {
                    val srtpBuf = ByteBuffer.wrap(extData).order(ByteOrder.BIG_ENDIAN)
                    val profilesLen = srtpBuf.short.toInt() and 0xFFFF
                    repeat(profilesLen / 2) {
                        if (srtpBuf.remaining() >= 2) {
                            srtpProfiles.add(srtpBuf.short.toInt() and 0xFFFF)
                        }
                    }
                }
            }
        }

        return DtlsClientHelloInfo(
            clientVersion = clientVersion,
            random = random,
            sessionId = sessionId,
            cookie = cookie,
            cipherSuites = ciphers,
            compressionMethods = compMethods,
            extensions = extensions,
            extensionOrder = extOrder,
            srtpProfiles = srtpProfiles
        )
    }

    /**
     * Проверяет ServerHello на наличие уязвимости Pion V10 (присутствие supported_groups в ServerHello).
     */
    fun serverHelloContainsSupportedGroupsBug(recordPayload: ByteArray): Boolean {
        if (recordPayload.size < 12) return false
        val buf = ByteBuffer.wrap(recordPayload).order(ByteOrder.BIG_ENDIAN)
        val msgType = buf.get().toInt() and 0xFF
        if (msgType != HANDSHAKE_SERVER_HELLO) return false
        buf.position(12)
        if (buf.remaining() < 35) return false
        buf.short // version
        buf.position(buf.position() + 32) // random
        val sidLen = buf.get().toInt() and 0xFF
        if (buf.remaining() < sidLen + 3) return false
        buf.position(buf.position() + sidLen)
        buf.short // cipher_suite
        buf.get() // compression_method
        if (buf.remaining() < 2) return false
        val extsLen = buf.short.toInt() and 0xFFFF
        val end = minOf(buf.limit(), buf.position() + extsLen)
        while (buf.position() + 4 <= end) {
            val extType = buf.short.toInt() and 0xFFFF
            val extLen = buf.short.toInt() and 0xFFFF
            if (extType == EXT_SUPPORTED_GROUPS) return true
            if (buf.remaining() < extLen) break
            buf.position(buf.position() + extLen)
        }
        return false
    }
}

// ============================================================================
// 4. Инспектор открытых заголовков SRTP / RTP и расширений RFC 8285
// ============================================================================
data class RtpOneByteExtension(
    val id: Int,
    val data: ByteArray
)

data class ParsedRtpPacket(
    val version: Int,
    val paddingBit: Boolean,
    val extensionBit: Boolean,
    val csrcCount: Int,
    val markerBit: Boolean,
    val payloadType: Int,
    val sequenceNumber: Int,
    val timestamp: Long,
    val ssrc: Long,
    val extensionProfile: Int?,
    val oneByteExtensions: List<RtpOneByteExtension>,
    val encryptedPayloadAndTagSize: Int
)

object SrtpRtpWireInspector {
    const val RFC8285_ONE_BYTE_MAGIC = 0xBEDE

    /**
     * При rtcp-mux (RFC 5761) пакеты RTCP отличаются по второму байту (значения 192..223,
     * что соответствует запрещенному для RTP диапазону Payload Type 64..95 при наложении маски 0x7F).
     */
    fun isDemuxedRtcp(raw: ByteArray): Boolean {
        if (raw.size < 8) return false
        val secondByte = raw[1].toInt() and 0xFF
        return secondByte in 192..223
    }

    fun parseRtp(raw: ByteArray): ParsedRtpPacket {
        require(raw.size >= 12) { "Пакет SRTP меньше минимального заголовка RTP (12 байт): ${raw.size}" }
        val buf = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)

        val b0 = buf.get().toInt() and 0xFF
        val version = (b0 ushr 6) and 0x03
        val paddingBit = ((b0 ushr 5) and 0x01) == 1
        val extensionBit = ((b0 ushr 4) and 0x01) == 1
        val csrcCount = b0 and 0x0F

        val b1 = buf.get().toInt() and 0xFF
        val markerBit = ((b1 ushr 7) and 0x01) == 1
        val payloadType = b1 and 0x7F

        val seq = buf.short.toInt() and 0xFFFF
        val timestamp = buf.int.toLong() and 0xFFFFFFFFL
        val ssrc = buf.int.toLong() and 0xFFFFFFFFL

        val csrcBytes = csrcCount * 4
        require(buf.remaining() >= csrcBytes) { "Недостаточно байт для списка CSRC ($csrcCount)" }
        buf.position(buf.position() + csrcBytes)

        var extProfile: Int? = null
        val oneByteExts = mutableListOf<RtpOneByteExtension>()

        if (extensionBit) {
            require(buf.remaining() >= 4) { "Установлен бит X=1, но нет 4 байт заголовка расширения RFC 8285" }
            extProfile = buf.short.toInt() and 0xFFFF
            val extWords = buf.short.toInt() and 0xFFFF
            val extByteLength = extWords * 4
            require(buf.remaining() >= extByteLength) {
                "Длина расширения RTP ($extByteLength байт) выходит за пределы пакета"
            }
            val extBytes = ByteArray(extByteLength)
            buf.get(extBytes)

            if (extProfile == RFC8285_ONE_BYTE_MAGIC) {
                var i = 0
                while (i < extBytes.size) {
                    val b = extBytes[i].toInt() and 0xFF
                    if (b == 0x00) {
                        i++
                        continue
                    }
                    val id = (b ushr 4) and 0x0F
                    val len = (b and 0x0F) + 1
                    if (id == 15) break
                    require(i + 1 + len <= extBytes.size) {
                        "Однобайтовое расширение RTP ID=$id выходит за границы блока 0xBEDE"
                    }
                    val data = extBytes.copyOfRange(i + 1, i + 1 + len)
                    oneByteExts.add(RtpOneByteExtension(id, data))
                    i += 1 + len
                }
            }
        }

        return ParsedRtpPacket(
            version = version,
            paddingBit = paddingBit,
            extensionBit = extensionBit,
            csrcCount = csrcCount,
            markerBit = markerBit,
            payloadType = payloadType,
            sequenceNumber = seq,
            timestamp = timestamp,
            ssrc = ssrc,
            extensionProfile = extProfile,
            oneByteExtensions = oneByteExts,
            encryptedPayloadAndTagSize = buf.remaining()
        )
    }

    /**
     * Вычисляет эталонное 24-битное значение abs-send-time (6.18 fixed-point) из миллисекунд.
     */
    fun timeMsToAbsSendTime24(timeMs: Long): Int {
        return (((timeMs shl 18) + 500L) / 1000L).toInt() and 0x00FFFFFF
    }
}