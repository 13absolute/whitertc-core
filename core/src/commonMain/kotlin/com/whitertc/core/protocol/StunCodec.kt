package com.whitertc.core.protocol

import com.whitertc.core.buffer.BufferView
import com.whitertc.core.crypto.CryptoProvider
import com.whitertc.core.crypto.constantTimeEquals

/**
 * RFC 5389 / RFC 5766 STUN and TURN Protocol Codec.
 * Pure Kotlin Multiplatform implementation operating on [BufferView].
 */
object StunCodec {
    const val MAGIC_COOKIE: Int = 0x2112A442
    const val STUN_HEADER_LENGTH: Int = 20

    // STUN / TURN Message Types
    const val BINDING_REQUEST: Short = 0x0001
    const val BINDING_SUCCESS: Short = 0x0101
    /** RFC 5389 Binding Error Response. Deliberately suppressed in TurnDataplaneRouter (silent drop) to prevent GFW/TSPU active probe fingerprinting. */
    const val BINDING_ERROR: Short = 0x0111

    const val ALLOCATE_REQUEST: Short = 0x0003
    const val ALLOCATE_SUCCESS: Short = 0x0103
    const val ALLOCATE_ERROR: Short = 0x0113

    const val REFRESH_REQUEST: Short = 0x0004
    const val REFRESH_SUCCESS: Short = 0x0104
    const val REFRESH_ERROR: Short = 0x0114

    const val CREATE_PERMISSION_REQUEST: Short = 0x0008
    const val CREATE_PERMISSION_SUCCESS: Short = 0x0108
    const val CREATE_PERMISSION_ERROR: Short = 0x0118

    const val CHANNEL_BIND_REQUEST: Short = 0x0009
    const val CHANNEL_BIND_SUCCESS: Short = 0x0109
    const val CHANNEL_BIND_ERROR: Short = 0x0119

    const val SEND_INDICATION: Short = 0x0016
    const val DATA_INDICATION: Short = 0x0017

    // Attribute Types
    const val ATTR_MAPPED_ADDRESS: Short = 0x0001
    const val ATTR_USERNAME: Short = 0x0006
    const val ATTR_MESSAGE_INTEGRITY: Short = 0x0008
    const val ATTR_ERROR_CODE: Short = 0x0009
    const val ATTR_CHANNEL_NUMBER: Short = 0x000C
    const val ATTR_LIFETIME: Short = 0x000D
    const val ATTR_XOR_PEER_ADDRESS: Short = 0x0012
    const val ATTR_DATA: Short = 0x0013
    const val ATTR_REALM: Short = 0x0014
    const val ATTR_NONCE: Short = 0x0015
    const val ATTR_XOR_RELAYED_ADDRESS: Short = 0x0016
    const val ATTR_REQUESTED_ADDRESS_FAMILY: Short = 0x0017
    const val ATTR_REQUESTED_TRANSPORT: Short = 0x0019
    const val ATTR_XOR_MAPPED_ADDRESS: Short = 0x0020
    const val ATTR_PRIORITY: Short = 0x0024
    const val ATTR_USE_CANDIDATE: Short = 0x0025
    const val ATTR_FINGERPRINT: Short = 0x8028.toShort()
    const val ATTR_ICE_CONTROLLED: Short = 0x8029.toShort()
    const val ATTR_ICE_CONTROLLING: Short = 0x802A.toShort()

    data class StunMessage(
        val messageType: Short,
        val transactionId: ByteArray,
        val attributes: List<StunAttribute>
    ) {
        fun getAttribute(type: Short): StunAttribute? = attributes.firstOrNull { it.type == type }

        fun getErrorCode(): Pair<Int, String>? {
            val attr = getAttribute(ATTR_ERROR_CODE) as? StunAttribute.ErrorCode ?: return null
            return attr.code to attr.reason
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is StunMessage) return false
            return messageType == other.messageType &&
                    transactionId.contentEquals(other.transactionId) &&
                    attributes == other.attributes
        }

        override fun hashCode(): Int {
            var result = messageType.toInt()
            result = 31 * result + transactionId.contentHashCode()
            result = 31 * result + attributes.hashCode()
            return result
        }
    }

    sealed class StunAttribute(val type: Short) {
        data class Raw(val attrType: Short, val value: ByteArray) : StunAttribute(attrType) {
            override fun equals(other: Any?): Boolean =
                this === other || (other is Raw && attrType == other.attrType && value.contentEquals(other.value))
            override fun hashCode(): Int = 31 * attrType.toInt() + value.contentHashCode()
        }

        data class Text(val attrType: Short, val text: String) : StunAttribute(attrType)

        data class Lifetime(val seconds: Long) : StunAttribute(ATTR_LIFETIME)

        data class ChannelNumber(val channel: Short) : StunAttribute(ATTR_CHANNEL_NUMBER)

        data class XorSocketAddress(
            val attrType: Short,
            val host: String,
            val port: Int,
            val rawIp: ByteArray = ByteArray(0)
        ) : StunAttribute(attrType) {
            val hostString: String get() = host
            companion object {}

            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is XorSocketAddress) return false
                return attrType == other.attrType && host == other.host && port == other.port && rawIp.contentEquals(other.rawIp)
            }

            override fun hashCode(): Int {
                var result = attrType.toInt()
                result = 31 * result + host.hashCode()
                result = 31 * result + port
                result = 31 * result + rawIp.contentHashCode()
                return result
            }
        }

        data class ErrorCode(val code: Int, val reason: String) : StunAttribute(ATTR_ERROR_CODE)

        data class MessageIntegrity(val hmac: ByteArray) : StunAttribute(ATTR_MESSAGE_INTEGRITY) {
            override fun equals(other: Any?): Boolean =
                this === other || (other is MessageIntegrity && hmac.contentEquals(other.hmac))
            override fun hashCode(): Int = hmac.contentHashCode()
        }

        data class Data(val data: ByteArray) : StunAttribute(ATTR_DATA) {
            override fun equals(other: Any?): Boolean =
                this === other || (other is Data && data.contentEquals(other.data))
            override fun hashCode(): Int = data.contentHashCode()
        }

        data class RequestedAddressFamily(val family: Byte) : StunAttribute(ATTR_REQUESTED_ADDRESS_FAMILY)

        data class Fingerprint(val crc: Long) : StunAttribute(ATTR_FINGERPRINT)

        data class UInt32(val attrType: Short, val value: Long) : StunAttribute(attrType)

        data class UInt64(val attrType: Short, val value: Long) : StunAttribute(attrType)

        data class Empty(val attrType: Short) : StunAttribute(attrType)
    }

    const val ADDRESS_FAMILY_IPV4: Byte = 0x01
    const val ADDRESS_FAMILY_IPV6: Byte = 0x02

    /**
     * Determines whether a packet is a STUN message (0x0000..0x3FFF),
     * a ChannelData message (0x4000..0x7FFF), or something else.
     */
    fun isChannelData(firstTwoBytes: Short): Boolean {
        val unsigned = firstTwoBytes.toInt() and 0xFFFF
        return (unsigned and 0xC000) == 0x4000
    }

    fun isStunMessage(buffer: BufferView, offset: Int = 0): Boolean {
        if (buffer.capacity() - offset < STUN_HEADER_LENGTH) return false
        val firstTwoBytes = buffer.getShort(offset).toInt() and 0xFFFF
        if ((firstTwoBytes and 0xC000) != 0) return false
        val magic = buffer.getInt(offset + 4)
        return magic == MAGIC_COOKIE
    }

    /**
     * Encodes a STUN Message into [targetBuffer] at [offset].
     * If [integrityKey] is non-null (MD5 of username:realm:password), appends MESSAGE-INTEGRITY and FINGERPRINT.
     */
    fun encodeMessage(
        messageType: Short,
        transactionId: ByteArray,
        attributes: List<StunAttribute>,
        targetBuffer: BufferView,
        offset: Int = 0,
        integrityKey: ByteArray? = null,
        includeFingerprint: Boolean = false
    ): Int {
        require(transactionId.size == 12) { "Transaction ID must be 12 bytes" }
        val startPos = offset

        // 1. Placeholder for STUN header (20 bytes)
        targetBuffer.putShort(startPos, messageType)
        targetBuffer.putShort(startPos + 2, 0) // Length placeholder
        targetBuffer.putInt(startPos + 4, MAGIC_COOKIE)
        for (i in 0 until 12) {
            targetBuffer.put(startPos + 8 + i, transactionId[i])
        }

        var currPos = startPos + STUN_HEADER_LENGTH

        // 2. Write attributes
        for (attr in attributes) {
            currPos += writeAttribute(attr, targetBuffer, currPos, transactionId)
        }

        // 3. Append MESSAGE-INTEGRITY if key provided
        if (integrityKey != null) {
            val lengthBeforeMi = currPos - startPos - STUN_HEADER_LENGTH + 24 // +24 for MI attribute
            targetBuffer.putShort(startPos + 2, lengthBeforeMi.toShort())

            val hmacBytes = CryptoProvider.hmacSha1(integrityKey, targetBuffer, startPos, currPos - startPos)
            targetBuffer.putShort(currPos, ATTR_MESSAGE_INTEGRITY)
            targetBuffer.putShort(currPos + 2, 20) // HMAC-SHA1 is 20 bytes
            for (i in 0 until 20) {
                targetBuffer.put(currPos + 4 + i, hmacBytes[i])
            }
            currPos += 24
        }

        // 4. Append FINGERPRINT if requested (RFC 5389 Section 15.5)
        if (includeFingerprint) {
            val lengthWithFingerprint = currPos - startPos - STUN_HEADER_LENGTH + 8
            targetBuffer.putShort(startPos + 2, lengthWithFingerprint.toShort())

            val crc = computeFingerprint(targetBuffer, startPos, currPos - startPos)
            targetBuffer.putShort(currPos, ATTR_FINGERPRINT)
            targetBuffer.putShort(currPos + 2, 4)
            targetBuffer.putInt(currPos + 4, crc)
            currPos += 8
        }

        // Update final length in header (excluding 20-byte STUN header)
        val finalBodyLength = currPos - startPos - STUN_HEADER_LENGTH
        targetBuffer.putShort(startPos + 2, finalBodyLength.toShort())

        return currPos - startPos
    }

    fun createBindingRequest(
        transactionId: ByteArray = ByteArray(12).apply { CryptoProvider.secureRandomBytes(this) },
        targetBuffer: BufferView,
        offset: Int = 0,
        includeFingerprint: Boolean = false
    ): Int = encodeMessage(
        messageType = BINDING_REQUEST,
        transactionId = transactionId,
        attributes = emptyList(),
        targetBuffer = targetBuffer,
        offset = offset,
        includeFingerprint = includeFingerprint
    )

    fun createBindingSuccess(
        transactionId: ByteArray,
        clientAddress: StunAttribute.XorSocketAddress,
        targetBuffer: BufferView,
        offset: Int = 0,
        includeFingerprint: Boolean = false
    ): Int {
        val attrs = listOf(
            StunAttribute.XorSocketAddress(ATTR_XOR_PEER_ADDRESS, clientAddress.host, clientAddress.port, clientAddress.rawIp),
            StunAttribute.XorSocketAddress(ATTR_MAPPED_ADDRESS, clientAddress.host, clientAddress.port, clientAddress.rawIp)
        )
        return encodeMessage(
            messageType = BINDING_SUCCESS,
            transactionId = transactionId,
            attributes = attrs,
            targetBuffer = targetBuffer,
            offset = offset,
            includeFingerprint = includeFingerprint
        )
    }

    fun createIceBindingRequest(
        serverUfrag: String,
        clientUfrag: String,
        serverIcePwd: ByteArray,
        transactionId: ByteArray = ByteArray(12).apply { CryptoProvider.secureRandomBytes(this) },
        priority: Long = 0x6e0000ffL,
        tieBreaker: Long = 0x1234567890abcdefL,
        useCandidate: Boolean = true,
        targetBuffer: BufferView,
        offset: Int = 0
    ): Int {
        val attrs = buildList {
            add(StunAttribute.Text(ATTR_USERNAME, "$serverUfrag:$clientUfrag"))
            add(StunAttribute.UInt32(ATTR_PRIORITY, priority))
            if (useCandidate) {
                add(StunAttribute.Empty(ATTR_USE_CANDIDATE))
            }
            add(StunAttribute.UInt64(ATTR_ICE_CONTROLLING, tieBreaker))
        }
        return encodeMessage(
            messageType = BINDING_REQUEST,
            transactionId = transactionId,
            attributes = attrs,
            targetBuffer = targetBuffer,
            offset = offset,
            integrityKey = serverIcePwd,
            includeFingerprint = true
        )
    }

    fun createIceBindingRequest(
        serverUfrag: String,
        clientUfrag: String,
        serverIcePwd: ByteArray,
        transactionId: ByteArray = ByteArray(12).apply { CryptoProvider.secureRandomBytes(this) },
        priority: Long = 0x6e0000ffL,
        tieBreaker: Long = 0x1234567890abcdefL,
        useCandidate: Boolean = true
    ): ByteArray {
        val buf = BufferView.allocate(256)
        val len = createIceBindingRequest(
            serverUfrag = serverUfrag,
            clientUfrag = clientUfrag,
            serverIcePwd = serverIcePwd,
            transactionId = transactionId,
            priority = priority,
            tieBreaker = tieBreaker,
            useCandidate = useCandidate,
            targetBuffer = buf
        )
        val out = ByteArray(len)
        for (i in 0 until len) {
            out[i] = buf.get(i)
        }
        return out
    }

    fun createIceBindingSuccess(
        transactionId: ByteArray,
        clientAddress: StunAttribute.XorSocketAddress,
        serverIcePwd: ByteArray,
        targetBuffer: BufferView,
        offset: Int = 0
    ): Int {
        val attrs = listOf(
            StunAttribute.XorSocketAddress(ATTR_XOR_MAPPED_ADDRESS, clientAddress.host, clientAddress.port, clientAddress.rawIp)
        )
        return encodeMessage(
            messageType = BINDING_SUCCESS,
            transactionId = transactionId,
            attributes = attrs,
            targetBuffer = targetBuffer,
            offset = offset,
            integrityKey = serverIcePwd,
            includeFingerprint = true
        )
    }

    fun createIceBindingSuccess(
        transactionId: ByteArray,
        clientAddress: StunAttribute.XorSocketAddress,
        serverIcePwd: ByteArray
    ): ByteArray {
        val buf = BufferView.allocate(128)
        val len = createIceBindingSuccess(transactionId, clientAddress, serverIcePwd, buf)
        val out = ByteArray(len)
        for (i in 0 until len) {
            out[i] = buf.get(i)
        }
        return out
    }

    fun computeFingerprint(buffer: BufferView, startPos: Int, length: Int): Int {
        val crc = CryptoProvider.crc32(buffer, startPos, length)
        return (crc xor 0x5354554EL).toInt()
    }

    /**
     * Verifies the RFC 5389 / RFC 8489 MESSAGE-INTEGRITY HMAC-SHA1 attribute.
     */
    fun verifyMessageIntegrity(buffer: BufferView, key: ByteArray, startPos: Int = 0, length: Int = buffer.capacity() - startPos): Boolean {
        if (length < STUN_HEADER_LENGTH + 24) return false

        val decoded = decodeMessage(buffer, startPos, length) ?: return false
        val miAttr = decoded.getAttribute(ATTR_MESSAGE_INTEGRITY) as? StunAttribute.MessageIntegrity ?: return false

        val hasFingerprint = decoded.getAttribute(ATTR_FINGERPRINT) != null
        val fpLen = if (hasFingerprint) 8 else 0

        val miAttrOffset = startPos + length - fpLen - 24
        if (miAttrOffset < startPos + STUN_HEADER_LENGTH) return false

        val originalLen = buffer.getShort(startPos + 2)
        val lengthBeforeMi = miAttrOffset - startPos - STUN_HEADER_LENGTH + 24
        val expectedHmac: ByteArray
        try {
            buffer.putShort(startPos + 2, lengthBeforeMi.toShort())
            expectedHmac = CryptoProvider.hmacSha1(key, buffer, startPos, miAttrOffset - startPos)
        } finally {
            buffer.putShort(startPos + 2, originalLen)
        }
        return constantTimeEquals(expectedHmac, miAttr.hmac)
    }

    /**
     * Verifies the RFC 5389 FINGERPRINT CRC32 attribute if present.
     */
    fun verifyFingerprint(buffer: BufferView, startPos: Int = 0, length: Int = buffer.capacity() - startPos): Boolean {
        if (length < STUN_HEADER_LENGTH + 8) return false
        val decoded = decodeMessage(buffer, startPos, length) ?: return false
        val fpAttr = decoded.getAttribute(ATTR_FINGERPRINT) as? StunAttribute.Fingerprint ?: return false

        val computedCrc = computeFingerprint(buffer, startPos, length - 8)
        return computedCrc == fpAttr.crc.toInt()
    }

    /**
     * Decodes a STUN Message from [buffer].
     */
    fun decodeMessage(buffer: BufferView, offset: Int = 0, length: Int = buffer.capacity() - offset): StunMessage? {
        if (length < STUN_HEADER_LENGTH) return null
        val startPos = offset

        val messageType = buffer.getShort(startPos)
        val messageLength = buffer.getShort(startPos + 2).toInt() and 0xFFFF
        val magic = buffer.getInt(startPos + 4)
        if (magic != MAGIC_COOKIE) {
            return null
        }

        val transactionId = ByteArray(12)
        for (i in 0 until 12) {
            transactionId[i] = buffer.get(startPos + 8 + i)
        }

        if (length < STUN_HEADER_LENGTH + messageLength) {
            return null
        }

        val endPos = startPos + STUN_HEADER_LENGTH + messageLength
        val attributes = mutableListOf<StunAttribute>()
        var currPos = startPos + STUN_HEADER_LENGTH

        while (currPos < endPos) {
            if (endPos - currPos < 4) break
            val attrType = buffer.getShort(currPos)
            val attrLen = buffer.getShort(currPos + 2).toInt() and 0xFFFF

            if (endPos - currPos - 4 < attrLen) break
            val attrStart = currPos + 4

            val attr = when (attrType) {
                ATTR_USERNAME, ATTR_REALM, ATTR_NONCE -> {
                    val bytes = ByteArray(attrLen)
                    for (i in 0 until attrLen) bytes[i] = buffer.get(attrStart + i)
                    StunAttribute.Text(attrType, bytes.decodeToString())
                }
                ATTR_LIFETIME -> {
                    if (attrLen >= 4) StunAttribute.Lifetime(buffer.getInt(attrStart).toLong() and 0xFFFFFFFFL)
                    else null
                }
                ATTR_CHANNEL_NUMBER -> {
                    if (attrLen >= 2) {
                        val ch = buffer.getShort(attrStart)
                        StunAttribute.ChannelNumber(ch)
                    } else null
                }
                ATTR_ERROR_CODE -> {
                    if (attrLen >= 4) {
                        val errClass = buffer.get(attrStart + 2).toInt() and 0x07
                        val errNumber = buffer.get(attrStart + 3).toInt() and 0xFF
                        val code = errClass * 100 + errNumber
                        val reasonLen = attrLen - 4
                        val reasonBytes = ByteArray(reasonLen)
                        for (i in 0 until reasonLen) reasonBytes[i] = buffer.get(attrStart + 4 + i)
                        StunAttribute.ErrorCode(code, reasonBytes.decodeToString())
                    } else null
                }
                ATTR_XOR_PEER_ADDRESS, ATTR_XOR_RELAYED_ADDRESS, ATTR_MAPPED_ADDRESS, ATTR_XOR_MAPPED_ADDRESS -> {
                    readXorAddress(attrType, attrLen, buffer, attrStart, transactionId)
                }
                ATTR_PRIORITY -> {
                    if (attrLen >= 4) StunAttribute.UInt32(attrType, buffer.getInt(attrStart).toLong() and 0xFFFFFFFFL)
                    else null
                }
                ATTR_USE_CANDIDATE -> {
                    StunAttribute.Empty(attrType)
                }
                ATTR_ICE_CONTROLLING, ATTR_ICE_CONTROLLED -> {
                    if (attrLen >= 8) StunAttribute.UInt64(attrType, buffer.getLong(attrStart))
                    else null
                }
                ATTR_MESSAGE_INTEGRITY -> {
                    val bytes = ByteArray(attrLen)
                    for (i in 0 until attrLen) bytes[i] = buffer.get(attrStart + i)
                    StunAttribute.MessageIntegrity(bytes)
                }
                ATTR_DATA -> {
                    val bytes = ByteArray(attrLen)
                    for (i in 0 until attrLen) bytes[i] = buffer.get(attrStart + i)
                    StunAttribute.Data(bytes)
                }
                ATTR_REQUESTED_ADDRESS_FAMILY -> {
                    if (attrLen >= 1) {
                        val fam = buffer.get(attrStart)
                        StunAttribute.RequestedAddressFamily(fam)
                    } else null
                }
                ATTR_FINGERPRINT -> {
                    if (attrLen >= 4) {
                        val crc = buffer.getInt(attrStart).toLong() and 0xFFFFFFFFL
                        StunAttribute.Fingerprint(crc)
                    } else null
                }
                else -> {
                    val bytes = ByteArray(attrLen)
                    for (i in 0 until attrLen) bytes[i] = buffer.get(attrStart + i)
                    StunAttribute.Raw(attrType, bytes)
                }
            }

            if (attr != null) attributes.add(attr)

            val pad = (4 - (attrLen % 4)) % 4
            currPos = attrStart + attrLen + pad
        }

        return StunMessage(messageType, transactionId, attributes)
    }

    private fun writeAttribute(
        attr: StunAttribute,
        buf: BufferView,
        offset: Int,
        transactionId: ByteArray
    ): Int {
        var pos = offset
        when (attr) {
            is StunAttribute.Text -> {
                val bytes = attr.text.encodeToByteArray()
                buf.putShort(pos, attr.attrType)
                buf.putShort(pos + 2, bytes.size.toShort())
                pos += 4
                for (b in bytes) buf.put(pos++, b)
                val pad = (4 - (bytes.size % 4)) % 4
                repeat(pad) { buf.put(pos++, 0) }
            }
            is StunAttribute.Lifetime -> {
                buf.putShort(pos, ATTR_LIFETIME)
                buf.putShort(pos + 2, 4)
                buf.putInt(pos + 4, attr.seconds.toInt())
                pos += 8
            }
            is StunAttribute.ChannelNumber -> {
                buf.putShort(pos, ATTR_CHANNEL_NUMBER)
                buf.putShort(pos + 2, 4)
                buf.putShort(pos + 4, attr.channel)
                buf.putShort(pos + 6, 0) // RFFU padding
                pos += 8
            }
            is StunAttribute.ErrorCode -> {
                val reasonBytes = attr.reason.encodeToByteArray()
                buf.putShort(pos, ATTR_ERROR_CODE)
                buf.putShort(pos + 2, (4 + reasonBytes.size).toShort())
                buf.putShort(pos + 4, 0) // Reserved 2 bytes
                buf.put(pos + 6, (attr.code / 100).toByte())
                buf.put(pos + 7, (attr.code % 100).toByte())
                pos += 8
                for (b in reasonBytes) buf.put(pos++, b)
                val pad = (4 - ((4 + reasonBytes.size) % 4)) % 4
                repeat(pad) { buf.put(pos++, 0) }
            }
            is StunAttribute.XorSocketAddress -> {
                pos += writeXorAddress(attr, buf, pos, transactionId)
            }
            is StunAttribute.Raw -> {
                buf.putShort(pos, attr.attrType)
                buf.putShort(pos + 2, attr.value.size.toShort())
                pos += 4
                for (b in attr.value) buf.put(pos++, b)
                val pad = (4 - (attr.value.size % 4)) % 4
                repeat(pad) { buf.put(pos++, 0) }
            }
            is StunAttribute.MessageIntegrity -> {
                buf.putShort(pos, ATTR_MESSAGE_INTEGRITY)
                buf.putShort(pos + 2, attr.hmac.size.toShort())
                pos += 4
                for (b in attr.hmac) buf.put(pos++, b)
            }
            is StunAttribute.Data -> {
                buf.putShort(pos, ATTR_DATA)
                buf.putShort(pos + 2, attr.data.size.toShort())
                pos += 4
                for (b in attr.data) buf.put(pos++, b)
                val pad = (4 - (attr.data.size % 4)) % 4
                repeat(pad) { buf.put(pos++, 0) }
            }
            is StunAttribute.RequestedAddressFamily -> {
                buf.putShort(pos, ATTR_REQUESTED_ADDRESS_FAMILY)
                buf.putShort(pos + 2, 4)
                buf.put(pos + 4, attr.family)
                buf.put(pos + 5, 0); buf.put(pos + 6, 0); buf.put(pos + 7, 0)
                pos += 8
            }
            is StunAttribute.Fingerprint -> {
                buf.putShort(pos, ATTR_FINGERPRINT)
                buf.putShort(pos + 2, 4)
                buf.putInt(pos + 4, attr.crc.toInt())
                pos += 8
            }
            is StunAttribute.UInt32 -> {
                buf.putShort(pos, attr.attrType)
                buf.putShort(pos + 2, 4)
                buf.putInt(pos + 4, attr.value.toInt())
                pos += 8
            }
            is StunAttribute.UInt64 -> {
                buf.putShort(pos, attr.attrType)
                buf.putShort(pos + 2, 8)
                buf.putLong(pos + 4, attr.value)
                pos += 12
            }
            is StunAttribute.Empty -> {
                buf.putShort(pos, attr.attrType)
                buf.putShort(pos + 2, 0)
                pos += 4
            }
        }
        return pos - offset
    }

    private fun readXorAddress(
        attrType: Short,
        attrLen: Int,
        buf: BufferView,
        offset: Int,
        transactionId: ByteArray
    ): StunAttribute.XorSocketAddress? {
        if (attrLen < 8) return null
        val family = buf.get(offset + 1).toInt() and 0xFF
        val xorPort = buf.getShort(offset + 2).toInt() and 0xFFFF
        val port = xorPort xor (MAGIC_COOKIE ushr 16)

        return when (family.toByte()) {
            ADDRESS_FAMILY_IPV4 -> {
                val xorIp = buf.getInt(offset + 4)
                val ipInt = xorIp xor MAGIC_COOKIE
                val b0 = (ipInt ushr 24) and 0xFF
                val b1 = (ipInt ushr 16) and 0xFF
                val b2 = (ipInt ushr 8) and 0xFF
                val b3 = ipInt and 0xFF
                val rawIp = byteArrayOf(b0.toByte(), b1.toByte(), b2.toByte(), b3.toByte())
                val host = "$b0.$b1.$b2.$b3"
                StunAttribute.XorSocketAddress(attrType, host, port, rawIp)
            }
            ADDRESS_FAMILY_IPV6 -> {
                if (attrLen < 20) return null
                val xorBlock = ByteArray(16)
                xorBlock[0] = (MAGIC_COOKIE ushr 24).toByte()
                xorBlock[1] = (MAGIC_COOKIE ushr 16).toByte()
                xorBlock[2] = (MAGIC_COOKIE ushr 8).toByte()
                xorBlock[3] = MAGIC_COOKIE.toByte()
                for (i in 0 until 12) {
                    xorBlock[4 + i] = transactionId[i]
                }
                val rawIp = ByteArray(16)
                for (i in 0 until 16) {
                    rawIp[i] = (buf.get(offset + 4 + i).toInt() xor xorBlock[i].toInt()).toByte()
                }
                val hexParts = mutableListOf<String>()
                for (i in 0 until 8) {
                    val hi = rawIp[i * 2].toInt() and 0xFF
                    val lo = rawIp[i * 2 + 1].toInt() and 0xFF
                    val value = (hi shl 8) or lo
                    hexParts.add(value.toString(16))
                }
                val host = hexParts.joinToString(":")
                StunAttribute.XorSocketAddress(attrType, host, port, rawIp)
            }
            else -> null
        }
    }

    private fun writeXorAddress(
        attr: StunAttribute.XorSocketAddress,
        buf: BufferView,
        offset: Int,
        transactionId: ByteArray
    ): Int {
        val xorPort = (attr.port xor (MAGIC_COOKIE ushr 16)).toShort()
        val rawIp = if (attr.rawIp.isNotEmpty()) {
            attr.rawIp
        } else {
            parseIpStringToBytes(attr.host)
        }

        if (rawIp != null && rawIp.size == 4) {
            buf.putShort(offset, attr.attrType)
            buf.putShort(offset + 2, 8)
            buf.put(offset + 4, 0)
            buf.put(offset + 5, ADDRESS_FAMILY_IPV4)
            buf.putShort(offset + 6, xorPort)
            val ipInt = ((rawIp[0].toInt() and 0xFF) shl 24) or
                    ((rawIp[1].toInt() and 0xFF) shl 16) or
                    ((rawIp[2].toInt() and 0xFF) shl 8) or
                    (rawIp[3].toInt() and 0xFF)
            val xorIp = ipInt xor MAGIC_COOKIE
            buf.putInt(offset + 8, xorIp)
            return 12
        } else if (rawIp != null && rawIp.size == 16) {
            buf.putShort(offset, attr.attrType)
            buf.putShort(offset + 2, 20)
            buf.put(offset + 4, 0)
            buf.put(offset + 5, ADDRESS_FAMILY_IPV6)
            buf.putShort(offset + 6, xorPort)
            val xorBlock = ByteArray(16)
            xorBlock[0] = (MAGIC_COOKIE ushr 24).toByte()
            xorBlock[1] = (MAGIC_COOKIE ushr 16).toByte()
            xorBlock[2] = (MAGIC_COOKIE ushr 8).toByte()
            xorBlock[3] = MAGIC_COOKIE.toByte()
            for (i in 0 until 12) {
                xorBlock[4 + i] = transactionId[i]
            }
            for (i in 0 until 16) {
                buf.put(offset + 8 + i, (rawIp[i].toInt() xor xorBlock[i].toInt()).toByte())
            }
            return 24
        } else {
            return 0
        }
    }

    private fun parseIpStringToBytes(host: String): ByteArray? {
        val ipv4Parts = host.split('.')
        if (ipv4Parts.size == 4) {
            val bytes = ByteArray(4)
            for (i in 0 until 4) {
                val part = ipv4Parts[i].toIntOrNull() ?: return null
                if (part !in 0..255) return null
                bytes[i] = part.toByte()
            }
            return bytes
        }
        val ipv6Parts = host.split(':')
        if (ipv6Parts.size in 3..8) {
            // Simplified IPv6 parser
            val bytes = ByteArray(16)
            var idx = 0
            for (part in ipv6Parts) {
                if (part.isEmpty()) continue
                val value = part.toIntOrNull(16) ?: return null
                if (idx + 1 < 16) {
                    bytes[idx++] = (value ushr 8).toByte()
                    bytes[idx++] = value.toByte()
                }
            }
            return bytes
        }
        return null
    }

    /**
     * Calculates MD5(username:realm:password) for short/long-term TURN credential authentication.
     */
    fun computeKey(username: String, realm: String, password: String): ByteArray {
        return CryptoProvider.md5("$username:$realm:$password".encodeToByteArray())
    }
}
