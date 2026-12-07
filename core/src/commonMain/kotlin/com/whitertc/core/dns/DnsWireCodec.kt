package com.whitertc.core.dns

import kotlin.random.Random

/**
 * RFC 1035 + EDNS0 (RFC 6891) + DNS-0x20 wire-format DNS codec for WhiteRTC DNS tunneling.
 *
 * Uplink: QNAME `<base32-dotified>.<domain>.` with `QTYPE=TXT` and `OPT udpPayloadSize=1232`.
 * Downlink: Raw binary bytes inside TXT RDATA (chunked in <=255-byte length-prefixed strings),
 * echoing the original Question wire bytes verbatim to satisfy DNS-0x20 case preservation.
 */
object DnsWireCodec {
    const val DNS_HEADER_SIZE = 12
    const val EDNS_OPT_PAYLOAD_SIZE = 1232
    const val MIN_REQUIRED_EDNS_PAYLOAD = 512
    const val EDNS_OPT_RECORD_SIZE = 11 // 1B root + 2B TYPE(41) + 2B UDPSize + 4B extRCODE/flags + 2B RDLEN(0)
    const val TXT_CHUNK_MAX_LEN = 255
    const val DEFAULT_ANSWER_TTL_SECONDS = 60

    private const val CLASS_IN = 1
    private const val FLAG_QR = 0x8000
    private const val FLAG_AA = 0x0400
    private const val FLAG_TC = 0x0200
    private const val FLAG_RD = 0x0100
    private const val RCODE_MASK = 0x000F

    /**
     * Maximum raw bytes that fit in a single TXT response Answer under [ednsPayloadSize]
     * given the echoed [rawQuestionLen].
     */
    fun maxDownlinkPayloadBytes(
        rawQuestionLen: Int,
        ednsPayloadSize: Int = EDNS_OPT_PAYLOAD_SIZE
    ): Int {
        // Header (12) + Question + Answer RR header (2B name ptr + 2B type + 2B class + 4B TTL + 2B rdlen = 12B) + OPT (11B)
        val fixedOverhead = DNS_HEADER_SIZE + rawQuestionLen + 12 + EDNS_OPT_RECORD_SIZE
        val availableRdata = (ednsPayloadSize - fixedOverhead).coerceAtLeast(0)
        if (availableRdata <= 1) return 0
        // Each TXT string of up to 255 bytes needs 1 length byte (worst-case 256 wire bytes per 255 raw bytes)
        val fullChunks = availableRdata / (TXT_CHUNK_MAX_LEN + 1)
        val remainder = availableRdata % (TXT_CHUNK_MAX_LEN + 1)
        val tailBytes = if (remainder > 1) remainder - 1 else 0
        return fullChunks * TXT_CHUNK_MAX_LEN + tailBytes
    }

    /**
     * Builds a tunnel DNS TXT query packet carrying [payload] encoded into QNAME under [domain].
     */
    fun buildTunnelQuery(
        queryId: Int,
        domain: DnsDomain,
        payload: ByteArray,
        payloadOffset: Int = 0,
        payloadLength: Int = payload.size - payloadOffset,
        ednsPayloadSize: Int = EDNS_OPT_PAYLOAD_SIZE,
        labelProfile: DnsLabelProfile = DnsLabelProfile.STANDARD_57,
        random: Random = Random
    ): ByteArray {
        val dataLabels = Base32Codec.encodeToLabels(
            input = payload,
            offset = payloadOffset,
            length = payloadLength,
            labelProfile = labelProfile,
            random = random
        )
        val allLabels = dataLabels + domain.labels
        var qnameLen = 1 // 0x00 root terminator
        for (label in allLabels) {
            require(label.length <= DnsDomain.MAX_LABEL_LEN) { "Label exceeds 63 bytes: ${label.length}" }
            qnameLen += 1 + label.length
        }
        require(qnameLen <= DnsDomain.MAX_WIRE_NAME_LEN) { "QNAME exceeds 255 wire bytes: $qnameLen" }

        val packet = ByteArray(DNS_HEADER_SIZE + qnameLen + 4 + EDNS_OPT_RECORD_SIZE)
        writeU16(packet, 0, queryId)
        writeU16(packet, 2, FLAG_RD)
        writeU16(packet, 4, 1) // QDCOUNT
        writeU16(packet, 6, 0) // ANCOUNT
        writeU16(packet, 8, 0) // NSCOUNT
        writeU16(packet, 10, 1) // ARCOUNT = 1 (EDNS0 OPT)

        var pos = DNS_HEADER_SIZE
        for (label in allLabels) {
            val bytes = label.encodeToByteArray()
            packet[pos++] = bytes.size.toByte()
            bytes.copyInto(packet, pos)
            pos += bytes.size
        }
        packet[pos++] = 0x00
        writeU16(packet, pos, DnsRecordType.TXT.wireCode)
        pos += 2
        writeU16(packet, pos, CLASS_IN)
        pos += 2

        writeEdnsOptRecord(packet, pos, ednsPayloadSize)
        return packet
    }

    /**
     * Decodes a DNS query received by the authoritative tunnel server.
     * Preserves exact raw Question wire bytes for DNS-0x20 compliant responses.
     */
    fun decodeTunnelQuery(
        packet: ByteArray,
        offset: Int = 0,
        length: Int = packet.size - offset,
        tunnelDomain: DnsDomain
    ): DnsQueryDecodeResult {
        if (length < DNS_HEADER_SIZE) {
            return DnsQueryDecodeResult.Malformed("Packet too short ($length bytes)")
        }
        val queryId = readU16(packet, offset)
        val flags = readU16(packet, offset + 2)
        if ((flags and FLAG_QR) != 0) {
            return DnsQueryDecodeResult.Malformed("Expected query (QR=0), got response")
        }
        val qdCount = readU16(packet, offset + 4)
        val anCount = readU16(packet, offset + 6)
        val nsCount = readU16(packet, offset + 8)
        val arCount = readU16(packet, offset + 10)
        if (qdCount != 1) {
            return DnsQueryDecodeResult.Malformed("Unsupported QDCOUNT=$qdCount")
        }

        val end = offset + length
        val qnameStart = offset + DNS_HEADER_SIZE
        val parsedName = readUncompressedName(packet, qnameStart, end)
            ?: return DnsQueryDecodeResult.Malformed("Malformed QNAME")

        val questionEnd = parsedName.nextOffset + 4
        if (questionEnd > end) {
            return DnsQueryDecodeResult.Malformed("Truncated question section")
        }

        val qtype = readU16(packet, parsedName.nextOffset)
        val qclass = readU16(packet, parsedName.nextOffset + 2)
        val rawQuestion = packet.copyOfRange(qnameStart, questionEnd)

        // Parse Additional section for EDNS0 OPT RR (skipping any Answer/Authority RRs if present)
        var cursor = questionEnd
        for (i in 0 until (anCount + nsCount)) {
            cursor = skipResourceRecord(packet, cursor, end)
                ?: return DnsQueryDecodeResult.Malformed("Malformed RR in answer/authority")
        }

        var hasOpt = false
        var ednsPayloadSize = MIN_REQUIRED_EDNS_PAYLOAD
        var ednsVersion = 0
        for (i in 0 until arCount) {
            val rrName = skipName(packet, cursor, end)
                ?: return DnsQueryDecodeResult.Malformed("Malformed additional RR name")
            if (rrName + 10 > end) {
                return DnsQueryDecodeResult.Malformed("Truncated additional RR header")
            }
            val rrType = readU16(packet, rrName)
            val rrClass = readU16(packet, rrName + 2)
            val rrTtl = readU32(packet, rrName + 4)
            val rdLen = readU16(packet, rrName + 8)
            val rdataEnd = rrName + 10 + rdLen
            if (rdataEnd > end) {
                return DnsQueryDecodeResult.Malformed("Truncated additional RR data")
            }
            if (rrType == DnsRecordType.OPT.wireCode) {
                if (hasOpt) {
                    return DnsQueryDecodeResult.Error(
                        queryId = queryId,
                        flags = flags,
                        rawQuestion = rawQuestion,
                        rcode = DnsResponseCode.FORMERR,
                        reason = "Duplicate OPT record"
                    )
                }
                hasOpt = true
                ednsPayloadSize = rrClass.coerceAtLeast(MIN_REQUIRED_EDNS_PAYLOAD)
                ednsVersion = ((rrTtl ushr 16) and 0xFF).toInt()
            }
            cursor = rdataEnd
        }

        if (hasOpt && ednsVersion != 0) {
            return DnsQueryDecodeResult.Error(
                queryId = queryId,
                flags = flags,
                rawQuestion = rawQuestion,
                rcode = DnsResponseCode.BADVERS,
                reason = "Unsupported EDNS version $ednsVersion"
            )
        }

        if (qclass != CLASS_IN || qtype != DnsRecordType.TXT.wireCode) {
            return DnsQueryDecodeResult.Error(
                queryId = queryId,
                flags = flags,
                rawQuestion = rawQuestion,
                rcode = DnsResponseCode.NXDOMAIN,
                reason = "Unsupported qtype=$qtype qclass=$qclass"
            )
        }

        val domainLabels = tunnelDomain.labels
        val queryLabels = parsedName.labels
        if (queryLabels.size <= domainLabels.size) {
            return DnsQueryDecodeResult.Error(
                queryId = queryId,
                flags = flags,
                rawQuestion = rawQuestion,
                rcode = DnsResponseCode.NXDOMAIN,
                reason = "Missing data subdomain"
            )
        }

        val suffixStart = queryLabels.size - domainLabels.size
        for (i in domainLabels.indices) {
            if (!queryLabels[suffixStart + i].equals(domainLabels[i], ignoreCase = true)) {
                return DnsQueryDecodeResult.Error(
                    queryId = queryId,
                    flags = flags,
                    rawQuestion = rawQuestion,
                    rcode = DnsResponseCode.NXDOMAIN,
                    reason = "Query domain mismatch"
                )
            }
        }

        val dataLabels = queryLabels.subList(0, suffixStart)
        val payload = Base32Codec.decodeLabels(dataLabels)
            ?: return DnsQueryDecodeResult.Error(
                queryId = queryId,
                flags = flags,
                rawQuestion = rawQuestion,
                rcode = DnsResponseCode.SERVFAIL,
                reason = "Invalid Base32 payload"
            )

        return DnsQueryDecodeResult.Valid(
            queryId = queryId,
            flags = flags,
            qtype = qtype,
            qclass = qclass,
            rawQuestion = rawQuestion,
            payload = payload,
            clientEdnsPayloadSize = ednsPayloadSize,
            hasEdnsOpt = hasOpt
        )
    }

    /**
     * Builds an authoritative DNS response for a decoded tunnel query.
     * When [payloadLength] is 0 and [rcode] is [DnsResponseCode.NOERROR], emits a minimal NODATA response.
     */
    fun buildTunnelResponse(
        queryId: Int,
        requestFlags: Int,
        rawQuestion: ByteArray,
        payload: ByteArray = ByteArray(0),
        payloadOffset: Int = 0,
        payloadLength: Int = payload.size - payloadOffset,
        rcode: DnsResponseCode = DnsResponseCode.NOERROR,
        ednsPayloadSize: Int = EDNS_OPT_PAYLOAD_SIZE,
        ttlSeconds: Int = DEFAULT_ANSWER_TTL_SECONDS
    ): ByteArray {
        val hasAnswer = rcode == DnsResponseCode.NOERROR && payloadLength > 0
        val txtRdataLen = if (hasAnswer) encodedTxtRdataLength(payloadLength) else 0
        val answerLen = if (hasAnswer) 12 + txtRdataLen else 0
        val totalLen = DNS_HEADER_SIZE + rawQuestion.size + answerLen + EDNS_OPT_RECORD_SIZE

        val out = ByteArray(totalLen)
        val respFlags = FLAG_QR or FLAG_AA or (requestFlags and FLAG_RD) or (rcode.wireCode and RCODE_MASK)
        writeU16(out, 0, queryId)
        writeU16(out, 2, respFlags)
        writeU16(out, 4, 1) // QDCOUNT
        writeU16(out, 6, if (hasAnswer) 1 else 0) // ANCOUNT
        writeU16(out, 8, 0) // NSCOUNT
        writeU16(out, 10, 1) // ARCOUNT (OPT)

        var pos = DNS_HEADER_SIZE
        rawQuestion.copyInto(out, pos)
        pos += rawQuestion.size

        if (hasAnswer) {
            // Pointer 0xC00C points directly to QNAME at offset 12
            writeU16(out, pos, 0xC00C)
            pos += 2
            writeU16(out, pos, DnsRecordType.TXT.wireCode)
            pos += 2
            writeU16(out, pos, CLASS_IN)
            pos += 2
            writeU32(out, pos, ttlSeconds.toLong())
            pos += 4
            writeU16(out, pos, txtRdataLen)
            pos += 2

            var remaining = payloadLength
            var srcPos = payloadOffset
            while (remaining > 0) {
                val chunk = remaining.coerceAtMost(TXT_CHUNK_MAX_LEN)
                out[pos++] = chunk.toByte()
                payload.copyInto(out, pos, srcPos, srcPos + chunk)
                pos += chunk
                srcPos += chunk
                remaining -= chunk
            }
        }

        writeEdnsOptRecord(out, pos, ednsPayloadSize)
        return out
    }

    /**
     * Parses a DNS response packet on the client side.
     */
    fun parseTunnelResponse(
        packet: ByteArray,
        offset: Int = 0,
        length: Int = packet.size - offset,
        expectedQueryId: Int? = null
    ): DnsResponseParseResult {
        if (length < DNS_HEADER_SIZE) {
            return DnsResponseParseResult.Invalid("Response too short ($length bytes)")
        }
        val queryId = readU16(packet, offset)
        if (expectedQueryId != null && queryId != (expectedQueryId and 0xFFFF)) {
            return DnsResponseParseResult.Invalid("Query ID mismatch: expected $expectedQueryId, got $queryId")
        }
        val flags = readU16(packet, offset + 2)
        if ((flags and FLAG_QR) == 0) {
            return DnsResponseParseResult.Invalid("Expected response (QR=1)")
        }
        val truncated = (flags and FLAG_TC) != 0
        val rcode = flags and RCODE_MASK

        val qdCount = readU16(packet, offset + 4)
        val anCount = readU16(packet, offset + 6)
        val nsCount = readU16(packet, offset + 8)
        val arCount = readU16(packet, offset + 10)

        val end = offset + length
        var cursor = offset + DNS_HEADER_SIZE

        for (i in 0 until qdCount) {
            val next = skipName(packet, cursor, end)
                ?: return DnsResponseParseResult.Invalid("Malformed question name")
            if (next + 4 > end) {
                return DnsResponseParseResult.Invalid("Truncated question")
            }
            cursor = next + 4
        }

        val txtChunks = ArrayList<ByteArray>(anCount.coerceAtLeast(1))
        var totalTxtBytes = 0

        for (i in 0 until anCount) {
            val rrHeader = skipName(packet, cursor, end)
                ?: return DnsResponseParseResult.Invalid("Malformed answer name")
            if (rrHeader + 10 > end) {
                return DnsResponseParseResult.Invalid("Truncated answer header")
            }
            val rrType = readU16(packet, rrHeader)
            val rrClass = readU16(packet, rrHeader + 2)
            val rdLen = readU16(packet, rrHeader + 8)
            val rdataStart = rrHeader + 10
            val rdataEnd = rdataStart + rdLen
            if (rdataEnd > end) {
                return DnsResponseParseResult.Invalid("Truncated answer RDATA")
            }
            if (rrType == DnsRecordType.TXT.wireCode && rrClass == CLASS_IN) {
                var txtPos = rdataStart
                while (txtPos < rdataEnd) {
                    val strLen = packet[txtPos++].toInt() and 0xFF
                    if (txtPos + strLen > rdataEnd) {
                        return DnsResponseParseResult.Invalid("Malformed TXT character-string")
                    }
                    if (strLen > 0) {
                        txtChunks.add(packet.copyOfRange(txtPos, txtPos + strLen))
                        totalTxtBytes += strLen
                    }
                    txtPos += strLen
                }
            }
            cursor = rdataEnd
        }

        for (i in 0 until nsCount) {
            cursor = skipResourceRecord(packet, cursor, end)
                ?: return DnsResponseParseResult.Invalid("Malformed authority RR")
        }

        var ednsPayloadSize = MIN_REQUIRED_EDNS_PAYLOAD
        var edeCode = DnsResponseParseResult.NO_EDE
        for (i in 0 until arCount) {
            val rrHeader = skipName(packet, cursor, end)
                ?: return DnsResponseParseResult.Invalid("Malformed additional RR name")
            if (rrHeader + 10 > end) {
                return DnsResponseParseResult.Invalid("Truncated additional RR")
            }
            val rrType = readU16(packet, rrHeader)
            val rrClass = readU16(packet, rrHeader + 2)
            val rdLen = readU16(packet, rrHeader + 8)
            val rdataStart = rrHeader + 10
            val rdataEnd = rdataStart + rdLen
            if (rdataEnd > end) {
                return DnsResponseParseResult.Invalid("Truncated additional RR data")
            }
            if (rrType == DnsRecordType.OPT.wireCode) {
                ednsPayloadSize = rrClass.coerceAtLeast(MIN_REQUIRED_EDNS_PAYLOAD)
                var optPos = rdataStart
                while (optPos + 4 <= rdataEnd) {
                    val optCode = readU16(packet, optPos)
                    val optLen = readU16(packet, optPos + 2)
                    val optDataEnd = optPos + 4 + optLen
                    if (optDataEnd > rdataEnd) break
                    if (optCode == DnsResponseParseResult.EDNS_OPT_EDE && optLen >= 2) {
                        edeCode = readU16(packet, optPos + 4)
                    }
                    optPos = optDataEnd
                }
            }
            cursor = rdataEnd
        }

        val combinedTxt = ByteArray(totalTxtBytes)
        var writePos = 0
        for (chunk in txtChunks) {
            chunk.copyInto(combinedTxt, writePos)
            writePos += chunk.size
        }

        return DnsResponseParseResult.Valid(
            queryId = queryId,
            rcode = rcode,
            truncated = truncated,
            answerCount = anCount,
            ednsPayloadSize = ednsPayloadSize,
            txtPayload = combinedTxt,
            edeCode = edeCode
        )
    }

    private fun encodedTxtRdataLength(payloadLen: Int): Int {
        if (payloadLen <= 0) return 0
        val chunks = (payloadLen + TXT_CHUNK_MAX_LEN - 1) / TXT_CHUNK_MAX_LEN
        return payloadLen + chunks
    }

    private fun writeEdnsOptRecord(packet: ByteArray, offset: Int, udpPayloadSize: Int) {
        packet[offset] = 0x00 // Root domain
        writeU16(packet, offset + 1, DnsRecordType.OPT.wireCode)
        writeU16(packet, offset + 3, udpPayloadSize)
        writeU32(packet, offset + 5, 0L) // Extended RCODE = 0, EDNS Version = 0, Z = 0
        writeU16(packet, offset + 9, 0) // RDLEN = 0
    }

    private data class ParsedName(val labels: List<String>, val nextOffset: Int)

    private fun readUncompressedName(packet: ByteArray, start: Int, end: Int): ParsedName? {
        val labels = ArrayList<String>()
        var pos = start
        var totalWire = 0
        while (pos < end) {
            val len = packet[pos++].toInt() and 0xFF
            totalWire++
            if (len == 0) {
                return ParsedName(labels, pos)
            }
            if ((len and 0xC0) != 0) {
                // QNAME in single-question packets must not be compressed
                return null
            }
            if (len > DnsDomain.MAX_LABEL_LEN || pos + len > end) return null
            totalWire += len
            if (totalWire > DnsDomain.MAX_WIRE_NAME_LEN) return null
            labels.add(packet.decodeToString(pos, pos + len))
            pos += len
        }
        return null
    }

    private fun skipName(packet: ByteArray, start: Int, end: Int): Int? {
        var pos = start
        var steps = 0
        while (pos < end && steps < 128) {
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if ((len and 0xC0) == 0xC0) {
                return if (pos + 2 <= end) pos + 2 else null
            }
            if ((len and 0xC0) != 0) return null
            pos += 1 + len
            if (pos > end) return null
            steps++
        }
        return null
    }

    private fun skipResourceRecord(packet: ByteArray, start: Int, end: Int): Int? {
        val rrHeader = skipName(packet, start, end) ?: return null
        if (rrHeader + 10 > end) return null
        val rdLen = readU16(packet, rrHeader + 8)
        val rdataEnd = rrHeader + 10 + rdLen
        return if (rdataEnd <= end) rdataEnd else null
    }

    private fun readU16(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
    }

    private fun readU32(buf: ByteArray, offset: Int): Long {
        return ((buf[offset].toLong() and 0xFF) shl 24) or
            ((buf[offset + 1].toLong() and 0xFF) shl 16) or
            ((buf[offset + 2].toLong() and 0xFF) shl 8) or
            (buf[offset + 3].toLong() and 0xFF)
    }

    private fun writeU16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }

    private fun writeU32(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = ((value ushr 24) and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 3] = (value and 0xFF).toByte()
    }
}
