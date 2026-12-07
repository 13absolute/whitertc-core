package com.whitertc.core.dns

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DnsWireCodecTest {

    @Test
    fun base32RoundTripAndCaseInsensitivity() {
        val rng = Random(42)
        for (len in 0..150) {
            val data = rng.nextBytes(len)
            val labels = Base32Codec.encodeToLabels(data, labelProfile = DnsLabelProfile.STANDARD_57)
            assertTrue(labels.all { it.length <= 57 })

            // Simulate DNS-0x20 random case mutation by a recursive resolver
            val randomizedLabels = labels.map { label ->
                label.mapIndexed { idx, ch ->
                    if ((idx + len) % 2 == 0) ch.uppercaseChar() else ch.lowercaseChar()
                }.joinToString("")
            }
            val decoded = Base32Codec.decodeLabels(randomizedLabels)
            assertContentEquals(data, decoded, "Failed round-trip for length=$len")
        }
    }

    @Test
    fun base32StealthLabelsRespectBounds() {
        val data = Random(7).nextBytes(130)
        val labels = Base32Codec.encodeToLabels(
            input = data,
            labelProfile = DnsLabelProfile.STEALTH_VARIABLE,
            random = Random(99)
        )
        assertTrue(labels.size >= 2)
        for (i in 0 until labels.size - 1) {
            assertTrue(labels[i].length in 15..40, "Unexpected stealth label length: ${labels[i].length}")
        }
        assertContentEquals(data, Base32Codec.decodeLabels(labels))
    }

    @Test
    fun base32RejectsInvalidInput() {
        assertNull(Base32Codec.decodeLabels(listOf("abc!def")))
        assertNull(Base32Codec.decodeLabels(listOf("0189")))
    }

    @Test
    fun wireCodecRoundTripWithDns0x20AndLargeBinaryTxt() {
        val domain = DnsDomain("t.whitertc.net")
        val maxUp = Base32Codec.maxUplinkPayloadBytes(domain)
        assertTrue(maxUp >= 135, "Expected >=135B uplink capacity, got $maxUp")

        val uplinkData = Random(123).nextBytes(maxUp)
        val query = DnsWireCodec.buildTunnelQuery(
            queryId = 0x4A7F,
            domain = domain,
            payload = uplinkData
        )
        assertTrue(query.size <= DnsWireCodec.EDNS_OPT_PAYLOAD_SIZE)

        // Mutate ASCII case in QNAME inside wire packet to simulate DNS-0x20 resolver
        val mutatedQuery = query.copyOf()
        var pos = DnsWireCodec.DNS_HEADER_SIZE
        while (pos < mutatedQuery.size) {
            val labelLen = mutatedQuery[pos++].toInt() and 0xFF
            if (labelLen == 0) break
            for (i in 0 until labelLen) {
                val b = mutatedQuery[pos].toInt() and 0xFF
                if (b in 'a'.code..'z'.code && (pos % 2 == 0)) {
                    mutatedQuery[pos] = (b - 32).toByte()
                }
                pos++
            }
        }

        val decodedQuery = DnsWireCodec.decodeTunnelQuery(mutatedQuery, tunnelDomain = domain)
        val validQuery = assertIs<DnsQueryDecodeResult.Valid>(decodedQuery)
        assertEquals(0x4A7F, validQuery.queryId)
        assertTrue(validQuery.hasEdnsOpt)
        assertEquals(DnsWireCodec.EDNS_OPT_PAYLOAD_SIZE, validQuery.clientEdnsPayloadSize)
        assertContentEquals(uplinkData, validQuery.payload)

        // Ensure server builds binary TXT response <= EDNS0 1232 bytes and echoes mutated question verbatim
        val maxDown = DnsWireCodec.maxDownlinkPayloadBytes(validQuery.rawQuestion.size)
        assertTrue(maxDown >= 900, "Expected >=900B downlink capacity, got $maxDown")

        val downlinkData = ByteArray(maxDown) { idx -> (idx and 0xFF).toByte() } // all byte values 0..255
        val response = DnsWireCodec.buildTunnelResponse(
            queryId = validQuery.queryId,
            requestFlags = validQuery.flags,
            rawQuestion = validQuery.rawQuestion,
            payload = downlinkData
        )
        assertTrue(
            response.size <= DnsWireCodec.EDNS_OPT_PAYLOAD_SIZE,
            "Response size ${response.size} exceeded EDNS0 1232"
        )

        // Verify echoed question bytes preserve DNS-0x20 case
        val echoedQuestion = response.copyOfRange(
            DnsWireCodec.DNS_HEADER_SIZE,
            DnsWireCodec.DNS_HEADER_SIZE + validQuery.rawQuestion.size
        )
        assertContentEquals(validQuery.rawQuestion, echoedQuestion)

        val parsedResponse = DnsWireCodec.parseTunnelResponse(response, expectedQueryId = 0x4A7F)
        val validResponse = assertIs<DnsResponseParseResult.Valid>(parsedResponse)
        assertEquals(DnsResponseCode.NOERROR.wireCode, validResponse.rcode)
        assertFalse(validResponse.truncated)
        assertEquals(DnsWireCodec.EDNS_OPT_PAYLOAD_SIZE, validResponse.ednsPayloadSize)
        assertContentEquals(downlinkData, validResponse.txtPayload)
    }

    @Test
    fun wireCodecNodataAndDomainMismatch() {
        val domain = DnsDomain("t.ex.ru")
        val query = DnsWireCodec.buildTunnelQuery(
            queryId = 0x1001,
            domain = domain,
            payload = byteArrayOf(1, 2, 3, 4)
        )

        val valid = assertIs<DnsQueryDecodeResult.Valid>(
            DnsWireCodec.decodeTunnelQuery(query, tunnelDomain = domain)
        )
        val nodataResp = DnsWireCodec.buildTunnelResponse(
            queryId = valid.queryId,
            requestFlags = valid.flags,
            rawQuestion = valid.rawQuestion
        )
        val parsedNodata = assertIs<DnsResponseParseResult.Valid>(
            DnsWireCodec.parseTunnelResponse(nodataResp, expectedQueryId = 0x1001)
        )
        assertEquals(DnsResponseCode.NOERROR.wireCode, parsedNodata.rcode)
        assertEquals(0, parsedNodata.txtPayload.size)

        val wrongDomainErr = assertIs<DnsQueryDecodeResult.Error>(
            DnsWireCodec.decodeTunnelQuery(query, tunnelDomain = DnsDomain("other.ex.ru"))
        )
        assertEquals(DnsResponseCode.NXDOMAIN, wrongDomainErr.rcode)
    }
}
