package com.whitertc.core.connectivity

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DnsPacketBuilderTest {

    @Test
    fun testBuildQueryStructureForGoogle() {
        val queryId: Short = 0x1234
        val packet = DnsPacketBuilder.buildQuery("google.com", queryId)

        // 1. Transaction ID
        assertEquals(0x12.toByte(), packet[0])
        assertEquals(0x34.toByte(), packet[1])

        // 2. Flags: Standard query, RD = 1 (0x0100)
        assertEquals(0x01.toByte(), packet[2])
        assertEquals(0x00.toByte(), packet[3])

        // 3. QDCOUNT = 1
        assertEquals(0x00.toByte(), packet[4])
        assertEquals(0x01.toByte(), packet[5])

        // 4. ANCOUNT, NSCOUNT, ARCOUNT = 0
        for (i in 6 until 12) {
            assertEquals(0x00.toByte(), packet[i], "Header byte $i must be 0")
        }

        // 5. QNAME: \x06google\x03com\x00
        assertEquals(6.toByte(), packet[12])
        assertEquals("google", packet.copyOfRange(13, 19).decodeToString())
        assertEquals(3.toByte(), packet[19])
        assertEquals("com", packet.copyOfRange(20, 23).decodeToString())
        assertEquals(0.toByte(), packet[23])

        // 6. QTYPE = 1 (A record)
        assertEquals(0x00.toByte(), packet[24])
        assertEquals(0x01.toByte(), packet[25])

        // 7. QCLASS = 1 (IN)
        assertEquals(0x00.toByte(), packet[26])
        assertEquals(0x01.toByte(), packet[27])

        assertEquals(28, packet.size)
    }

    @Test
    fun testBuildQueryStructureForYandex() {
        val queryId: Short = 0x5678
        val packet = DnsPacketBuilder.buildQuery("yandex.ru", queryId)

        assertEquals(0x56.toByte(), packet[0])
        assertEquals(0x78.toByte(), packet[1])

        // \x06yandex\x02ru\x00 -> 12 + 1 + 6 + 1 + 2 + 1 + 4 = 27 bytes
        assertEquals(6.toByte(), packet[12])
        assertEquals("yandex", packet.copyOfRange(13, 19).decodeToString())
        assertEquals(2.toByte(), packet[19])
        assertEquals("ru", packet.copyOfRange(20, 22).decodeToString())
        assertEquals(0.toByte(), packet[22])
        assertEquals(27, packet.size)
    }

    @Test
    fun testIsMatchingResponseValidation() {
        val queryId: Short = 0x4321
        val validResp = ByteArray(32)
        // Set matching ID
        validResp[0] = 0x43.toByte()
        validResp[1] = 0x21.toByte()
        // Set QR bit = 1 (0x8180: Standard query response, No error)
        validResp[2] = 0x81.toByte()
        validResp[3] = 0x80.toByte()

        assertTrue(DnsPacketBuilder.isMatchingResponse(validResp, validResp.size, queryId))

        // Mismatched query ID
        val wrongId = (queryId + 1).toShort()
        assertFalse(DnsPacketBuilder.isMatchingResponse(validResp, validResp.size, wrongId))

        // QR bit = 0 (Query, not response)
        val queryPacket = validResp.copyOf()
        queryPacket[2] = 0x01.toByte()
        assertFalse(DnsPacketBuilder.isMatchingResponse(queryPacket, queryPacket.size, queryId))

        // Truncated buffer (< 12 bytes)
        assertFalse(DnsPacketBuilder.isMatchingResponse(validResp, 11, queryId))
    }

    @Test
    fun testDefaultDnsPortIsPort53() {
        assertEquals(53, DnsPacketBuilder.DEFAULT_DNS_PORT)
    }
}
