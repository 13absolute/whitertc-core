package com.whitertc.server.router

import com.whitertc.core.buffer.BufferView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class StatelessNat44Test {

    private fun calculateInternetChecksum(buffer: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        val end = offset + length
        while (i < end - 1) {
            val w = ((buffer[i].toInt() and 0xFF) shl 8) or (buffer[i + 1].toInt() and 0xFF)
            sum += w
            while ((sum ushr 16) != 0) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
            i += 2
        }
        if (i < end) {
            val w = (buffer[i].toInt() and 0xFF) shl 8
            sum += w
            while ((sum ushr 16) != 0) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
        }
        val res = (sum.inv()) and 0xFFFF
        return if (res == 0) 0xFFFF else res
    }

    private fun calculateIpv4HeaderChecksum(ipHdr: ByteArray): Int {
        val copy = ipHdr.copyOfRange(0, 20)
        copy[10] = 0
        copy[11] = 0
        return calculateInternetChecksum(copy, 0, 20)
    }

    private fun calculateTcpChecksum(srcIp: Int, dstIp: Int, tcpBytes: ByteArray): Int {
        val pseudo = ByteArray(12 + tcpBytes.size)
        // Src IP
        pseudo[0] = (srcIp ushr 24).toByte()
        pseudo[1] = (srcIp ushr 16).toByte()
        pseudo[2] = (srcIp ushr 8).toByte()
        pseudo[3] = srcIp.toByte()
        // Dst IP
        pseudo[4] = (dstIp ushr 24).toByte()
        pseudo[5] = (dstIp ushr 16).toByte()
        pseudo[6] = (dstIp ushr 8).toByte()
        pseudo[7] = dstIp.toByte()
        // zero (8)
        pseudo[8] = 0
        // proto (9) = 6
        pseudo[9] = 6
        // length (10..11)
        pseudo[10] = (tcpBytes.size ushr 8).toByte()
        pseudo[11] = tcpBytes.size.toByte()
        // copy TCP header and data
        System.arraycopy(tcpBytes, 0, pseudo, 12, tcpBytes.size)

        return calculateInternetChecksum(pseudo, 0, pseudo.size)
    }

    private fun calculateUdpChecksum(srcIp: Int, dstIp: Int, udpBytes: ByteArray): Int {
        val pseudo = ByteArray(12 + udpBytes.size)
        pseudo[0] = (srcIp ushr 24).toByte()
        pseudo[1] = (srcIp ushr 16).toByte()
        pseudo[2] = (srcIp ushr 8).toByte()
        pseudo[3] = srcIp.toByte()
        pseudo[4] = (dstIp ushr 24).toByte()
        pseudo[5] = (dstIp ushr 16).toByte()
        pseudo[6] = (dstIp ushr 8).toByte()
        pseudo[7] = dstIp.toByte()
        pseudo[8] = 0
        pseudo[9] = 17
        pseudo[10] = (udpBytes.size ushr 8).toByte()
        pseudo[11] = udpBytes.size.toByte()
        System.arraycopy(udpBytes, 0, pseudo, 12, udpBytes.size)

        return calculateInternetChecksum(pseudo, 0, pseudo.size)
    }

    @Test
    fun testTcpUplinkAndDownlinkRoundtripTranslation() {
        val srcIp = 0x0A080002 // 10.8.0.2
        val translatedSrcIp = 0x0A080005 // 10.8.0.5
        val dstIp = 0x08080808 // 8.8.8.8

        val ipHdr = ByteArray(20)
        ipHdr[0] = 0x45.toByte() // IPv4, IHL=5
        ipHdr[1] = 0 // TOS
        ipHdr[2] = 0 // Total len = 40 (20 IP + 20 TCP)
        ipHdr[3] = 40
        ipHdr[4] = 0x12 // Identification
        ipHdr[5] = 0x34
        ipHdr[6] = 0x40 // Flags: DF
        ipHdr[7] = 0
        ipHdr[8] = 64 // TTL
        ipHdr[9] = 6 // Protocol: TCP
        // Src IP at 12..15
        ipHdr[12] = (srcIp ushr 24).toByte()
        ipHdr[13] = (srcIp ushr 16).toByte()
        ipHdr[14] = (srcIp ushr 8).toByte()
        ipHdr[15] = srcIp.toByte()
        // Dst IP at 16..19
        ipHdr[16] = (dstIp ushr 24).toByte()
        ipHdr[17] = (dstIp ushr 16).toByte()
        ipHdr[18] = (dstIp ushr 8).toByte()
        ipHdr[19] = dstIp.toByte()

        val initialIpChecksum = calculateIpv4HeaderChecksum(ipHdr)
        ipHdr[10] = (initialIpChecksum ushr 8).toByte()
        ipHdr[11] = initialIpChecksum.toByte()

        val tcpHdr = ByteArray(20)
        // Sport 54321
        tcpHdr[0] = 0xD4.toByte()
        tcpHdr[1] = 0x31.toByte()
        // Dport 443
        tcpHdr[2] = 0x01
        tcpHdr[3] = 0xBB.toByte()
        // Seq = 100
        tcpHdr[7] = 100
        // Data offset = 5 (20 bytes)
        tcpHdr[12] = (5 shl 4).toByte()
        // Flags = ACK (0x10)
        tcpHdr[13] = 0x10
        // Window size = 65535
        tcpHdr[14] = 0xFF.toByte()
        tcpHdr[15] = 0xFF.toByte()

        val initialTcpChecksum = calculateTcpChecksum(srcIp, dstIp, tcpHdr)
        tcpHdr[16] = (initialTcpChecksum ushr 8).toByte()
        tcpHdr[17] = initialTcpChecksum.toByte()

        val packetBytes = ipHdr + tcpHdr
        val originalCopy = packetBytes.copyOf()
        val buffer = BufferView.wrap(packetBytes)

        // 1. Perform Uplink translation: 10.8.0.2 -> 10.8.0.5
        val okUplink = StatelessNat44.translateSourceIp(
            buffer = buffer,
            ipOffset = 0,
            totalPacketLen = 40,
            oldIp = srcIp,
            newIp = translatedSrcIp
        )
        assertTrue(okUplink)

        // Verify Source IP in buffer
        assertEquals(translatedSrcIp, buffer.getInt(12))

        // Verify IPv4 header checksum matches full calculation
        val expectedIpChecksum = calculateIpv4HeaderChecksum(packetBytes)
        val actualIpChecksum = buffer.getShort(10).toInt() and 0xFFFF
        assertEquals(expectedIpChecksum, actualIpChecksum, "IPv4 checksum mismatch after uplink translation")

        // Verify TCP checksum matches full calculation with new pseudo-header
        val currentTcpBytes = packetBytes.copyOfRange(20, 40)
        currentTcpBytes[16] = 0
        currentTcpBytes[17] = 0
        val expectedTcpChecksum = calculateTcpChecksum(translatedSrcIp, dstIp, currentTcpBytes)
        val actualTcpChecksum = buffer.getShort(36).toInt() and 0xFFFF
        assertEquals(expectedTcpChecksum, actualTcpChecksum, "TCP checksum mismatch after uplink translation")

        // 2. Perform Reverse Downlink translation on the packet:
        val okDownlink = StatelessNat44.translateSourceIp(
            buffer = buffer,
            ipOffset = 0,
            totalPacketLen = 40,
            oldIp = translatedSrcIp,
            newIp = srcIp
        )
        assertTrue(okDownlink)

        // Verify roundtrip restored exact original packet bytes
        assertEquals(originalCopy.toList(), packetBytes.toList(), "Roundtrip NAT did not restore original packet bytes")
    }

    @Test
    fun testUdpUplinkTranslation() {
        val srcIp = 0x0A080002
        val newSrcIp = 0x0A080007
        val dstIp = 0x08080808

        val ipHdr = ByteArray(20)
        ipHdr[0] = 0x45.toByte()
        ipHdr[2] = 0
        ipHdr[3] = 28 // 20 IP + 8 UDP
        ipHdr[8] = 64
        ipHdr[9] = 17 // UDP
        ipHdr[12] = (srcIp ushr 24).toByte()
        ipHdr[13] = (srcIp ushr 16).toByte()
        ipHdr[14] = (srcIp ushr 8).toByte()
        ipHdr[15] = srcIp.toByte()
        ipHdr[16] = (dstIp ushr 24).toByte()
        ipHdr[17] = (dstIp ushr 16).toByte()
        ipHdr[18] = (dstIp ushr 8).toByte()
        ipHdr[19] = dstIp.toByte()

        val ipC = calculateIpv4HeaderChecksum(ipHdr)
        ipHdr[10] = (ipC ushr 8).toByte()
        ipHdr[11] = ipC.toByte()

        val udpHdr = ByteArray(8)
        udpHdr[0] = 0x1F // Port 8000
        udpHdr[1] = 0x40
        udpHdr[2] = 0x00 // Port 53
        udpHdr[3] = 0x35
        udpHdr[4] = 0x00 // Length 8
        udpHdr[5] = 0x08

        val initialUdpChecksum = calculateUdpChecksum(srcIp, dstIp, udpHdr)
        udpHdr[6] = (initialUdpChecksum ushr 8).toByte()
        udpHdr[7] = initialUdpChecksum.toByte()

        val packet = ipHdr + udpHdr
        val buffer = BufferView.wrap(packet)

        val ok = StatelessNat44.translateSourceIp(buffer, 0, 28, srcIp, newSrcIp)
        assertTrue(ok)

        val expectedIpC = calculateIpv4HeaderChecksum(packet)
        assertEquals(expectedIpC, buffer.getShort(10).toInt() and 0xFFFF)

        val currentUdpBytes = packet.copyOfRange(20, 28)
        currentUdpBytes[6] = 0
        currentUdpBytes[7] = 0
        val expectedUdpC = calculateUdpChecksum(newSrcIp, dstIp, currentUdpBytes)
        assertEquals(expectedUdpC, buffer.getShort(26).toInt() and 0xFFFF)
    }

    @Test
    fun testUdpZeroChecksumIsPreserved() {
        val srcIp = 0x0A080002
        val newSrcIp = 0x0A080007
        val dstIp = 0x08080808

        val ipHdr = ByteArray(20)
        ipHdr[0] = 0x45.toByte()
        ipHdr[3] = 28
        ipHdr[9] = 17 // UDP
        ipHdr[12] = (srcIp ushr 24).toByte()
        ipHdr[13] = (srcIp ushr 16).toByte()
        ipHdr[14] = (srcIp ushr 8).toByte()
        ipHdr[15] = srcIp.toByte()
        ipHdr[16] = (dstIp ushr 24).toByte()
        ipHdr[17] = (dstIp ushr 16).toByte()
        ipHdr[18] = (dstIp ushr 8).toByte()
        ipHdr[19] = dstIp.toByte()

        val ipC = calculateIpv4HeaderChecksum(ipHdr)
        ipHdr[10] = (ipC ushr 8).toByte()
        ipHdr[11] = ipC.toByte()

        val udpHdr = ByteArray(8)
        udpHdr[4] = 0x00
        udpHdr[5] = 0x08
        udpHdr[6] = 0 // Checksum = 0 (disabled per RFC 768)
        udpHdr[7] = 0

        val packet = ipHdr + udpHdr
        val buffer = BufferView.wrap(packet)

        val ok = StatelessNat44.translateSourceIp(buffer, 0, 28, srcIp, newSrcIp)
        assertTrue(ok)

        // UDP checksum must remain 0
        assertEquals(0, buffer.getShort(26).toInt())
    }

    @Test
    fun testDestinationTranslation() {
        val srcIp = 0x08080808 // 8.8.8.8
        val dstIp = 0x0A080005 // 10.8.0.5
        val clientIp = 0x0A080002 // 10.8.0.2

        val ipHdr = ByteArray(20)
        ipHdr[0] = 0x45.toByte()
        ipHdr[3] = 40
        ipHdr[9] = 6 // TCP
        ipHdr[12] = (srcIp ushr 24).toByte()
        ipHdr[13] = (srcIp ushr 16).toByte()
        ipHdr[14] = (srcIp ushr 8).toByte()
        ipHdr[15] = srcIp.toByte()
        ipHdr[16] = (dstIp ushr 24).toByte()
        ipHdr[17] = (dstIp ushr 16).toByte()
        ipHdr[18] = (dstIp ushr 8).toByte()
        ipHdr[19] = dstIp.toByte()

        val ipC = calculateIpv4HeaderChecksum(ipHdr)
        ipHdr[10] = (ipC ushr 8).toByte()
        ipHdr[11] = ipC.toByte()

        val tcpHdr = ByteArray(20)
        tcpHdr[12] = (5 shl 4).toByte()
        val tcpC = calculateTcpChecksum(srcIp, dstIp, tcpHdr)
        tcpHdr[16] = (tcpC ushr 8).toByte()
        tcpHdr[17] = tcpC.toByte()

        val packet = ipHdr + tcpHdr
        val buffer = BufferView.wrap(packet)

        val ok = StatelessNat44.translateDestIp(buffer, 0, 40, dstIp, clientIp)
        assertTrue(ok)

        assertEquals(clientIp, buffer.getInt(16))

        val expectedIpC = calculateIpv4HeaderChecksum(packet)
        assertEquals(expectedIpC, buffer.getShort(10).toInt() and 0xFFFF)

        val currentTcpBytes = packet.copyOfRange(20, 40)
        currentTcpBytes[16] = 0
        currentTcpBytes[17] = 0
        val expectedTcpC = calculateTcpChecksum(srcIp, clientIp, currentTcpBytes)
        assertEquals(expectedTcpC, buffer.getShort(36).toInt() and 0xFFFF)
    }

    @Test
    fun testIcmpEchoRequestTranslation() {
        val srcIp = 0x0A080002 // 10.8.0.2
        val newSrcIp = 0x0A080009 // 10.8.0.9
        val dstIp = 0x08080808 // 8.8.8.8

        val ipHdr = ByteArray(20)
        ipHdr[0] = 0x45.toByte()
        ipHdr[3] = 28 // 20 IP + 8 ICMP
        ipHdr[8] = 64
        ipHdr[9] = StatelessNat44.PROTO_ICMP.toByte() // 1
        ipHdr[12] = (srcIp ushr 24).toByte()
        ipHdr[13] = (srcIp ushr 16).toByte()
        ipHdr[14] = (srcIp ushr 8).toByte()
        ipHdr[15] = srcIp.toByte()
        ipHdr[16] = (dstIp ushr 24).toByte()
        ipHdr[17] = (dstIp ushr 16).toByte()
        ipHdr[18] = (dstIp ushr 8).toByte()
        ipHdr[19] = dstIp.toByte()

        val ipC = calculateIpv4HeaderChecksum(ipHdr)
        ipHdr[10] = (ipC ushr 8).toByte()
        ipHdr[11] = ipC.toByte()

        // ICMP Echo Request: Type 8, Code 0, Checksum, Identifier, Sequence
        val icmpHdr = ByteArray(8)
        icmpHdr[0] = 8 // Echo Request
        icmpHdr[1] = 0
        icmpHdr[4] = 0x12 // ID
        icmpHdr[5] = 0x34
        icmpHdr[6] = 0x00 // Seq
        icmpHdr[7] = 0x01
        val icmpChecksum = calculateInternetChecksum(icmpHdr, 0, 8)
        icmpHdr[2] = (icmpChecksum ushr 8).toByte()
        icmpHdr[3] = icmpChecksum.toByte()

        val packet = ipHdr + icmpHdr
        val buffer = BufferView.wrap(packet)

        val ok = StatelessNat44.translateSourceIp(buffer, 0, 28, srcIp, newSrcIp)
        assertTrue(ok)

        // 1. IP Header checksum must match recalculated checksum
        val expectedIpC = calculateIpv4HeaderChecksum(packet)
        assertEquals(expectedIpC, buffer.getShort(10).toInt() and 0xFFFF)

        // 2. ICMP checksum must NOT change (RFC 792 does not use pseudo-header)
        assertEquals(icmpChecksum, buffer.getShort(22).toInt() and 0xFFFF)
    }

    @Test
    fun testDestinationTranslationWithNonZeroIpOffset() {
        val srcIp = 0x08080808 // 8.8.8.8
        val dstIp = 0x0A08000B // 10.8.0.11
        val clientIp = 0x0A080002 // 10.8.0.2
        val ipOffset = 52 // Real production IP_PAYLOAD_OFFSET

        val ipHdr = ByteArray(20)
        ipHdr[0] = 0x45.toByte()
        ipHdr[3] = 40
        ipHdr[9] = 6 // TCP
        ipHdr[12] = (srcIp ushr 24).toByte()
        ipHdr[13] = (srcIp ushr 16).toByte()
        ipHdr[14] = (srcIp ushr 8).toByte()
        ipHdr[15] = srcIp.toByte()
        ipHdr[16] = (dstIp ushr 24).toByte()
        ipHdr[17] = (dstIp ushr 16).toByte()
        ipHdr[18] = (dstIp ushr 8).toByte()
        ipHdr[19] = dstIp.toByte()

        val ipC = calculateIpv4HeaderChecksum(ipHdr)
        ipHdr[10] = (ipC ushr 8).toByte()
        ipHdr[11] = ipC.toByte()

        val tcpHdr = ByteArray(20)
        tcpHdr[12] = (5 shl 4).toByte()
        val tcpC = calculateTcpChecksum(srcIp, dstIp, tcpHdr)
        tcpHdr[16] = (tcpC ushr 8).toByte()
        tcpHdr[17] = tcpC.toByte()

        val fullBuffer = ByteArray(ipOffset + 40)
        System.arraycopy(ipHdr, 0, fullBuffer, ipOffset, 20)
        System.arraycopy(tcpHdr, 0, fullBuffer, ipOffset + 20, 20)
        val buffer = BufferView.wrap(fullBuffer)

        val ok = StatelessNat44.translateDestIp(buffer, ipOffset, 40, dstIp, clientIp)
        assertTrue(ok)

        assertEquals(clientIp, buffer.getInt(ipOffset + 16))

        val translatedPacket = fullBuffer.copyOfRange(ipOffset, ipOffset + 40)
        val expectedIpC = calculateIpv4HeaderChecksum(translatedPacket)
        assertEquals(expectedIpC, buffer.getShort(ipOffset + 10).toInt() and 0xFFFF)

        val currentTcpBytes = translatedPacket.copyOfRange(20, 40)
        currentTcpBytes[16] = 0
        currentTcpBytes[17] = 0
        val expectedTcpC = calculateTcpChecksum(srcIp, clientIp, currentTcpBytes)
        assertEquals(expectedTcpC, buffer.getShort(ipOffset + 36).toInt() and 0xFFFF, "TCP Checksum MUST be updated even with non-zero ipOffset!")
    }
}
