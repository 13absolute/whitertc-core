package com.whitertc.core.connectivity

/**
 * Pure Kotlin Multiplatform RFC 1035 DNS Packet Builder and Validator.
 * Constructs minimal standard DNS queries and validates inbound DNS responses
 * for zero-overhead, sub-50ms UDP connectivity probing.
 */
object DnsPacketBuilder {

    const val DEFAULT_DNS_PORT = 53

    /**
     * Builds a standard RFC 1035 DNS query packet for an IPv4 (A) record.
     *
     * Wire layout (RFC 1035 Section 4.1):
     * - Header (12 bytes):
     *   - 0..1: ID (16 bits)
     *   - 2..3: Flags (0x0100: QR=0, Opcode=0, RD=1)
     *   - 4..5: QDCOUNT (1)
     *   - 6..7: ANCOUNT (0)
     *   - 8..9: NSCOUNT (0)
     *   - 10..11: ARCOUNT (0)
     * - Question:
     *   - QNAME: domain labels (e.g. \x06google\x03com\x00)
     *   - QTYPE: 0x0001 (Type A)
     *   - QCLASS: 0x0001 (Class IN)
     */
    fun buildQuery(domain: String, queryId: Short): ByteArray {
        val labels = domain.trim().trimEnd('.').split('.').filter { it.isNotEmpty() }
        var qnameLength = 1 // Root null byte terminator
        for (label in labels) {
            qnameLength += 1 + label.length
        }

        val packet = ByteArray(12 + qnameLength + 4)

        // 1. Transaction ID
        packet[0] = (queryId.toInt() ushr 8).toByte()
        packet[1] = (queryId.toInt() and 0xFF).toByte()

        // 2. Flags: Standard query, Recursion Desired (RD = 1) -> 0x0100
        packet[2] = 0x01.toByte()
        packet[3] = 0x00.toByte()

        // 3. QDCOUNT = 1
        packet[4] = 0x00.toByte()
        packet[5] = 0x01.toByte()

        // ANCOUNT, NSCOUNT, ARCOUNT are 0 (already zero-initialized)

        // 4. QNAME
        var offset = 12
        for (label in labels) {
            val labelBytes = label.encodeToByteArray()
            packet[offset++] = labelBytes.size.toByte()
            for (b in labelBytes) {
                packet[offset++] = b
            }
        }
        packet[offset++] = 0x00.toByte() // Root label terminator

        // 5. QTYPE = 1 (A record)
        packet[offset++] = 0x00.toByte()
        packet[offset++] = 0x01.toByte()

        // 6. QCLASS = 1 (IN)
        packet[offset++] = 0x00.toByte()
        packet[offset] = 0x01.toByte()

        return packet
    }

    /**
     * Validates whether [buffer] contains a valid RFC 1035 DNS response matching [expectedQueryId].
     */
    fun isMatchingResponse(buffer: ByteArray, length: Int, expectedQueryId: Short): Boolean {
        if (length < 12) return false
        val id = ((buffer[0].toInt() and 0xFF) shl 8) or (buffer[1].toInt() and 0xFF)
        if (id != (expectedQueryId.toInt() and 0xFFFF)) return false

        val flags = ((buffer[2].toInt() and 0xFF) shl 8) or (buffer[3].toInt() and 0xFF)
        val isResponse = (flags and 0x8000) != 0 // QR bit == 1
        return isResponse
    }
}
