package com.whitertc.core.protocol

import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Minimal standard PCAP (libpcap) file writer for forensic and network analysis.
 * Generates Ethernet II + IPv4 + UDP encapsulated frames for inspection via tcpdump or Wireshark.
 */
class PcapWriter(outputFile: File) : Closeable {

    private val fos = FileOutputStream(outputFile)
    private var packetIndex = 0

    init {
        // Write standard 24-byte libpcap global header
        val header = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(0xa1b2c3d4.toInt()) // Magic number (microseconds)
            putShort(2)                // Major version 2
            putShort(4)                // Minor version 4
            putInt(0)                  // GMT to local correction
            putInt(0)                  // Accuracy of timestamps
            putInt(65535)              // Snaplen (max packet size)
            putInt(1)                  // Data link type: LINKTYPE_ETHERNET = 1
        }.array()
        fos.write(header)
    }

    /**
     * Appends a UDP packet encapsulated in Ethernet II and IPv4.
     */
    fun writeUdpPacket(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        payload: ByteArray,
        timestampEpochMicros: Long
    ) {
        val payloadLen = payload.size
        val ipLen = 20 + 8 + payloadLen
        val frameLen = 14 + ipLen

        val frameBuf = ByteBuffer.allocate(frameLen).order(ByteOrder.BIG_ENDIAN)

        // 1. Ethernet Header (14 bytes)
        frameBuf.put(byteArrayOf(0x02, 0x00, 0x00, 0x00, 0x00, 0x02)) // Dst MAC
        frameBuf.put(byteArrayOf(0x02, 0x00, 0x00, 0x00, 0x00, 0x01)) // Src MAC
        frameBuf.putShort(0x0800.toShort()) // EtherType: IPv4

        // 2. IPv4 Header (20 bytes)
        val ipHeaderStart = frameBuf.position()
        frameBuf.put(0x45.toByte()) // Version 4, IHL 5
        frameBuf.put(0x00.toByte()) // DSCP/ECN
        frameBuf.putShort(ipLen.toShort()) // Total length
        frameBuf.putShort((packetIndex and 0xFFFF).toShort()) // Identification
        frameBuf.putShort(0x4000.toShort()) // Don't fragment flag
        frameBuf.put(64.toByte()) // TTL
        frameBuf.put(17.toByte()) // Protocol: UDP (17)
        frameBuf.putShort(0.toShort()) // Checksum placeholder
        frameBuf.put(srcIp)
        frameBuf.put(dstIp)

        // Compute IPv4 checksum
        var ipChecksum = 0
        for (i in 0 until 10) {
            val word = frameBuf.getShort(ipHeaderStart + i * 2).toInt() and 0xFFFF
            ipChecksum += word
        }
        while (ipChecksum > 0xFFFF) {
            ipChecksum = (ipChecksum and 0xFFFF) + (ipChecksum ushr 16)
        }
        ipChecksum = ipChecksum.inv() and 0xFFFF
        frameBuf.putShort(ipHeaderStart + 10, ipChecksum.toShort())

        // 3. UDP Header (8 bytes)
        frameBuf.putShort(srcPort.toShort())
        frameBuf.putShort(dstPort.toShort())
        frameBuf.putShort((8 + payloadLen).toShort())
        frameBuf.putShort(0.toShort()) // UDP checksum optional in IPv4

        // 4. UDP Payload
        frameBuf.put(payload)

        // 5. Write 16-byte PCAP packet record header + frame bytes
        val sec = (timestampEpochMicros / 1_000_000L).toInt()
        val usec = (timestampEpochMicros % 1_000_000L).toInt()

        val pcapPktHeader = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(sec)
            putInt(usec)
            putInt(frameLen) // incl_len
            putInt(frameLen) // orig_len
        }.array()

        fos.write(pcapPktHeader)
        fos.write(frameBuf.array())
        packetIndex++
    }

    override fun close() {
        fos.flush()
        fos.close()
    }
}
