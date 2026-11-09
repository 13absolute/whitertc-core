package com.whitertc.core.protocol

import com.whitertc.core.buffer.BufferView

/**
 * High-performance 5-tuple hash extractor for IPv4 and IPv6 packets.
 * Operates purely on [BufferView] with 0 heap allocations and full multiplatform support.
 */
object NetworkFlowHash {
    /**
     * Extracts 5-tuple hash from IPv4 or IPv6 header in [buf] at [offset].
     * [pktLen] explicitly specifies the validated packet length in bytes.
     */
    fun computeFiveTupleHash(buf: BufferView, offset: Int, pktLen: Int): Int {
        if (pktLen < 20 || offset < 0 || offset + 20 > buf.capacity() || offset + pktLen > buf.capacity()) return 0
        val firstByte = buf.get(offset).toInt() and 0xFF
        val version = firstByte ushr 4
        return if (version == 4) {
            val ihl = (firstByte and 0x0F) * 4
            if (ihl < 20 || pktLen < ihl || offset + ihl > buf.capacity()) return 0
            val proto = buf.get(offset + 9).toInt() and 0xFF
            val srcIp = buf.getInt(offset + 12)
            val dstIp = buf.getInt(offset + 16)
            val fragOffset = buf.getShort(offset + 6).toInt() and 0x1FFF
            val ports = if (fragOffset == 0 && (proto == 6 || proto == 17) && pktLen >= ihl + 4 && offset + ihl + 4 <= buf.capacity()) {
                val sport = buf.getShort(offset + ihl).toInt() and 0xFFFF
                val dport = buf.getShort(offset + ihl + 2).toInt() and 0xFFFF
                (minOf(sport, dport) shl 16) or maxOf(sport, dport)
            } else {
                0
            }
            val ipMin = minOf(srcIp, dstIp)
            val ipMax = maxOf(srcIp, dstIp)
            var h = (proto xor 0x5bd1e995) * -0x61c88647
            h = (h xor ipMin) * -0x61c88647
            h = (h xor ipMax) * -0x61c88647
            h = (h xor ports) * -0x61c88647
            h = h xor (h ushr 16)
            if (h == 0) 1 else h
        } else if (version == 6 && pktLen >= 40 && offset + 40 <= buf.capacity()) {
            val proto = buf.get(offset + 6).toInt() and 0xFF
            val srcHash = buf.getInt(offset + 8) xor buf.getInt(offset + 20)
            val dstHash = buf.getInt(offset + 24) xor buf.getInt(offset + 36)
            val ports = if ((proto == 6 || proto == 17) && pktLen >= 44 && offset + 44 <= buf.capacity()) {
                val sport = buf.getShort(offset + 40).toInt() and 0xFFFF
                val dport = buf.getShort(offset + 42).toInt() and 0xFFFF
                (minOf(sport, dport) shl 16) or maxOf(sport, dport)
            } else {
                0
            }
            val ipMin = minOf(srcHash, dstHash)
            val ipMax = maxOf(srcHash, dstHash)
            var h = (proto xor 0x5bd1e995) * -0x61c88647
            h = (h xor ipMin) * -0x61c88647
            h = (h xor ipMax) * -0x61c88647
            h = (h xor ports) * -0x61c88647
            h = h xor (h ushr 16)
            if (h == 0) 1 else h
        } else {
            0
        }
    }
}
