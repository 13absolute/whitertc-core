package com.whitertc.core.dns

import kotlin.random.Random

/**
 * Pure Kotlin Multiplatform RFC 4648 Base32 (no padding, case-insensitive decode for DNS-0x20)
 * with inline DNS label dotification.
 */
object Base32Codec {
    private const val ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
    private const val BITS_PER_BYTE = 8
    private const val BITS_PER_CHAR = 5
    private const val STANDARD_LABEL_LEN = 57
    private const val STEALTH_LABEL_MIN_LEN = 15
    private const val STEALTH_LABEL_MAX_LEN = 40

    private val decodeTable = IntArray(128) { -1 }.apply {
        for (i in ALPHABET.indices) {
            val lower = ALPHABET[i].code
            val upper = ALPHABET[i].uppercaseChar().code
            this[lower] = i
            this[upper] = i
        }
    }

    /**
     * Computes maximum raw binary payload bytes that can fit into a DNS QNAME
     * for [domain] and [maxPrintableQnameLen] under the chosen [labelProfile].
     */
    fun maxUplinkPayloadBytes(
        domain: DnsDomain,
        maxPrintableQnameLen: Int = DnsDomain.MAX_PRINTABLE_NAME_LEN,
        labelProfile: DnsLabelProfile = DnsLabelProfile.STANDARD_57
    ): Int {
        val domainPrintableLen = domain.labels.sumOf { it.length + 1 } // ".sub.domain.tld"
        val availableChars = (maxPrintableQnameLen - domainPrintableLen).coerceAtLeast(0)
        if (availableChars <= 0) return 0

        val minChunkLen = when (labelProfile) {
            DnsLabelProfile.STANDARD_57 -> STANDARD_LABEL_LEN
            DnsLabelProfile.STEALTH_VARIABLE -> STEALTH_LABEL_MIN_LEN
        }
        // Worst-case number of separating dots between payload labels
        val maxDots = availableChars / (minChunkLen + 1)
        val effectiveBase32Chars = (availableChars - maxDots).coerceAtLeast(0)
        return (effectiveBase32Chars * BITS_PER_CHAR) / BITS_PER_BYTE
    }

    /**
     * Encodes [length] bytes from [input] starting at [offset] into lowercase Base32 without padding.
     */
    fun encode(input: ByteArray, offset: Int = 0, length: Int = input.size - offset): String {
        if (length <= 0) return ""
        val outLen = (length * BITS_PER_BYTE + BITS_PER_CHAR - 1) / BITS_PER_CHAR
        val out = StringBuilder(outLen)
        var buffer = 0
        var bitsLeft = 0

        val end = offset + length
        for (i in offset until end) {
            buffer = (buffer shl BITS_PER_BYTE) or (input[i].toInt() and 0xFF)
            bitsLeft += BITS_PER_BYTE
            while (bitsLeft >= BITS_PER_CHAR) {
                bitsLeft -= BITS_PER_CHAR
                val idx = (buffer ushr bitsLeft) and 0x1F
                out.append(ALPHABET[idx])
            }
        }
        if (bitsLeft > 0) {
            val idx = (buffer shl (BITS_PER_CHAR - bitsLeft)) and 0x1F
            out.append(ALPHABET[idx])
        }
        return out.toString()
    }

    /**
     * Encodes [input] into Base32 labels separated by dots according to [labelProfile].
     */
    fun encodeToLabels(
        input: ByteArray,
        offset: Int = 0,
        length: Int = input.size - offset,
        labelProfile: DnsLabelProfile = DnsLabelProfile.STANDARD_57,
        random: Random = Random
    ): List<String> {
        val b32 = encode(input, offset, length)
        if (b32.isEmpty()) return emptyList()

        val labels = ArrayList<String>(b32.length / STEALTH_LABEL_MIN_LEN + 1)
        var pos = 0
        while (pos < b32.length) {
            val step = when (labelProfile) {
                DnsLabelProfile.STANDARD_57 -> STANDARD_LABEL_LEN
                DnsLabelProfile.STEALTH_VARIABLE -> random.nextInt(STEALTH_LABEL_MIN_LEN, STEALTH_LABEL_MAX_LEN + 1)
            }
            val next = (pos + step).coerceAtMost(b32.length)
            labels.add(b32.substring(pos, next))
            pos = next
        }
        return labels
    }

    /**
     * Decodes concatenated Base32 [labels] (case-insensitive to survive DNS-0x20 randomization).
     * Returns null if any non-Base32 character is encountered.
     */
    fun decodeLabels(labels: List<String>): ByteArray? {
        if (labels.isEmpty()) return ByteArray(0)
        var totalChars = 0
        for (label in labels) {
            totalChars += label.length
        }
        if (totalChars == 0) return ByteArray(0)

        val maxOut = (totalChars * BITS_PER_CHAR) / BITS_PER_BYTE
        val out = ByteArray(maxOut)
        var outPos = 0
        var buffer = 0
        var bitsLeft = 0

        for (label in labels) {
            for (i in label.indices) {
                val code = label[i].code
                if (code >= decodeTable.size) return null
                val value = decodeTable[code]
                if (value < 0) return null

                buffer = (buffer shl BITS_PER_CHAR) or value
                bitsLeft += BITS_PER_CHAR
                if (bitsLeft >= BITS_PER_BYTE) {
                    bitsLeft -= BITS_PER_BYTE
                    out[outPos++] = ((buffer ushr bitsLeft) and 0xFF).toByte()
                }
            }
        }
        // RFC 4648 trailing bits check: remaining bits must be zero and < 5
        if (bitsLeft >= BITS_PER_CHAR) return null
        val mask = (1 shl bitsLeft) - 1
        if ((buffer and mask) != 0) return null

        return if (outPos == out.size) out else out.copyOf(outPos)
    }
}
