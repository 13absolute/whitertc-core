package com.whitertc.core.crypto

import com.whitertc.core.buffer.BufferView

// ==========================================
// 1. CRC-32 (IEEE 802.3 / RFC 5389 STUN)
// ==========================================

private val CRC32_TABLE = IntArray(256) { i ->
    var entry = i
    for (j in 0 until 8) {
        entry = if ((entry and 1) != 0) {
            (entry ushr 1) xor 0xEDB88320.toInt()
        } else {
            entry ushr 1
        }
    }
    entry
}

internal fun pureCrc32(data: ByteArray, offset: Int, length: Int): Long {
    var crc = 0xFFFFFFFF.toInt()
    for (i in offset until offset + length) {
        val index = (crc xor (data[i].toInt() and 0xFF)) and 0xFF
        crc = (crc ushr 8) xor CRC32_TABLE[index]
    }
    return (crc.toLong() xor 0xFFFFFFFFL) and 0xFFFFFFFFL
}

internal fun pureCrc32(buffer: BufferView, offset: Int, length: Int): Long {
    var crc = 0xFFFFFFFF.toInt()
    for (i in offset until offset + length) {
        val index = (crc xor (buffer.get(i).toInt() and 0xFF)) and 0xFF
        crc = (crc ushr 8) xor CRC32_TABLE[index]
    }
    return (crc.toLong() xor 0xFFFFFFFFL) and 0xFFFFFFFFL
}

// ==========================================
// 2. MD5 (RFC 1321)
// ==========================================

private val MD5_SHIFT = intArrayOf(
    7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
    5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
    4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,
    6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21
)

private val MD5_TABLE = IntArray(64) { i ->
    (kotlin.math.abs(kotlin.math.sin((i + 1).toDouble())) * 4294967296.0).toLong().toInt()
}

internal fun pureMd5(data: ByteArray): ByteArray {
    var a0 = 0x67452301
    var b0 = 0xefcdab89.toInt()
    var c0 = 0x98badcfe.toInt()
    var d0 = 0x10325476

    val messageLenBytes = data.size
    val numBlocks = ((messageLenBytes + 8) ushr 6) + 1
    val totalLen = numBlocks shl 6
    val padded = ByteArray(totalLen)
    data.copyInto(padded, 0, 0, messageLenBytes)
    padded[messageLenBytes] = 0x80.toByte()

    val messageLenBits = messageLenBytes.toLong() * 8L
    for (i in 0 until 8) {
        padded[totalLen - 8 + i] = ((messageLenBits ushr (i * 8)) and 0xFFL).toByte()
    }

    val x = IntArray(16)
    for (i in 0 until numBlocks) {
        val base = i shl 6
        for (j in 0 until 16) {
            val idx = base + (j shl 2)
            x[j] = (padded[idx].toInt() and 0xFF) or
                    ((padded[idx + 1].toInt() and 0xFF) shl 8) or
                    ((padded[idx + 2].toInt() and 0xFF) shl 16) or
                    ((padded[idx + 3].toInt() and 0xFF) shl 24)
        }

        var a = a0
        var b = b0
        var c = c0
        var d = d0

        for (j in 0 until 64) {
            val f: Int
            val g: Int
            if (j < 16) {
                f = (b and c) or (b.inv() and d)
                g = j
            } else if (j < 32) {
                f = (d and b) or (d.inv() and c)
                g = (5 * j + 1) and 15
            } else if (j < 48) {
                f = b xor c xor d
                g = (3 * j + 5) and 15
            } else {
                f = c xor (b or d.inv())
                g = (7 * j) and 15
            }

            val temp = d
            d = c
            c = b
            val sum = a + f + MD5_TABLE[j] + x[g]
            b += sum.rotateLeft(MD5_SHIFT[j])
            a = temp
        }

        a0 += a
        b0 += b
        c0 += c
        d0 += d
    }

    val out = ByteArray(16)
    writeIntLE(out, 0, a0)
    writeIntLE(out, 4, b0)
    writeIntLE(out, 8, c0)
    writeIntLE(out, 12, d0)
    return out
}

// ==========================================
// 3. SHA-1 (RFC 3174 / RFC 5389)
// ==========================================

internal fun pureSha1(data: ByteArray, offset: Int = 0, length: Int = data.size): ByteArray {
    var h0 = 0x67452301
    var h1 = 0xEFCDAB89.toInt()
    var h2 = 0x98BADCFE.toInt()
    var h3 = 0x10325476
    var h4 = 0xC3D2E1F0.toInt()

    val numBlocks = ((length + 8) ushr 6) + 1
    val totalLen = numBlocks shl 6
    val padded = ByteArray(totalLen)
    data.copyInto(padded, 0, offset, offset + length)
    padded[length] = 0x80.toByte()

    val lengthBits = length.toLong() * 8L
    for (i in 0 until 8) {
        padded[totalLen - 8 + i] = ((lengthBits ushr ((7 - i) * 8)) and 0xFFL).toByte()
    }

    val w = IntArray(80)
    for (i in 0 until numBlocks) {
        val base = i shl 6
        for (j in 0 until 16) {
            val idx = base + (j shl 2)
            w[j] = ((padded[idx].toInt() and 0xFF) shl 24) or
                    ((padded[idx + 1].toInt() and 0xFF) shl 16) or
                    ((padded[idx + 2].toInt() and 0xFF) shl 8) or
                    (padded[idx + 3].toInt() and 0xFF)
        }
        for (j in 16 until 80) {
            w[j] = (w[j - 3] xor w[j - 8] xor w[j - 14] xor w[j - 16]).rotateLeft(1)
        }

        var a = h0
        var b = h1
        var c = h2
        var d = h3
        var e = h4

        for (j in 0 until 80) {
            val f: Int
            val k: Int
            if (j < 20) {
                f = (b and c) or (b.inv() and d)
                k = 0x5A827999
            } else if (j < 40) {
                f = b xor c xor d
                k = 0x6ED9EBA1
            } else if (j < 60) {
                f = (b and c) or (b and d) or (c and d)
                k = 0x8F1BBCDC.toInt()
            } else {
                f = b xor c xor d
                k = 0xCA62C1D6.toInt()
            }

            val temp = a.rotateLeft(5) + f + e + k + w[j]
            e = d
            d = c
            c = b.rotateLeft(30)
            b = a
            a = temp
        }

        h0 += a
        h1 += b
        h2 += c
        h3 += d
        h4 += e
    }

    val out = ByteArray(20)
    writeIntBE(out, 0, h0)
    writeIntBE(out, 4, h1)
    writeIntBE(out, 8, h2)
    writeIntBE(out, 12, h3)
    writeIntBE(out, 16, h4)
    return out
}

// ==========================================
// 4. SHA-256 (FIPS 180-4)
// ==========================================

private val SHA256_K = intArrayOf(
    0x428a2f98, 0x71374491, 0xb5c0fbcf.toInt(), 0xe9b5dba5.toInt(),
    0x3956c25b, 0x59f111f1, 0x923f82a4.toInt(), 0xab1c5ed5.toInt(),
    0xd807aa98.toInt(), 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe.toInt(), 0x9bdc06a7.toInt(), 0xc19bf174.toInt(),
    0xe49b69c1.toInt(), 0xefbe4786.toInt(), 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152.toInt(), 0xa831c66d.toInt(), 0xb00327c8.toInt(), 0xbf597fc7.toInt(),
    0xc6e00bf3.toInt(), 0xd5a79147.toInt(), 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e.toInt(), 0x92722c85.toInt(),
    0xa2bfe8a1.toInt(), 0xa81a664b.toInt(), 0xc24b8b70.toInt(), 0xc76c51a3.toInt(),
    0xd192e819.toInt(), 0xd6990624.toInt(), 0xf40e3585.toInt(), 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814.toInt(), 0x8cc70208.toInt(),
    0x90befffa.toInt(), 0xa4506ceb.toInt(), 0xbef9a3f7.toInt(), 0xc67178f2.toInt()
)

internal fun pureSha256(data: ByteArray, offset: Int = 0, length: Int = data.size): ByteArray {
    var h0 = 0x6a09e667
    var h1 = 0xbb67ae85.toInt()
    var h2 = 0x3c6ef372
    var h3 = 0xa54ff53a.toInt()
    var h4 = 0x510e527f
    var h5 = 0x9b05688c.toInt()
    var h6 = 0x1f83d9ab
    var h7 = 0x5be0cd19

    val numBlocks = ((length + 8) ushr 6) + 1
    val totalLen = numBlocks shl 6
    val padded = ByteArray(totalLen)
    data.copyInto(padded, 0, offset, offset + length)
    padded[length] = 0x80.toByte()

    val lengthBits = length.toLong() * 8L
    for (i in 0 until 8) {
        padded[totalLen - 8 + i] = ((lengthBits ushr ((7 - i) * 8)) and 0xFFL).toByte()
    }

    val w = IntArray(64)
    for (i in 0 until numBlocks) {
        val base = i shl 6
        for (j in 0 until 16) {
            val idx = base + (j shl 2)
            w[j] = ((padded[idx].toInt() and 0xFF) shl 24) or
                    ((padded[idx + 1].toInt() and 0xFF) shl 16) or
                    ((padded[idx + 2].toInt() and 0xFF) shl 8) or
                    (padded[idx + 3].toInt() and 0xFF)
        }
        for (j in 16 until 64) {
            val s0 = (w[j - 15].rotateRight(7)) xor (w[j - 15].rotateRight(18)) xor (w[j - 15] ushr 3)
            val s1 = (w[j - 2].rotateRight(17)) xor (w[j - 2].rotateRight(19)) xor (w[j - 2] ushr 10)
            w[j] = w[j - 16] + s0 + w[j - 7] + s1
        }

        var a = h0
        var b = h1
        var c = h2
        var d = h3
        var e = h4
        var f = h5
        var g = h6
        var h = h7

        for (j in 0 until 64) {
            val s1 = e.rotateRight(6) xor e.rotateRight(11) xor e.rotateRight(25)
            val ch = (e and f) xor (e.inv() and g)
            val temp1 = h + s1 + ch + SHA256_K[j] + w[j]
            val s0 = a.rotateRight(2) xor a.rotateRight(13) xor a.rotateRight(22)
            val maj = (a and b) xor (a and c) xor (b and c)
            val temp2 = s0 + maj

            h = g
            g = f
            f = e
            e = d + temp1
            d = c
            c = b
            b = a
            a = temp1 + temp2
        }

        h0 += a
        h1 += b
        h2 += c
        h3 += d
        h4 += e
        h5 += f
        h6 += g
        h7 += h
    }

    val out = ByteArray(32)
    writeIntBE(out, 0, h0)
    writeIntBE(out, 4, h1)
    writeIntBE(out, 8, h2)
    writeIntBE(out, 12, h3)
    writeIntBE(out, 16, h4)
    writeIntBE(out, 20, h5)
    writeIntBE(out, 24, h6)
    writeIntBE(out, 28, h7)
    return out
}

// ==========================================
// 5. HMAC (RFC 2104)
// ==========================================

internal fun pureHmacSha1(key: ByteArray, data: ByteArray, offset: Int = 0, length: Int = data.size): ByteArray {
    val kPad = prepareHmacKey(key, 64) { pureSha1(it) }
    val ipad = ByteArray(64) { i -> (kPad[i].toInt() xor 0x36).toByte() }
    val opad = ByteArray(64) { i -> (kPad[i].toInt() xor 0x5c).toByte() }

    val inner = ByteArray(64 + length)
    ipad.copyInto(inner, 0)
    data.copyInto(inner, 64, offset, offset + length)
    val innerHash = pureSha1(inner)

    val outer = ByteArray(64 + innerHash.size)
    opad.copyInto(outer, 0)
    innerHash.copyInto(outer, 64)
    return pureSha1(outer)
}

internal fun pureHmacSha1(key: ByteArray, buffer: BufferView, offset: Int, length: Int): ByteArray {
    val data = ByteArray(length)
    for (i in 0 until length) {
        data[i] = buffer.get(offset + i)
    }
    return pureHmacSha1(key, data, 0, length)
}

internal fun pureHmacSha256(key: ByteArray, data: ByteArray, offset: Int = 0, length: Int = data.size): ByteArray {
    val kPad = prepareHmacKey(key, 64) { pureSha256(it) }
    val ipad = ByteArray(64) { i -> (kPad[i].toInt() xor 0x36).toByte() }
    val opad = ByteArray(64) { i -> (kPad[i].toInt() xor 0x5c).toByte() }

    val inner = ByteArray(64 + length)
    ipad.copyInto(inner, 0)
    data.copyInto(inner, 64, offset, offset + length)
    val innerHash = pureSha256(inner)

    val outer = ByteArray(64 + innerHash.size)
    opad.copyInto(outer, 0)
    innerHash.copyInto(outer, 64)
    return pureSha256(outer)
}

private inline fun prepareHmacKey(key: ByteArray, blockSize: Int, hashFn: (ByteArray) -> ByteArray): ByteArray {
    val result = ByteArray(blockSize)
    val actualKey = if (key.size > blockSize) hashFn(key) else key
    actualKey.copyInto(result, 0)
    return result
}

// ==========================================
// Bitwise Helpers
// ==========================================

private fun writeIntLE(out: ByteArray, offset: Int, v: Int) {
    out[offset] = (v and 0xFF).toByte()
    out[offset + 1] = ((v ushr 8) and 0xFF).toByte()
    out[offset + 2] = ((v ushr 16) and 0xFF).toByte()
    out[offset + 3] = ((v ushr 24) and 0xFF).toByte()
}

private fun writeIntBE(out: ByteArray, offset: Int, v: Int) {
    out[offset] = ((v ushr 24) and 0xFF).toByte()
    out[offset + 1] = ((v ushr 16) and 0xFF).toByte()
    out[offset + 2] = ((v ushr 8) and 0xFF).toByte()
    out[offset + 3] = (v and 0xFF).toByte()
}
