package com.whitertc.core.crypto

// ==========================================
// AES-128-GCM (NIST SP 800-38D / RFC 7714)
// ==========================================

internal object Aes128Gcm {

    fun encrypt(
        key: ByteArray,
        iv: ByteArray,
        plaintext: ByteArray,
        offset: Int = 0,
        length: Int = plaintext.size,
        aad: ByteArray? = null
    ): ByteArray {
        val out = ByteArray(length + 16)
        val aes = Aes128(key)
        val h = ByteArray(16)
        aes.encryptBlock(ByteArray(16), 0, h, 0)

        val j0 = ByteArray(16)
        if (iv.size == 12) {
            iv.copyInto(j0, 0, 0, 12)
            j0[15] = 1
        } else {
            ghash(h, iv, 0, iv.size, j0)
        }

        // CTR mode encryption starting at J1
        val counter = j0.copyOf()
        val keyStream = ByteArray(16)
        var pos = 0
        while (pos < length) {
            inc32(counter)
            aes.encryptBlock(counter, 0, keyStream, 0)
            val chunk = minOf(16, length - pos)
            for (i in 0 until chunk) {
                out[pos + i] = (plaintext[offset + pos + i].toInt() xor keyStream[i].toInt()).toByte()
            }
            pos += chunk
        }

        // GHASH over AAD and Ciphertext
        val s = ByteArray(16)
        val ghashCtx = Ghash(h)
        if (aad != null && aad.isNotEmpty()) {
            ghashCtx.update(aad, 0, aad.size)
            val padAad = (16 - (aad.size and 15)) and 15
            if (padAad > 0) ghashCtx.update(ZERO_16, 0, padAad)
        }
        if (length > 0) {
            ghashCtx.update(out, 0, length)
            val padCt = (16 - (length and 15)) and 15
            if (padCt > 0) ghashCtx.update(ZERO_16, 0, padCt)
        }

        val lenBlock = ByteArray(16)
        writeLongBE(lenBlock, 0, (aad?.size?.toLong() ?: 0L) * 8L)
        writeLongBE(lenBlock, 8, length.toLong() * 8L)
        ghashCtx.update(lenBlock, 0, 16)
        ghashCtx.finish(s)

        // Tag = S xor AES(J0)
        val tagMask = ByteArray(16)
        aes.encryptBlock(j0, 0, tagMask, 0)
        for (i in 0 until 16) {
            out[length + i] = (s[i].toInt() xor tagMask[i].toInt()).toByte()
        }

        return out
    }

    fun decrypt(
        key: ByteArray,
        iv: ByteArray,
        ciphertextAndTag: ByteArray,
        offset: Int = 0,
        length: Int = ciphertextAndTag.size,
        aad: ByteArray? = null
    ): ByteArray {
        require(length >= 16) { "Ciphertext too short for GCM tag: $length" }
        val cipherLen = length - 16
        val aes = Aes128(key)
        val h = ByteArray(16)
        aes.encryptBlock(ByteArray(16), 0, h, 0)

        val j0 = ByteArray(16)
        if (iv.size == 12) {
            iv.copyInto(j0, 0, 0, 12)
            j0[15] = 1
        } else {
            ghash(h, iv, 0, iv.size, j0)
        }

        // Verify Tag
        val s = ByteArray(16)
        val ghashCtx = Ghash(h)
        if (aad != null && aad.isNotEmpty()) {
            ghashCtx.update(aad, 0, aad.size)
            val padAad = (16 - (aad.size and 15)) and 15
            if (padAad > 0) ghashCtx.update(ZERO_16, 0, padAad)
        }
        if (cipherLen > 0) {
            ghashCtx.update(ciphertextAndTag, offset, cipherLen)
            val padCt = (16 - (cipherLen and 15)) and 15
            if (padCt > 0) ghashCtx.update(ZERO_16, 0, padCt)
        }

        val lenBlock = ByteArray(16)
        writeLongBE(lenBlock, 0, (aad?.size?.toLong() ?: 0L) * 8L)
        writeLongBE(lenBlock, 8, cipherLen.toLong() * 8L)
        ghashCtx.update(lenBlock, 0, 16)
        ghashCtx.finish(s)

        val tagMask = ByteArray(16)
        aes.encryptBlock(j0, 0, tagMask, 0)
        val expectedTag = ByteArray(16)
        for (i in 0 until 16) {
            expectedTag[i] = (s[i].toInt() xor tagMask[i].toInt()).toByte()
        }

        var diff = 0
        val tagOffset = offset + cipherLen
        for (i in 0 until 16) {
            diff = diff or (ciphertextAndTag[tagOffset + i].toInt() xor expectedTag[i].toInt())
        }
        if (diff != 0) {
            throw IllegalStateException("AES-128-GCM tag verification failed")
        }

        // Decrypt using CTR mode starting at J1
        val out = ByteArray(cipherLen)
        val counter = j0.copyOf()
        val keyStream = ByteArray(16)
        var pos = 0
        while (pos < cipherLen) {
            inc32(counter)
            aes.encryptBlock(counter, 0, keyStream, 0)
            val chunk = minOf(16, cipherLen - pos)
            for (i in 0 until chunk) {
                out[pos + i] = (ciphertextAndTag[offset + pos + i].toInt() xor keyStream[i].toInt()).toByte()
            }
            pos += chunk
        }

        return out
    }

    private val ZERO_16 = ByteArray(16)

    private fun inc32(block: ByteArray) {
        for (i in 15 downTo 12) {
            val v = (block[i].toInt() and 0xFF) + 1
            block[i] = v.toByte()
            if (v <= 0xFF) break
        }
    }

    private fun writeLongBE(out: ByteArray, offset: Int, v: Long) {
        for (i in 0 until 8) {
            out[offset + i] = ((v ushr ((7 - i) * 8)) and 0xFFL).toByte()
        }
    }

    private fun ghash(h: ByteArray, data: ByteArray, offset: Int, length: Int, out: ByteArray) {
        val g = Ghash(h)
        g.update(data, offset, length)
        val pad = (16 - (length and 15)) and 15
        if (pad > 0) g.update(ZERO_16, 0, pad)
        val lenBlock = ByteArray(16)
        writeLongBE(lenBlock, 8, length.toLong() * 8L)
        g.update(lenBlock, 0, 16)
        g.finish(out)
    }
}

// ==========================================
// GHASH Core (Galois Field GF(2^128))
// ==========================================

private class Ghash(hBytes: ByteArray) {
    private var y0: Long = 0L
    private var y1: Long = 0L

    private val h0: Long = readLongBE(hBytes, 0)
    private val h1: Long = readLongBE(hBytes, 8)

    private val buffer = ByteArray(16)
    private var bufPos = 0

    fun update(data: ByteArray, offset: Int, length: Int) {
        var pos = offset
        var remaining = length

        if (bufPos > 0) {
            val toCopy = minOf(16 - bufPos, remaining)
            data.copyInto(buffer, bufPos, pos, pos + toCopy)
            bufPos += toCopy
            pos += toCopy
            remaining -= toCopy
            if (bufPos == 16) {
                block(readLongBE(buffer, 0), readLongBE(buffer, 8))
                bufPos = 0
            }
        }

        while (remaining >= 16) {
            block(readLongBE(data, pos), readLongBE(data, pos + 8))
            pos += 16
            remaining -= 16
        }

        if (remaining > 0) {
            data.copyInto(buffer, bufPos, pos, pos + remaining)
            bufPos += remaining
        }
    }

    fun finish(out: ByteArray) {
        if (bufPos > 0) {
            val padded = ByteArray(16)
            buffer.copyInto(padded, 0, 0, bufPos)
            block(readLongBE(padded, 0), readLongBE(padded, 8))
            bufPos = 0
        }
        writeLongBE(out, 0, y0)
        writeLongBE(out, 8, y1)
    }

    private fun block(x0: Long, x1: Long) {
        y0 = y0 xor x0
        y1 = y1 xor x1
        gfMultiply()
    }

    // Multiplication in GF(2^128) by H (h0, h1) with poly reduction R = 0xE100000000000000L
    private fun gfMultiply() {
        var z0 = 0L
        var z1 = 0L
        var v0 = h0
        var v1 = h1

        for (i in 0 until 64) {
            if ((y0 and (1L shl (63 - i))) != 0L) {
                z0 = z0 xor v0
                z1 = z1 xor v1
            }
            val lsb = (v1 and 1L) != 0L
            v1 = (v1 ushr 1) or ((v0 and 1L) shl 63)
            v0 = v0 ushr 1
            if (lsb) {
                v0 = v0 xor 0xE100000000000000uL.toLong()
            }
        }

        for (i in 0 until 64) {
            if ((y1 and (1L shl (63 - i))) != 0L) {
                z0 = z0 xor v0
                z1 = z1 xor v1
            }
            val lsb = (v1 and 1L) != 0L
            v1 = (v1 ushr 1) or ((v0 and 1L) shl 63)
            v0 = v0 ushr 1
            if (lsb) {
                v0 = v0 xor 0xE100000000000000uL.toLong()
            }
        }

        y0 = z0
        y1 = z1
    }

    private fun readLongBE(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xFFL) shl 56) or
                ((b[off + 1].toLong() and 0xFFL) shl 48) or
                ((b[off + 2].toLong() and 0xFFL) shl 40) or
                ((b[off + 3].toLong() and 0xFFL) shl 32) or
                ((b[off + 4].toLong() and 0xFFL) shl 24) or
                ((b[off + 5].toLong() and 0xFFL) shl 16) or
                ((b[off + 6].toLong() and 0xFFL) shl 8) or
                (b[off + 7].toLong() and 0xFFL)

    private fun writeLongBE(out: ByteArray, off: Int, v: Long) {
        for (i in 0 until 8) {
            out[off + i] = ((v ushr ((7 - i) * 8)) and 0xFFL).toByte()
        }
    }
}

// ==========================================
// AES-128 Block Cipher (FIPS 197)
// ==========================================

private class Aes128(key: ByteArray) {
    private val roundKeys = IntArray(44)

    init {
        require(key.size == 16) { "AES-128 requires 16-byte key" }
        for (i in 0 until 4) {
            roundKeys[i] = readIntBE(key, i * 4)
        }
        val rcon = intArrayOf(
            0x01000000, 0x02000000, 0x04000000, 0x08000000,
            0x10000000, 0x20000000, 0x40000000, 0x80000000.toInt(),
            0x1B000000, 0x36000000
        )
        for (i in 4 until 44) {
            var temp = roundKeys[i - 1]
            if (i % 4 == 0) {
                temp = subWord(temp.rotateLeft(8)) xor rcon[(i / 4) - 1]
            }
            roundKeys[i] = roundKeys[i - 4] xor temp
        }
    }

    fun encryptBlock(src: ByteArray, srcOffset: Int, dst: ByteArray, dstOffset: Int) {
        var s0 = readIntBE(src, srcOffset) xor roundKeys[0]
        var s1 = readIntBE(src, srcOffset + 4) xor roundKeys[1]
        var s2 = readIntBE(src, srcOffset + 8) xor roundKeys[2]
        var s3 = readIntBE(src, srcOffset + 12) xor roundKeys[3]

        for (r in 1 until 10) {
            val t0 = TE0[(s0 ushr 24) and 0xFF] xor TE1[(s1 ushr 16) and 0xFF] xor
                    TE2[(s2 ushr 8) and 0xFF] xor TE3[s3 and 0xFF] xor roundKeys[r * 4]
            val t1 = TE0[(s1 ushr 24) and 0xFF] xor TE1[(s2 ushr 16) and 0xFF] xor
                    TE2[(s3 ushr 8) and 0xFF] xor TE3[s0 and 0xFF] xor roundKeys[r * 4 + 1]
            val t2 = TE0[(s2 ushr 24) and 0xFF] xor TE1[(s3 ushr 16) and 0xFF] xor
                    TE2[(s0 ushr 8) and 0xFF] xor TE3[s1 and 0xFF] xor roundKeys[r * 4 + 2]
            val t3 = TE0[(s3 ushr 24) and 0xFF] xor TE1[(s0 ushr 16) and 0xFF] xor
                    TE2[(s1 ushr 8) and 0xFF] xor TE3[s2 and 0xFF] xor roundKeys[r * 4 + 3]
            s0 = t0; s1 = t1; s2 = t2; s3 = t3
        }

        val rkOffset = 40
        val t0 = (SBOX[(s0 ushr 24) and 0xFF] shl 24) or (SBOX[(s1 ushr 16) and 0xFF] shl 16) or
                (SBOX[(s2 ushr 8) and 0xFF] shl 8) or SBOX[s3 and 0xFF] xor roundKeys[rkOffset]
        val t1 = (SBOX[(s1 ushr 24) and 0xFF] shl 24) or (SBOX[(s2 ushr 16) and 0xFF] shl 16) or
                (SBOX[(s3 ushr 8) and 0xFF] shl 8) or SBOX[s0 and 0xFF] xor roundKeys[rkOffset + 1]
        val t2 = (SBOX[(s2 ushr 24) and 0xFF] shl 24) or (SBOX[(s3 ushr 16) and 0xFF] shl 16) or
                (SBOX[(s0 ushr 8) and 0xFF] shl 8) or SBOX[s1 and 0xFF] xor roundKeys[rkOffset + 2]
        val t3 = (SBOX[(s3 ushr 24) and 0xFF] shl 24) or (SBOX[(s0 ushr 16) and 0xFF] shl 16) or
                (SBOX[(s1 ushr 8) and 0xFF] shl 8) or SBOX[s2 and 0xFF] xor roundKeys[rkOffset + 3]

        writeIntBE(dst, dstOffset, t0)
        writeIntBE(dst, dstOffset + 4, t1)
        writeIntBE(dst, dstOffset + 8, t2)
        writeIntBE(dst, dstOffset + 12, t3)
    }

    private fun subWord(w: Int): Int =
        (SBOX[(w ushr 24) and 0xFF] shl 24) or
                (SBOX[(w ushr 16) and 0xFF] shl 16) or
                (SBOX[(w ushr 8) and 0xFF] shl 8) or
                SBOX[w and 0xFF]

    private fun readIntBE(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or
                ((b[off + 1].toInt() and 0xFF) shl 16) or
                ((b[off + 2].toInt() and 0xFF) shl 8) or
                (b[off + 3].toInt() and 0xFF)

    private fun writeIntBE(b: ByteArray, off: Int, v: Int) {
        b[off] = ((v ushr 24) and 0xFF).toByte()
        b[off + 1] = ((v ushr 16) and 0xFF).toByte()
        b[off + 2] = ((v ushr 8) and 0xFF).toByte()
        b[off + 3] = (v and 0xFF).toByte()
    }

    companion object {
        private val SBOX = IntArray(256)
        private val TE0 = IntArray(256)
        private val TE1 = IntArray(256)
        private val TE2 = IntArray(256)
        private val TE3 = IntArray(256)

        init {
            val rawSbox = intArrayOf(
                0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
                0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
                0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
                0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
                0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
                0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
                0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
                0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
                0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
                0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
                0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
                0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
                0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
                0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
                0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
                0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
            )
            rawSbox.copyInto(SBOX)

            fun xtime(a: Int): Int = if ((a and 0x80) != 0) ((a shl 1) xor 0x1B) and 0xFF else (a shl 1)

            for (i in 0 until 256) {
                val s = SBOX[i]
                val s2 = xtime(s)
                val s3 = s2 xor s
                val v = (s2 shl 24) or (s shl 16) or (s shl 8) or s3
                TE0[i] = v
                TE1[i] = v.rotateRight(8)
                TE2[i] = v.rotateRight(16)
                TE3[i] = v.rotateRight(24)
            }
        }
    }
}
