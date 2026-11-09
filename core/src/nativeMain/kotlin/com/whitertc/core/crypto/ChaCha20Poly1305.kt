package com.whitertc.core.crypto

import com.whitertc.core.buffer.BufferView

// ==========================================
// ChaCha20-Poly1305 (RFC 8439)
// ==========================================

internal object ChaCha20Poly1305 {

    fun encrypt(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray? = null
    ): ByteArray {
        val out = ByteArray(plaintext.size + 16)
        encrypt(
            key = key,
            nonce = nonce,
            src = plaintext,
            srcOffset = 0,
            srcLen = plaintext.size,
            dst = out,
            dstOffset = 0,
            aad = aad,
            aadOffset = 0,
            aadLen = aad?.size ?: 0
        )
        return out
    }

    fun decrypt(
        key: ByteArray,
        nonce: ByteArray,
        ciphertextAndTag: ByteArray,
        offset: Int = 0,
        length: Int = ciphertextAndTag.size,
        aad: ByteArray? = null
    ): ByteArray {
        require(length >= 16) { "Ciphertext too short: $length" }
        val plainLen = length - 16
        val out = ByteArray(plainLen)
        decrypt(
            key = key,
            nonce = nonce,
            src = ciphertextAndTag,
            srcOffset = offset,
            srcLen = length,
            dst = out,
            dstOffset = 0,
            aad = aad,
            aadOffset = 0,
            aadLen = aad?.size ?: 0
        )
        return out
    }

    fun encryptInPlace(
        key: ByteArray,
        nonce: ByteArray,
        buffer: BufferView,
        payloadOffset: Int,
        payloadLen: Int,
        aadOffset: Int = -1,
        aadLen: Int = 0
    ): Int {
        val array = buffer.array
        val baseOffset = buffer.offset

        val actualPayloadOffset = baseOffset + payloadOffset
        val actualAadOffset = if (aadOffset >= 0 && aadLen > 0) baseOffset + aadOffset else -1

        encrypt(
            key = key,
            nonce = nonce,
            src = array,
            srcOffset = actualPayloadOffset,
            srcLen = payloadLen,
            dst = array,
            dstOffset = actualPayloadOffset,
            aad = if (actualAadOffset >= 0) array else null,
            aadOffset = if (actualAadOffset >= 0) actualAadOffset else 0,
            aadLen = aadLen
        )
        return payloadLen + 16
    }

    fun decryptInPlace(
        key: ByteArray,
        nonce: ByteArray,
        buffer: BufferView,
        frameOffset: Int,
        frameLen: Int,
        aadOffset: Int = -1,
        aadLen: Int = 0
    ): Int {
        require(frameLen >= 16) { "Frame too short for ChaCha20-Poly1305 tag: $frameLen" }
        val array = buffer.array
        val baseOffset = buffer.offset

        val actualFrameOffset = baseOffset + frameOffset
        val actualAadOffset = if (aadOffset >= 0 && aadLen > 0) baseOffset + aadOffset else -1

        decrypt(
            key = key,
            nonce = nonce,
            src = array,
            srcOffset = actualFrameOffset,
            srcLen = frameLen,
            dst = array,
            dstOffset = actualFrameOffset,
            aad = if (actualAadOffset >= 0) array else null,
            aadOffset = if (actualAadOffset >= 0) actualAadOffset else 0,
            aadLen = aadLen
        )
        return frameLen - 16
    }

    private fun encrypt(
        key: ByteArray,
        nonce: ByteArray,
        src: ByteArray,
        srcOffset: Int,
        srcLen: Int,
        dst: ByteArray,
        dstOffset: Int,
        aad: ByteArray?,
        aadOffset: Int,
        aadLen: Int
    ) {
        val block0 = ByteArray(64)
        chacha20Block(key, nonce, 0, block0)

        // Encrypt starting at counter = 1
        chacha20Xor(key, nonce, 1, src, srcOffset, srcLen, dst, dstOffset)

        // Compute Poly1305 over AAD + pad + Ciphertext + pad + lengths
        val poly = Poly1305(block0)
        if (aad != null && aadLen > 0) {
            poly.update(aad, aadOffset, aadLen)
            val padAad = (16 - (aadLen and 15)) and 15
            if (padAad > 0) poly.update(ZERO_PADDING, 0, padAad)
        }
        if (srcLen > 0) {
            poly.update(dst, dstOffset, srcLen)
            val padCt = (16 - (srcLen and 15)) and 15
            if (padCt > 0) poly.update(ZERO_PADDING, 0, padCt)
        }

        val lenBlock = ByteArray(16)
        writeLongLE(lenBlock, 0, aadLen.toLong())
        writeLongLE(lenBlock, 8, srcLen.toLong())
        poly.update(lenBlock, 0, 16)

        poly.finish(dst, dstOffset + srcLen)
    }

    private fun decrypt(
        key: ByteArray,
        nonce: ByteArray,
        src: ByteArray,
        srcOffset: Int,
        srcLen: Int,
        dst: ByteArray,
        dstOffset: Int,
        aad: ByteArray?,
        aadOffset: Int,
        aadLen: Int
    ) {
        val cipherLen = srcLen - 16
        val block0 = ByteArray(64)
        chacha20Block(key, nonce, 0, block0)

        val poly = Poly1305(block0)
        if (aad != null && aadLen > 0) {
            poly.update(aad, aadOffset, aadLen)
            val padAad = (16 - (aadLen and 15)) and 15
            if (padAad > 0) poly.update(ZERO_PADDING, 0, padAad)
        }
        if (cipherLen > 0) {
            poly.update(src, srcOffset, cipherLen)
            val padCt = (16 - (cipherLen and 15)) and 15
            if (padCt > 0) poly.update(ZERO_PADDING, 0, padCt)
        }

        val lenBlock = ByteArray(16)
        writeLongLE(lenBlock, 0, aadLen.toLong())
        writeLongLE(lenBlock, 8, cipherLen.toLong())
        poly.update(lenBlock, 0, 16)

        val computedTag = ByteArray(16)
        poly.finish(computedTag, 0)

        // Verify tag in constant time
        var diff = 0
        val tagOffset = srcOffset + cipherLen
        for (i in 0 until 16) {
            diff = diff or (src[tagOffset + i].toInt() xor computedTag[i].toInt())
        }
        if (diff != 0) {
            throw IllegalStateException("ChaCha20-Poly1305 MAC tag verification failed")
        }

        // Decrypt starting at counter = 1
        chacha20Xor(key, nonce, 1, src, srcOffset, cipherLen, dst, dstOffset)
    }

    private val ZERO_PADDING = ByteArray(16)

    private fun chacha20Block(key: ByteArray, nonce: ByteArray, counter: Int, out: ByteArray) {
        val s = IntArray(16)
        initChaChaState(s, key, nonce, counter)
        val w = s.copyOf()

        for (i in 0 until 10) {
            // Column rounds
            qr(w, 0, 4, 8, 12)
            qr(w, 1, 5, 9, 13)
            qr(w, 2, 6, 10, 14)
            qr(w, 3, 7, 11, 15)
            // Diagonal rounds
            qr(w, 0, 5, 10, 15)
            qr(w, 1, 6, 11, 12)
            qr(w, 2, 7, 8, 13)
            qr(w, 3, 4, 9, 14)
        }

        for (i in 0 until 16) {
            val v = w[i] + s[i]
            val idx = i shl 2
            out[idx] = (v and 0xFF).toByte()
            out[idx + 1] = ((v ushr 8) and 0xFF).toByte()
            out[idx + 2] = ((v ushr 16) and 0xFF).toByte()
            out[idx + 3] = ((v ushr 24) and 0xFF).toByte()
        }
    }

    private fun chacha20Xor(
        key: ByteArray,
        nonce: ByteArray,
        initialCounter: Int,
        src: ByteArray,
        srcOffset: Int,
        len: Int,
        dst: ByteArray,
        dstOffset: Int
    ) {
        val keyStream = ByteArray(64)
        var counter = initialCounter
        var offset = 0
        while (offset < len) {
            chacha20Block(key, nonce, counter, keyStream)
            counter++
            val chunk = minOf(64, len - offset)
            for (i in 0 until chunk) {
                dst[dstOffset + offset + i] = (src[srcOffset + offset + i].toInt() xor keyStream[i].toInt()).toByte()
            }
            offset += chunk
        }
    }

    private fun initChaChaState(s: IntArray, key: ByteArray, nonce: ByteArray, counter: Int) {
        s[0] = 0x61707865
        s[1] = 0x3320646e
        s[2] = 0x79622d32
        s[3] = 0x6b206574
        for (i in 0 until 8) {
            s[4 + i] = readIntLE(key, i * 4)
        }
        s[12] = counter
        if (nonce.size == 12) {
            s[13] = readIntLE(nonce, 0)
            s[14] = readIntLE(nonce, 4)
            s[15] = readIntLE(nonce, 8)
        } else if (nonce.size == 8) {
            s[13] = 0
            s[14] = readIntLE(nonce, 0)
            s[15] = readIntLE(nonce, 4)
        }
    }

    private fun qr(s: IntArray, a: Int, b: Int, c: Int, d: Int) {
        s[a] += s[b]; s[d] = (s[d] xor s[a]).rotateLeft(16)
        s[c] += s[d]; s[b] = (s[b] xor s[c]).rotateLeft(12)
        s[a] += s[b]; s[d] = (s[d] xor s[a]).rotateLeft(8)
        s[c] += s[d]; s[b] = (s[b] xor s[c]).rotateLeft(7)
    }

    private fun readIntLE(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or
                ((buf[offset + 1].toInt() and 0xFF) shl 8) or
                ((buf[offset + 2].toInt() and 0xFF) shl 16) or
                ((buf[offset + 3].toInt() and 0xFF) shl 24)

    private fun writeLongLE(buf: ByteArray, offset: Int, v: Long) {
        for (i in 0 until 8) {
            buf[offset + i] = ((v ushr (i * 8)) and 0xFFL).toByte()
        }
    }
}

// ==========================================
// Poly1305 (RFC 8439 Section 2.5) 26-bit Radix
// ==========================================

private class Poly1305(key: ByteArray) {
    private val r0: Long
    private val r1: Long
    private val r2: Long
    private val r3: Long
    private val r4: Long

    private val s1: Long
    private val s2: Long
    private val s3: Long
    private val s4: Long

    private var h0: Long = 0
    private var h1: Long = 0
    private var h2: Long = 0
    private var h3: Long = 0
    private var h4: Long = 0

    private val pad0: Long
    private val pad1: Long
    private val pad2: Long
    private val pad3: Long

    private val buffer = ByteArray(16)
    private var bufPos = 0

    init {
        // Clamp r: r[3], r[7], r[11], r[15] &= 15; r[4], r[8], r[12] &= 252
        val t0 = readInt32LE(key, 0)
        val t1 = readInt32LE(key, 4)
        val t2 = readInt32LE(key, 8)
        val t3 = readInt32LE(key, 12)

        r0 = (t0 and 0x3FFFFFFL)
        r1 = ((t0 ushr 26) or (t1 shl 6)) and 0x3FFFF03L
        r2 = ((t1 ushr 20) or (t2 shl 12)) and 0x3FFC0FFL
        r3 = ((t2 ushr 14) or (t3 shl 18)) and 0x3F03FFFL
        r4 = (t3 ushr 8) and 0x00FFFFFL

        s1 = r1 * 5
        s2 = r2 * 5
        s3 = r3 * 5
        s4 = r4 * 5

        pad0 = readInt32LE(key, 16)
        pad1 = readInt32LE(key, 20)
        pad2 = readInt32LE(key, 24)
        pad3 = readInt32LE(key, 28)
    }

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
                processBlock(buffer, 0, 16, isFinal = false)
                bufPos = 0
            }
        }

        while (remaining >= 16) {
            processBlock(data, pos, 16, isFinal = false)
            pos += 16
            remaining -= 16
        }

        if (remaining > 0) {
            data.copyInto(buffer, bufPos, pos, pos + remaining)
            bufPos += remaining
        }
    }

    fun finish(out: ByteArray, outOffset: Int) {
        if (bufPos > 0) {
            processBlock(buffer, 0, bufPos, isFinal = true)
            bufPos = 0
        }

        // Carry propagation
        var c = h0 ushr 26; h0 = h0 and 0x3FFFFFFL; h1 += c
        c = h1 ushr 26; h1 = h1 and 0x3FFFFFFL; h2 += c
        c = h2 ushr 26; h2 = h2 and 0x3FFFFFFL; h3 += c
        c = h3 ushr 26; h3 = h3 and 0x3FFFFFFL; h4 += c
        c = h4 ushr 26; h4 = h4 and 0x3FFFFFFL; h0 += c * 5
        c = h0 ushr 26; h0 = h0 and 0x3FFFFFFL; h1 += c

        // Compute h - p to check if h >= p
        var g0 = h0 + 5
        c = g0 ushr 26; g0 = g0 and 0x3FFFFFFL
        var g1 = h1 + c
        c = g1 ushr 26; g1 = g1 and 0x3FFFFFFL
        var g2 = h2 + c
        c = g2 ushr 26; g2 = g2 and 0x3FFFFFFL
        var g3 = h3 + c
        c = g3 ushr 26; g3 = g3 and 0x3FFFFFFL
        var g4 = h4 + c - (1L shl 26)

        // Select h if g4 < 0, else g
        val mask = (g4 ushr 63) - 1
        val nmask = mask.inv()
        h0 = (h0 and mask) or (g0 and nmask)
        h1 = (h1 and mask) or (g1 and nmask)
        h2 = (h2 and mask) or (g2 and nmask)
        h3 = (h3 and mask) or (g3 and nmask)
        h4 = (h4 and mask) or (g4 and nmask)

        // Convert 5 limbs back to 4 32-bit words
        val f0 = (h0 or (h1 shl 26)) and 0xFFFFFFFFL
        val f1 = ((h1 ushr 6) or (h2 shl 20)) and 0xFFFFFFFFL
        val f2 = ((h2 ushr 12) or (h3 shl 14)) and 0xFFFFFFFFL
        val f3 = ((h3 ushr 18) or (h4 shl 8)) and 0xFFFFFFFFL

        // Add s (pad)
        var sum = f0 + pad0; write32LE(out, outOffset, sum)
        sum = f1 + pad1 + (sum ushr 32); write32LE(out, outOffset + 4, sum)
        sum = f2 + pad2 + (sum ushr 32); write32LE(out, outOffset + 8, sum)
        sum = f3 + pad3 + (sum ushr 32); write32LE(out, outOffset + 12, sum)
    }

    private fun processBlock(buf: ByteArray, offset: Int, len: Int, isFinal: Boolean) {
        val b0: Long
        val b1: Long
        val b2: Long
        val b3: Long

        if (!isFinal && len == 16) {
            b0 = readInt32LE(buf, offset)
            b1 = readInt32LE(buf, offset + 4)
            b2 = readInt32LE(buf, offset + 8)
            b3 = readInt32LE(buf, offset + 12)

            h0 += (b0 and 0x3FFFFFFL)
            h1 += ((b0 ushr 26) or (b1 shl 6)) and 0x3FFFFFFL
            h2 += ((b1 ushr 20) or (b2 shl 12)) and 0x3FFFFFFL
            h3 += ((b2 ushr 14) or (b3 shl 18)) and 0x3FFFFFFL
            h4 += (b3 ushr 8) or (1L shl 24) // 2^128 bit
        } else {
            val block = ByteArray(17)
            buf.copyInto(block, 0, offset, offset + len)
            block[len] = 1.toByte()

            b0 = readInt32LE(block, 0)
            b1 = readInt32LE(block, 4)
            b2 = readInt32LE(block, 8)
            b3 = readInt32LE(block, 12)
            val hibit = (block[16].toLong() and 0xFFL) shl 24

            h0 += (b0 and 0x3FFFFFFL)
            h1 += ((b0 ushr 26) or (b1 shl 6)) and 0x3FFFFFFL
            h2 += ((b1 ushr 20) or (b2 shl 12)) and 0x3FFFFFFL
            h3 += ((b2 ushr 14) or (b3 shl 18)) and 0x3FFFFFFL
            h4 += (b3 ushr 8) or hibit
        }

        // Multiply h by r
        val d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
        val d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
        val d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
        val d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
        val d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

        // Partial reduction
        var c = d0 ushr 26; h0 = d0 and 0x3FFFFFFL
        val t1 = d1 + c; c = t1 ushr 26; h1 = t1 and 0x3FFFFFFL
        val t2 = d2 + c; c = t2 ushr 26; h2 = t2 and 0x3FFFFFFL
        val t3 = d3 + c; c = t3 ushr 26; h3 = t3 and 0x3FFFFFFL
        val t4 = d4 + c; c = t4 ushr 26; h4 = t4 and 0x3FFFFFFL
        h0 += c * 5
        c = h0 ushr 26; h0 = h0 and 0x3FFFFFFL
        h1 += c
    }

    private fun readInt32LE(buf: ByteArray, offset: Int): Long =
        ((buf[offset].toLong() and 0xFFL)) or
                ((buf[offset + 1].toLong() and 0xFFL) shl 8) or
                ((buf[offset + 2].toLong() and 0xFFL) shl 16) or
                ((buf[offset + 3].toLong() and 0xFFL) shl 24)

    private fun write32LE(out: ByteArray, offset: Int, v: Long) {
        out[offset] = (v and 0xFFL).toByte()
        out[offset + 1] = ((v ushr 8) and 0xFFL).toByte()
        out[offset + 2] = ((v ushr 16) and 0xFFL).toByte()
        out[offset + 3] = ((v ushr 24) and 0xFFL).toByte()
    }
}
