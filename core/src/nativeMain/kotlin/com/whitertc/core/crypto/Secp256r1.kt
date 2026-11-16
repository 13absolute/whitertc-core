package com.whitertc.core.crypto

// ==========================================
// NIST P-256 (secp256r1) Elliptic Curve & ECDSA
// ==========================================

internal object Secp256r1 {

    // Prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1
    // Little-endian 32-bit words
    val P = intArrayOf(
        0xFFFFFFFF.toInt(), 0xFFFFFFFF.toInt(), 0xFFFFFFFF.toInt(), 0x00000000,
        0x00000000, 0x00000000, 0x00000001, 0xFFFFFFFF.toInt()
    )

    // Order n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    val N = intArrayOf(
        0xFC632551.toInt(), 0xF3B9CAC2.toInt(), 0xA7179E84.toInt(), 0xBCE6FAAD.toInt(),
        0xFFFFFFFF.toInt(), 0xFFFFFFFF.toInt(), 0x00000000, 0xFFFFFFFF.toInt()
    )

    // Half of n for canonical low-s check
    private val HALF_N = intArrayOf(
        0x7E3192A8, 0x79DCE561, 0xD38BCF42.toInt(), 0xDE737D56.toInt(),
        0xFFFFFFFF.toInt(), 0xFFFFFFFF.toInt(), 0x80000000.toInt(), 0x7FFFFFFF
    )

    // Curve b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    private val B = intArrayOf(
        0x27D2604B, 0x3BCE3C3E, 0xCC53B0F6.toInt(), 0x651D06B0,
        0x769886BC, 0xB3EBBD55.toInt(), 0xAA3A93E7.toInt(), 0x5AC635D8
    )

    // Base point G(x, y)
    val G_X = intArrayOf(
        0xD898C296.toInt(), 0xF4A13945.toInt(), 0x2DEB33A0, 0x77037D81,
        0x63A440F2, 0xF8BCE6E5.toInt(), 0xE12C4247.toInt(), 0x6B17D1F2
    )
    val G_Y = intArrayOf(
        0x37BF51F5, 0xCBB64068.toInt(), 0x6B315ECE, 0x2BCE3357,
        0x7C0F9E16, 0x8EE7EB4A.toInt(), 0xFE1A7F9B.toInt(), 0x4FE342E2
    )

    // ASN.1 DER SubjectPublicKeyInfo prefix for secp256r1 (26 bytes)
    val SPKI_PREFIX = byteArrayOf(
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(),
        0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(),
        0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00
    )

    fun generateKeyPair(randomBytes: (ByteArray) -> Unit): EcdsaP256KeyPair {
        val dBytes = ByteArray(32)
        val d = IntArray(8)
        while (true) {
            randomBytes(dBytes)
            bytesToWordsLE(dBytes, d)
            if (cmp256(d, N) < 0 && !isZero(d)) break
        }

        val q = scalarMultiply(d, G_X, G_Y)
        val qxBytes = ByteArray(32)
        val qyBytes = ByteArray(32)
        wordsToBytesBE(q.first, qxBytes)
        wordsToBytesBE(q.second, qyBytes)

        val publicPoint65 = ByteArray(65)
        publicPoint65[0] = 0x04 // Uncompressed point
        qxBytes.copyInto(publicPoint65, 1)
        qyBytes.copyInto(publicPoint65, 33)

        val spkiDer = ByteArray(SPKI_PREFIX.size + 65)
        SPKI_PREFIX.copyInto(spkiDer, 0)
        publicPoint65.copyInto(spkiDer, SPKI_PREFIX.size)

        return EcdsaP256KeyPair(
            privateKey = dBytes,
            publicPoint65 = publicPoint65,
            spkiDer = spkiDer
        )
    }

    fun computeSharedSecret(privateKey: ByteArray, peerPublicPoint65: ByteArray): ByteArray {
        require(peerPublicPoint65.size == 65 && peerPublicPoint65[0] == 0x04.toByte()) {
            "Invalid peer EC public point: must be 65 bytes uncompressed"
        }
        val d = IntArray(8)
        bytesToWordsLE(privateKey, d)

        val peerX = IntArray(8)
        val peerY = IntArray(8)
        val xBytes = peerPublicPoint65.copyOfRange(1, 33)
        val yBytes = peerPublicPoint65.copyOfRange(33, 65)
        bytesToWordsBE(xBytes, peerX)
        bytesToWordsBE(yBytes, peerY)

        val sharedPoint = scalarMultiply(d, peerX, peerY)
        val outX = ByteArray(32)
        wordsToBytesBE(sharedPoint.first, outX)
        return outX
    }

    fun sign(privateKey: ByteArray, data: ByteArray, randomBytes: (ByteArray) -> Unit): ByteArray {
        val d = IntArray(8)
        bytesToWordsLE(privateKey, d)

        val hash = pureSha256(data)
        val e = IntArray(8)
        bytesToWordsBE(hash, e)
        modReduceWords(e, N, e)

        val k = IntArray(8)
        val kBytes = ByteArray(32)
        val r = IntArray(8)
        val s = IntArray(8)

        while (true) {
            randomBytes(kBytes)
            bytesToWordsLE(kBytes, k)
            if (cmp256(k, N) >= 0 || isZero(k)) continue

            val pt = scalarMultiply(k, G_X, G_Y)
            modReduceWords(pt.first, N, r)
            if (isZero(r)) continue

            // kInv = k^(N-2) mod N
            val kInv = modInverse(k, N)

            // s = kInv * (e + r * d) mod N
            val rd = IntArray(8)
            modMul(r, d, N, rd)
            val erd = IntArray(8)
            modAdd(e, rd, N, erd)
            modMul(kInv, erd, N, s)
            if (isZero(s)) continue

            // Canonical low-s: if s > N/2 then s = N - s
            if (cmp256(s, HALF_N) > 0) {
                sub256(N, s, s)
            }
            break
        }

        val rBytes = ByteArray(32)
        val sBytes = ByteArray(32)
        wordsToBytesBE(r, rBytes)
        wordsToBytesBE(s, sBytes)

        return encodeDerSignature(rBytes, sBytes)
    }

    private fun encodeDerSignature(r: ByteArray, s: ByteArray): ByteArray {
        val rDer = derInteger(r)
        val sDer = derInteger(s)
        val totalLen = rDer.size + sDer.size
        val out = ByteArray(2 + totalLen)
        out[0] = 0x30
        out[1] = totalLen.toByte()
        rDer.copyInto(out, 2)
        sDer.copyInto(out, 2 + rDer.size)
        return out
    }

    private fun derInteger(bytes: ByteArray): ByteArray {
        var start = 0
        while (start < bytes.size - 1 && bytes[start] == 0.toByte()) {
            start++
        }
        val needsZero = (bytes[start].toInt() and 0x80) != 0
        val len = (bytes.size - start) + if (needsZero) 1 else 0
        val out = ByteArray(2 + len)
        out[0] = 0x02
        out[1] = len.toByte()
        if (needsZero) {
            out[2] = 0x00
            bytes.copyInto(out, 3, start, bytes.size)
        } else {
            bytes.copyInto(out, 2, start, bytes.size)
        }
        return out
    }

    // ==========================================
    // Jacobian Elliptic Curve Operations
    // ==========================================

    private fun scalarMultiply(k: IntArray, gx: IntArray, gy: IntArray): Pair<IntArray, IntArray> {
        var rx = IntArray(8)
        var ry = IntArray(8)
        var rz = IntArray(8) // Z = 0 represents point at infinity

        for (bit in 255 downTo 0) {
            // R = 2 * R
            if (!isZero(rz)) {
                val d = doubleJacobian(rx, ry, rz)
                rx = d[0]; ry = d[1]; rz = d[2]
            }
            val bitVal = (k[bit ushr 5] ushr (bit and 31)) and 1
            if (bitVal == 1) {
                if (isZero(rz)) {
                    gx.copyInto(rx)
                    gy.copyInto(ry)
                    rz[0] = 1
                } else {
                    val a = addJacobian(rx, ry, rz, gx, gy)
                    rx = a[0]; ry = a[1]; rz = a[2]
                }
            }
        }

        // Convert Jacobian (X, Y, Z) to Affine (x = X / Z^2, y = Y / Z^3)
        val zInv = modInverse(rz, P)
        val zInv2 = IntArray(8)
        val zInv3 = IntArray(8)
        modMul(zInv, zInv, P, zInv2)
        modMul(zInv2, zInv, P, zInv3)

        val affineX = IntArray(8)
        val affineY = IntArray(8)
        modMul(rx, zInv2, P, affineX)
        modMul(ry, zInv3, P, affineY)
        return affineX to affineY
    }

    // Point doubling on y^2 = x^3 - 3x + b
    private fun doubleJacobian(x1: IntArray, y1: IntArray, z1: IntArray): Array<IntArray> {
        if (isZero(y1) || isZero(z1)) {
            return arrayOf(IntArray(8), IntArray(8), IntArray(8))
        }

        val a = IntArray(8) // X1^2
        val b = IntArray(8) // Y1^2
        val c = IntArray(8) // B^2
        val d = IntArray(8)
        val e = IntArray(8)
        val x3 = IntArray(8)
        val y3 = IntArray(8)
        val z3 = IntArray(8)

        modMul(x1, x1, P, a)
        modMul(y1, y1, P, b)
        modMul(b, b, P, c)

        // D = 2 * ((X1 + B)^2 - A - C)
        val xPlusB = IntArray(8)
        modAdd(x1, b, P, xPlusB)
        modMul(xPlusB, xPlusB, P, d)
        modSub(d, a, P, d)
        modSub(d, c, P, d)
        modAdd(d, d, P, d)

        // E = 3 * A + a * Z1^4 = 3 * (X1 - Z1^2) * (X1 + Z1^2) (since a = -3)
        val z1Sq = IntArray(8)
        modMul(z1, z1, P, z1Sq)
        val term1 = IntArray(8)
        val term2 = IntArray(8)
        modSub(x1, z1Sq, P, term1)
        modAdd(x1, z1Sq, P, term2)
        modMul(term1, term2, P, e)
        val e3 = IntArray(8)
        modAdd(e, e, P, e3)
        modAdd(e3, e, P, e)

        // X3 = E^2 - 2D
        modMul(e, e, P, x3)
        modSub(x3, d, P, x3)
        modSub(x3, d, P, x3)

        // Y3 = E * (D - X3) - 8C
        val dMinusX3 = IntArray(8)
        modSub(d, x3, P, dMinusX3)
        modMul(e, dMinusX3, P, y3)
        var c8 = IntArray(8)
        modAdd(c, c, P, c8)
        modAdd(c8, c8, P, c8)
        modAdd(c8, c8, P, c8)
        modSub(y3, c8, P, y3)

        // Z3 = 2 * Y1 * Z1
        modMul(y1, z1, P, z3)
        modAdd(z3, z3, P, z3)

        return arrayOf(x3, y3, z3)
    }

    // Mixed addition: (X1, Y1, Z1) + (x2, y2, 1)
    private fun addJacobian(x1: IntArray, y1: IntArray, z1: IntArray, x2: IntArray, y2: IntArray): Array<IntArray> {
        val z1Sq = IntArray(8)
        val z1Cube = IntArray(8)
        modMul(z1, z1, P, z1Sq)
        modMul(z1Sq, z1, P, z1Cube)

        val u2 = IntArray(8)
        val s2 = IntArray(8)
        modMul(x2, z1Sq, P, u2)
        modMul(y2, z1Cube, P, s2)

        val h = IntArray(8)
        val r = IntArray(8)
        modSub(u2, x1, P, h)
        modSub(s2, y1, P, r)

        if (isZero(h)) {
            return if (isZero(r)) {
                val zOne = IntArray(8).apply { this[0] = 1 }
                doubleJacobian(x2, y2, zOne)
            } else {
                arrayOf(IntArray(8), IntArray(8), IntArray(8))
            }
        }

        val hSq = IntArray(8)
        val hCube = IntArray(8)
        val v = IntArray(8)
        modMul(h, h, P, hSq)
        modMul(hSq, h, P, hCube)
        modMul(x1, hSq, P, v)

        val x3 = IntArray(8)
        val y3 = IntArray(8)
        val z3 = IntArray(8)

        // X3 = R^2 - H^3 - 2V
        modMul(r, r, P, x3)
        modSub(x3, hCube, P, x3)
        modSub(x3, v, P, x3)
        modSub(x3, v, P, x3)

        // Y3 = R * (V - X3) - Y1 * H^3
        val vMinusX3 = IntArray(8)
        modSub(v, x3, P, vMinusX3)
        modMul(r, vMinusX3, P, y3)
        val y1HCube = IntArray(8)
        modMul(y1, hCube, P, y1HCube)
        modSub(y3, y1HCube, P, y3)

        // Z3 = Z1 * H
        modMul(z1, h, P, z3)

        return arrayOf(x3, y3, z3)
    }

    // ==========================================
    // Modular Arithmetic Core (256-bit Words)
    // ==========================================

    private fun modAdd(a: IntArray, b: IntArray, m: IntArray, out: IntArray) {
        val temp = IntArray(8)
        val carry = add256(a, b, temp)
        if (carry != 0 || cmp256(temp, m) >= 0) {
            sub256(temp, m, out)
        } else {
            temp.copyInto(out)
        }
    }

    private fun modSub(a: IntArray, b: IntArray, m: IntArray, out: IntArray) {
        val temp = IntArray(8)
        val borrow = sub256(a, b, temp)
        if (borrow != 0) {
            add256(temp, m, out)
        } else {
            temp.copyInto(out)
        }
    }

    private fun modMul(a: IntArray, b: IntArray, m: IntArray, out: IntArray) {
        val prod = IntArray(16)
        mul256(a, b, prod)
        modReduce512(prod, m, out)
    }

    // Modular inverse via Fermat's Little Theorem: a^(m - 2) mod m
    private fun modInverse(a: IntArray, m: IntArray): IntArray {
        val exp = IntArray(8)
        m.copyInto(exp)
        // exp = m - 2
        var borrow = 2L
        for (i in 0 until 8) {
            val v = (exp[i].toLong() and 0xFFFFFFFFL) - borrow
            exp[i] = v.toInt()
            borrow = if (v < 0) 1L else 0L
        }

        val res = IntArray(8).apply { this[0] = 1 }
        val base = IntArray(8)
        a.copyInto(base)

        for (bit in 0 until 256) {
            val bitVal = (exp[bit ushr 5] ushr (bit and 31)) and 1
            if (bitVal == 1) {
                modMul(res, base, m, res)
            }
            modMul(base, base, m, base)
        }
        return res
    }

    private fun add256(a: IntArray, b: IntArray, out: IntArray): Int {
        var c = 0L
        for (i in 0 until 8) {
            val sum = (a[i].toLong() and 0xFFFFFFFFL) + (b[i].toLong() and 0xFFFFFFFFL) + c
            out[i] = sum.toInt()
            c = sum ushr 32
        }
        return c.toInt()
    }

    private fun sub256(a: IntArray, b: IntArray, out: IntArray): Int {
        var borrow = 0L
        for (i in 0 until 8) {
            val diff = (a[i].toLong() and 0xFFFFFFFFL) - (b[i].toLong() and 0xFFFFFFFFL) - borrow
            out[i] = diff.toInt()
            borrow = if (diff < 0) 1L else 0L
        }
        return borrow.toInt()
    }

    private fun mul256(a: IntArray, b: IntArray, prod: IntArray) {
        prod.fill(0)
        for (i in 0 until 8) {
            var carry = 0L
            val ai = a[i].toLong() and 0xFFFFFFFFL
            for (j in 0 until 8) {
                val bj = b[j].toLong() and 0xFFFFFFFFL
                val cur = (prod[i + j].toLong() and 0xFFFFFFFFL) + (ai * bj) + carry
                prod[i + j] = cur.toInt()
                carry = cur ushr 32
            }
            prod[i + 8] = carry.toInt()
        }
    }

    // Reduces 512-bit product modulo 256-bit m using bit-by-bit division
    private fun modReduce512(prod: IntArray, m: IntArray, out: IntArray) {
        out.fill(0)
        for (bit in 511 downTo 0) {
            // Shift out left by 1
            var carry = (prod[bit ushr 5] ushr (bit and 31)) and 1
            for (i in 0 until 8) {
                val nextCarry = (out[i] ushr 31) and 1
                out[i] = (out[i] shl 1) or carry
                carry = nextCarry
            }
            if (carry != 0 || cmp256(out, m) >= 0) {
                sub256(out, m, out)
            }
        }
    }

    private fun modReduceWords(w: IntArray, m: IntArray, out: IntArray) {
        if (cmp256(w, m) >= 0) {
            sub256(w, m, out)
        } else {
            w.copyInto(out)
        }
    }

    private fun cmp256(a: IntArray, b: IntArray): Int {
        for (i in 7 downTo 0) {
            val ai = a[i].toLong() and 0xFFFFFFFFL
            val bi = b[i].toLong() and 0xFFFFFFFFL
            if (ai != bi) return if (ai > bi) 1 else -1
        }
        return 0
    }

    private fun isZero(a: IntArray): Boolean {
        for (i in 0 until 8) {
            if (a[i] != 0) return false
        }
        return true
    }

    private fun bytesToWordsLE(b: ByteArray, w: IntArray) {
        for (i in 0 until 8) {
            val off = i * 4
            w[i] = (b[off].toInt() and 0xFF) or
                    ((b[off + 1].toInt() and 0xFF) shl 8) or
                    ((b[off + 2].toInt() and 0xFF) shl 16) or
                    ((b[off + 3].toInt() and 0xFF) shl 24)
        }
    }

    private fun bytesToWordsBE(b: ByteArray, w: IntArray) {
        for (i in 0 until 8) {
            val off = (7 - i) * 4
            w[i] = (b[off + 3].toInt() and 0xFF) or
                    ((b[off + 2].toInt() and 0xFF) shl 8) or
                    ((b[off + 1].toInt() and 0xFF) shl 16) or
                    ((b[off].toInt() and 0xFF) shl 24)
        }
    }

    private fun wordsToBytesBE(w: IntArray, b: ByteArray) {
        for (i in 0 until 8) {
            val v = w[7 - i]
            val off = i * 4
            b[off] = ((v ushr 24) and 0xFF).toByte()
            b[off + 1] = ((v ushr 16) and 0xFF).toByte()
            b[off + 2] = ((v ushr 8) and 0xFF).toByte()
            b[off + 3] = (v and 0xFF).toByte()
        }
    }
}
