package com.whitertc.core.crypto

/**
 * Pure Kotlin Multiplatform implementation of HMAC-based Extract-and-Expand
 * Key Derivation Function (HKDF) according to RFC 5869 using SHA-256.
 */
object Hkdf {

    private const val HASH_LEN = 32 // SHA-256 output length in bytes

    /**
     * HKDF-Extract(salt, IKM) -> PRK
     *
     * @param ikm Input Keying Material
     * @param salt Optional salt value (a non-secret random value);
     *             if not provided or empty, it is set to a string of [HASH_LEN] zeros (RFC 5869 §2.2).
     * @return Pseudorandom key (PRK) of length [HASH_LEN] (32 bytes for SHA-256).
     */
    fun extract(ikm: ByteArray, salt: ByteArray? = null): ByteArray {
        val actualSalt = if (salt == null || salt.isEmpty()) {
            ByteArray(HASH_LEN)
        } else {
            salt
        }
        return CryptoProvider.hmacSha256(key = actualSalt, data = ikm)
    }

    /**
     * HKDF-Expand(PRK, info, L) -> OKM
     *
     * @param prk Pseudorandom key of at least [HASH_LEN] bytes (usually the output of [extract]).
     * @param info Optional context and application specific information (can be empty).
     * @param length Length of output keying material in octets (<= 255 * [HASH_LEN]).
     * @return Output Keying Material (OKM) of [length] bytes.
     */
    fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..(255 * HASH_LEN)) {
            "HKDF-Expand requested length $length out of valid range 1..${255 * HASH_LEN}"
        }

        val n = (length + HASH_LEN - 1) / HASH_LEN
        val okm = ByteArray(length)
        var t = ByteArray(0)
        var bytesWritten = 0

        for (i in 1..n) {
            val stepInput = ByteArray(t.size + info.size + 1)
            t.copyInto(stepInput, destinationOffset = 0)
            info.copyInto(stepInput, destinationOffset = t.size)
            stepInput[stepInput.size - 1] = i.toByte()

            t = CryptoProvider.hmacSha256(key = prk, data = stepInput)
            val toCopy = minOf(HASH_LEN, length - bytesWritten)
            t.copyInto(okm, destinationOffset = bytesWritten, startIndex = 0, endIndex = toCopy)
            bytesWritten += toCopy
        }

        return okm
    }

    /**
     * Convenience method executing HKDF-Extract followed by HKDF-Expand (RFC 5869 §2.3).
     */
    fun extractAndExpand(
        ikm: ByteArray,
        info: ByteArray,
        length: Int,
        salt: ByteArray? = null
    ): ByteArray {
        val prk = extract(ikm = ikm, salt = salt)
        return expand(prk = prk, info = info, length = length)
    }
}
