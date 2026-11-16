package com.whitertc.core.crypto

import com.whitertc.core.buffer.BufferView

/**
 * Multiplatform Cryptographic and Hashing Provider.
 * Allows pure KMP protocols (STUN, TURN, RTCP) to perform zero-allocation
 * hashing, message authentication and CRC checks across JVM, Android and Native targets.
 */
expect object CryptoProvider {
    /**
     * Calculates HMAC-SHA1 over [data] using [key] (RFC 2104 / RFC 5389).
     */
    fun hmacSha1(key: ByteArray, data: ByteArray): ByteArray

    /**
     * Calculates HMAC-SHA1 over a region of [buffer] from [offset] for [length] bytes.
     */
    fun hmacSha1(key: ByteArray, buffer: BufferView, offset: Int, length: Int): ByteArray

    /**
     * Calculates CRC32 over [data] from [offset] for [length] bytes.
     * Returns unsigned 32-bit CRC as Long (0..0xFFFFFFFFL).
     */
    fun crc32(data: ByteArray, offset: Int = 0, length: Int = data.size): Long

    /**
     * Calculates CRC32 over a region of [buffer] from [offset] for [length] bytes.
     */
    fun crc32(buffer: BufferView, offset: Int, length: Int): Long

    /**
     * Calculates MD5 hash of [data].
     */
    fun md5(data: ByteArray): ByteArray

    /**
     * Fills [array] with cryptographically secure pseudo-random bytes.
     */
    fun secureRandomBytes(array: ByteArray)

    /**
     * Creates an [AeadCipher] instance bound to [key] for stateful or multi-packet ChaCha20-Poly1305 operations.
     */
    fun createAeadCipher(key: ByteArray): AeadCipher

    /**
     * Encrypts plaintext in-place within [buffer] using ChaCha20-Poly1305 AEAD.
     */
    fun chacha20Poly1305Encrypt(
        key: ByteArray,
        nonce: ByteArray,
        buffer: BufferView,
        payloadOffset: Int,
        payloadLen: Int,
        aadOffset: Int = -1,
        aadLen: Int = 0
    ): Int

    /**
     * Authenticates and decrypts ciphertext in-place within [buffer] using ChaCha20-Poly1305 AEAD.
     */
    fun chacha20Poly1305Decrypt(
        key: ByteArray,
        nonce: ByteArray,
        buffer: BufferView,
        frameOffset: Int,
        frameLen: Int,
        aadOffset: Int = -1,
        aadLen: Int = 0
    ): Int

    /**
     * Encrypts [plaintext] using ChaCha20-Poly1305 AEAD.
     */
    fun chacha20Poly1305Encrypt(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray? = null
    ): ByteArray

    /**
     * Authenticates and decrypts [ciphertextAndTag] using ChaCha20-Poly1305 AEAD.
     */
    fun chacha20Poly1305Decrypt(
        key: ByteArray,
        nonce: ByteArray,
        ciphertextAndTag: ByteArray,
        offset: Int = 0,
        length: Int = ciphertextAndTag.size,
        aad: ByteArray? = null
    ): ByteArray

    /**
     * Encrypts [plaintext] using AES-128-GCM per RFC 7714 Section 9.2.
     * Returns ciphertext followed by 16-byte authentication tag.
     */
    fun aes128GcmEncrypt(
        key: ByteArray,
        iv: ByteArray,
        plaintext: ByteArray,
        offset: Int = 0,
        length: Int = plaintext.size,
        aad: ByteArray? = null
    ): ByteArray

    /**
     * Authenticates and decrypts [ciphertextAndTag] using AES-128-GCM per RFC 7714 Section 9.2.
     * Throws exception if authentication fails.
     */
    fun aes128GcmDecrypt(
        key: ByteArray,
        iv: ByteArray,
        ciphertextAndTag: ByteArray,
        offset: Int = 0,
        length: Int = ciphertextAndTag.size,
        aad: ByteArray? = null
    ): ByteArray

    /**
     * Generates an ephemeral ECDSA P-256 key pair.
     */
    fun generateEcdsaP256KeyPair(): EcdsaP256KeyPair

    /**
     * Signs [data] using ECDSA with SHA-256 (OID 1.2.840.10045.4.3.2) using [privateKey].
     * Returns ASN.1 DER encoded ECDSA signature.
     */
    fun signSha256Ecdsa(privateKey: ByteArray, data: ByteArray): ByteArray

    /**
     * Computes the 32-byte ECDH shared secret (affine X-coordinate) using NIST P-256 (secp256r1)
     * from local [privateKey] and peer's 65-byte uncompressed public EC point [peerPublicPoint65].
     */
    fun computeEcdhSharedSecret(privateKey: ByteArray, peerPublicPoint65: ByteArray): ByteArray

    /**
     * Calculates SHA-256 hash of [data].
     */
    fun sha256(data: ByteArray, offset: Int = 0, length: Int = data.size): ByteArray

    /**
     * Calculates HMAC-SHA256 over [data] using [key] (RFC 2104 / RFC 5246).
     */
    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray
}

/**
 * Ephemeral ECDSA P-256 (secp256r1) keypair for DTLS handshake and X.509v3 self-signed certificates.
 */
data class EcdsaP256KeyPair(
    val privateKey: ByteArray,
    val publicPoint65: ByteArray,
    val spkiDer: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EcdsaP256KeyPair) return false
        return privateKey.contentEquals(other.privateKey) &&
                publicPoint65.contentEquals(other.publicPoint65) &&
                spkiDer.contentEquals(other.spkiDer)
    }

    override fun hashCode(): Int {
        var result = privateKey.contentHashCode()
        result = 31 * result + publicPoint65.contentHashCode()
        result = 31 * result + spkiDer.contentHashCode()
        return result
    }
}


/**
 * Stateful AEAD Cipher instance bound to a specific session key.
 * Maintains isolated per-thread cipher contexts to eliminate key/nonce reuse collisions.
 */
expect class AeadCipher {
    fun encrypt(
        nonce: ByteArray,
        buffer: BufferView,
        payloadOffset: Int,
        payloadLen: Int,
        aadOffset: Int = -1,
        aadLen: Int = 0
    ): Int

    fun decrypt(
        nonce: ByteArray,
        buffer: BufferView,
        frameOffset: Int,
        frameLen: Int,
        aadOffset: Int = -1,
        aadLen: Int = 0
    ): Int
}

/**
 * Constant-time comparison of two byte arrays to eliminate timing attack side-channels.
 */
fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
    if (a.size != b.size) return false
    var result = 0
    for (i in a.indices) {
        result = result or (a[i].toInt() xor b[i].toInt())
    }
    return result == 0
}
