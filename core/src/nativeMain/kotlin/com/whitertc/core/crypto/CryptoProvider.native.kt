package com.whitertc.core.crypto

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.convert
import kotlinx.cinterop.usePinned
import com.whitertc.core.buffer.BufferView
import platform.posix.O_RDONLY
import platform.posix.close
import platform.posix.open
import platform.posix.read

actual object CryptoProvider {

    actual fun hmacSha1(key: ByteArray, data: ByteArray): ByteArray =
        pureHmacSha1(key, data)

    actual fun hmacSha1(key: ByteArray, buffer: BufferView, offset: Int, length: Int): ByteArray =
        pureHmacSha1(key, buffer, offset, length)

    actual fun crc32(data: ByteArray, offset: Int, length: Int): Long =
        pureCrc32(data, offset, length)

    actual fun crc32(buffer: BufferView, offset: Int, length: Int): Long =
        pureCrc32(buffer, offset, length)

    actual fun md5(data: ByteArray): ByteArray =
        pureMd5(data)

    @OptIn(ExperimentalForeignApi::class)
    actual fun secureRandomBytes(array: ByteArray) {
        val fd = open("/dev/urandom", O_RDONLY)
        if (fd >= 0) {
            try {
                array.usePinned { pinned ->
                    var readTotal = 0
                    while (readTotal < array.size) {
                        val n = read(fd, pinned.addressOf(readTotal), (array.size - readTotal).convert())
                        if (n <= 0) break
                        readTotal += n.toInt()
                    }
                }
                return
            } finally {
                close(fd)
            }
        }
        kotlin.random.Random.nextBytes(array)
    }

    actual fun createAeadCipher(key: ByteArray): AeadCipher = AeadCipher(key)

    actual fun chacha20Poly1305Encrypt(
        key: ByteArray,
        nonce: ByteArray,
        buffer: BufferView,
        payloadOffset: Int,
        payloadLen: Int,
        aadOffset: Int,
        aadLen: Int
    ): Int = ChaCha20Poly1305.encryptInPlace(
        key = key,
        nonce = nonce,
        buffer = buffer,
        payloadOffset = payloadOffset,
        payloadLen = payloadLen,
        aadOffset = aadOffset,
        aadLen = aadLen
    )

    actual fun chacha20Poly1305Decrypt(
        key: ByteArray,
        nonce: ByteArray,
        buffer: BufferView,
        frameOffset: Int,
        frameLen: Int,
        aadOffset: Int,
        aadLen: Int
    ): Int = ChaCha20Poly1305.decryptInPlace(
        key = key,
        nonce = nonce,
        buffer = buffer,
        frameOffset = frameOffset,
        frameLen = frameLen,
        aadOffset = aadOffset,
        aadLen = aadLen
    )

    actual fun chacha20Poly1305Encrypt(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray?
    ): ByteArray = ChaCha20Poly1305.encrypt(
        key = key,
        nonce = nonce,
        plaintext = plaintext,
        aad = aad
    )

    actual fun chacha20Poly1305Decrypt(
        key: ByteArray,
        nonce: ByteArray,
        ciphertextAndTag: ByteArray,
        offset: Int,
        length: Int,
        aad: ByteArray?
    ): ByteArray = ChaCha20Poly1305.decrypt(
        key = key,
        nonce = nonce,
        ciphertextAndTag = ciphertextAndTag,
        offset = offset,
        length = length,
        aad = aad
    )

    actual fun aes128GcmEncrypt(
        key: ByteArray,
        iv: ByteArray,
        plaintext: ByteArray,
        offset: Int,
        length: Int,
        aad: ByteArray?
    ): ByteArray = Aes128Gcm.encrypt(
        key = key,
        iv = iv,
        plaintext = plaintext,
        offset = offset,
        length = length,
        aad = aad
    )

    actual fun aes128GcmDecrypt(
        key: ByteArray,
        iv: ByteArray,
        ciphertextAndTag: ByteArray,
        offset: Int,
        length: Int,
        aad: ByteArray?
    ): ByteArray = Aes128Gcm.decrypt(
        key = key,
        iv = iv,
        ciphertextAndTag = ciphertextAndTag,
        offset = offset,
        length = length,
        aad = aad
    )

    actual fun generateEcdsaP256KeyPair(): EcdsaP256KeyPair =
        Secp256r1.generateKeyPair { secureRandomBytes(it) }

    actual fun signSha256Ecdsa(privateKey: ByteArray, data: ByteArray): ByteArray =
        Secp256r1.sign(privateKey, data) { secureRandomBytes(it) }

    actual fun computeEcdhSharedSecret(privateKey: ByteArray, peerPublicPoint65: ByteArray): ByteArray =
        Secp256r1.computeSharedSecret(privateKey, peerPublicPoint65)

    actual fun sha256(data: ByteArray, offset: Int, length: Int): ByteArray =
        pureSha256(data, offset, length)

    actual fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray =
        pureHmacSha256(key, data)
}

actual class AeadCipher(val key: ByteArray) {

    actual fun encrypt(
        nonce: ByteArray,
        buffer: BufferView,
        payloadOffset: Int,
        payloadLen: Int,
        aadOffset: Int,
        aadLen: Int
    ): Int = ChaCha20Poly1305.encryptInPlace(
        key = key,
        nonce = nonce,
        buffer = buffer,
        payloadOffset = payloadOffset,
        payloadLen = payloadLen,
        aadOffset = aadOffset,
        aadLen = aadLen
    )

    actual fun decrypt(
        nonce: ByteArray,
        buffer: BufferView,
        frameOffset: Int,
        frameLen: Int,
        aadOffset: Int,
        aadLen: Int
    ): Int = ChaCha20Poly1305.decryptInPlace(
        key = key,
        nonce = nonce,
        buffer = buffer,
        frameOffset = frameOffset,
        frameLen = frameLen,
        aadOffset = aadOffset,
        aadLen = aadLen
    )
}
