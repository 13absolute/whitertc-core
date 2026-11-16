package com.whitertc.core.crypto

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.zip.CRC32
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import com.whitertc.core.buffer.BufferView

actual object CryptoProvider {
    private val secureRandom = SecureRandom()
    private val threadLocalCipher = ThreadLocal.withInitial {
        Cipher.getInstance("ChaCha20-Poly1305")
    }

    actual fun hmacSha1(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        return mac.doFinal(data)
    }

    actual fun hmacSha1(key: ByteArray, buffer: BufferView, offset: Int, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        val slice = buffer.nioBuffer.duplicate()
        slice.position(offset)
        slice.limit(offset + length)
        mac.update(slice)
        return mac.doFinal()
    }

    actual fun crc32(data: ByteArray, offset: Int, length: Int): Long {
        val crc = CRC32()
        crc.update(data, offset, length)
        return crc.value
    }

    actual fun crc32(buffer: BufferView, offset: Int, length: Int): Long {
        val crc = CRC32()
        val slice = buffer.nioBuffer.duplicate()
        slice.position(offset)
        slice.limit(offset + length)
        crc.update(slice)
        return crc.value
    }

    actual fun md5(data: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("MD5")
        return md.digest(data)
    }

    actual fun secureRandomBytes(array: ByteArray) {
        secureRandom.nextBytes(array)
    }

    actual fun chacha20Poly1305Encrypt(
        key: ByteArray,
        nonce: ByteArray,
        buffer: BufferView,
        payloadOffset: Int,
        payloadLen: Int,
        aadOffset: Int,
        aadLen: Int
    ): Int {
        val cipher = threadLocalCipher.get()!!
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        val nio = buffer.nioBuffer
        if (aadOffset >= 0 && aadLen > 0) {
            val aadSlice = nio.duplicate().apply {
                position(aadOffset)
                limit(aadOffset + aadLen)
            }
            cipher.updateAAD(aadSlice)
        }
        val inSlice = nio.duplicate().apply {
            position(payloadOffset)
            limit(payloadOffset + payloadLen)
        }
        val outSlice = nio.duplicate().apply {
            position(payloadOffset)
            limit(payloadOffset + payloadLen + 16)
        }
        return cipher.doFinal(inSlice, outSlice)
    }

    actual fun chacha20Poly1305Decrypt(
        key: ByteArray,
        nonce: ByteArray,
        buffer: BufferView,
        frameOffset: Int,
        frameLen: Int,
        aadOffset: Int,
        aadLen: Int
    ): Int {
        val cipher = threadLocalCipher.get()!!
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        val nio = buffer.nioBuffer
        if (aadOffset >= 0 && aadLen > 0) {
            val aadSlice = nio.duplicate().apply {
                position(aadOffset)
                limit(aadOffset + aadLen)
            }
            cipher.updateAAD(aadSlice)
        }
        val inSlice = nio.duplicate().apply {
            position(frameOffset)
            limit(frameOffset + frameLen)
        }
        val outSlice = nio.duplicate().apply {
            position(frameOffset)
            limit(frameOffset + frameLen - 16)
        }
        return cipher.doFinal(inSlice, outSlice)
    }

    actual fun chacha20Poly1305Encrypt(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray?
    ): ByteArray {
        val cipher = threadLocalCipher.get()!!
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(plaintext)
    }

    actual fun chacha20Poly1305Decrypt(
        key: ByteArray,
        nonce: ByteArray,
        ciphertextAndTag: ByteArray,
        offset: Int,
        length: Int,
        aad: ByteArray?
    ): ByteArray {
        val cipher = threadLocalCipher.get()!!
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(ciphertextAndTag, offset, length)
    }

    actual fun aes128GcmEncrypt(
        key: ByteArray,
        iv: ByteArray,
        plaintext: ByteArray,
        offset: Int,
        length: Int,
        aad: ByteArray?
    ): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(plaintext, offset, length)
    }

    actual fun aes128GcmDecrypt(
        key: ByteArray,
        iv: ByteArray,
        ciphertextAndTag: ByteArray,
        offset: Int,
        length: Int,
        aad: ByteArray?
    ): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(ciphertextAndTag, offset, length)
    }

    actual fun generateEcdsaP256KeyPair(): EcdsaP256KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()
        val privBytes = kp.private.encoded
        val spki = kp.public.encoded
        val pubEc = kp.public as ECPublicKey
        val point65 = encodeUncompressedP256Point(pubEc)
        return EcdsaP256KeyPair(
            privateKey = privBytes,
            publicPoint65 = point65,
            spkiDer = spki
        )
    }

    actual fun signSha256Ecdsa(privateKey: ByteArray, data: ByteArray): ByteArray {
        val kf = KeyFactory.getInstance("EC")
        val priv = kf.generatePrivate(PKCS8EncodedKeySpec(privateKey))
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(priv, secureRandom)
        sig.update(data)
        return sig.sign()
    }

    private val ecParamSpec: ECParameterSpec by lazy {
        val params = AlgorithmParameters.getInstance("EC")
        params.init(ECGenParameterSpec("secp256r1"))
        params.getParameterSpec(ECParameterSpec::class.java)
    }

    actual fun computeEcdhSharedSecret(privateKey: ByteArray, peerPublicPoint65: ByteArray): ByteArray {
        require(peerPublicPoint65.size == 65 && peerPublicPoint65[0] == 0x04.toByte()) {
            "Invalid peer EC public point: must be 65 bytes uncompressed"
        }
        val kf = KeyFactory.getInstance("EC")
        val priv = kf.generatePrivate(PKCS8EncodedKeySpec(privateKey))

        val x = BigInteger(1, peerPublicPoint65.copyOfRange(1, 33))
        val y = BigInteger(1, peerPublicPoint65.copyOfRange(33, 65))
        val point = ECPoint(x, y)
        val pubSpec = ECPublicKeySpec(point, ecParamSpec)
        val peerPub = kf.generatePublic(pubSpec)

        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(priv)
        ka.doPhase(peerPub, true)
        val secret = ka.generateSecret()

        return if (secret.size == 32) {
            secret
        } else if (secret.size > 32) {
            secret.copyOfRange(secret.size - 32, secret.size)
        } else {
            ByteArray(32).apply { secret.copyInto(this, 32 - secret.size) }
        }
    }

    actual fun sha256(data: ByteArray, offset: Int, length: Int): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(data, offset, length)
        return md.digest()
    }

    actual fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    actual fun createAeadCipher(key: ByteArray): AeadCipher = AeadCipher(key)
}

internal fun encodeUncompressedP256Point(pub: ECPublicKey): ByteArray {
    val out = ByteArray(65)
    out[0] = 0x04 // Uncompressed point indicator
    val xBytes = pub.w.affineX.toByteArray()
    val yBytes = pub.w.affineY.toByteArray()
    copyBigInt32(xBytes, out, 1)
    copyBigInt32(yBytes, out, 33)
    return out
}

private fun copyBigInt32(src: ByteArray, dst: ByteArray, dstOffset: Int) {
    if (src.size == 32) {
        System.arraycopy(src, 0, dst, dstOffset, 32)
    } else if (src.size > 32) {
        System.arraycopy(src, src.size - 32, dst, dstOffset, 32)
    } else {
        System.arraycopy(src, 0, dst, dstOffset + (32 - src.size), src.size)
    }
}


actual class AeadCipher(key: ByteArray) {
    private val keySpec = SecretKeySpec(key, "ChaCha20")
    private val threadLocalCipher = ThreadLocal.withInitial {
        Cipher.getInstance("ChaCha20-Poly1305")
    }

    actual fun encrypt(
        nonce: ByteArray,
        buffer: BufferView,
        payloadOffset: Int,
        payloadLen: Int,
        aadOffset: Int,
        aadLen: Int
    ): Int {
        val cipher = threadLocalCipher.get()!!
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, IvParameterSpec(nonce))
        val nio = buffer.nioBuffer
        if (aadOffset >= 0 && aadLen > 0) {
            val aadSlice = nio.duplicate().apply {
                position(aadOffset)
                limit(aadOffset + aadLen)
            }
            cipher.updateAAD(aadSlice)
        }
        val inSlice = nio.duplicate().apply {
            position(payloadOffset)
            limit(payloadOffset + payloadLen)
        }
        val outSlice = nio.duplicate().apply {
            position(payloadOffset)
            limit(payloadOffset + payloadLen + 16)
        }
        return cipher.doFinal(inSlice, outSlice)
    }

    actual fun decrypt(
        nonce: ByteArray,
        buffer: BufferView,
        frameOffset: Int,
        frameLen: Int,
        aadOffset: Int,
        aadLen: Int
    ): Int {
        val cipher = threadLocalCipher.get()!!
        cipher.init(Cipher.DECRYPT_MODE, keySpec, IvParameterSpec(nonce))
        val nio = buffer.nioBuffer
        if (aadOffset >= 0 && aadLen > 0) {
            val aadSlice = nio.duplicate().apply {
                position(aadOffset)
                limit(aadOffset + aadLen)
            }
            cipher.updateAAD(aadSlice)
        }
        val inSlice = nio.duplicate().apply {
            position(frameOffset)
            limit(frameOffset + frameLen)
        }
        val outSlice = nio.duplicate().apply {
            position(frameOffset)
            limit(frameOffset + frameLen - 16)
        }
        return cipher.doFinal(inSlice, outSlice)
    }
}
