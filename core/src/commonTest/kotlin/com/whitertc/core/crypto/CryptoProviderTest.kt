package com.whitertc.core.crypto

import com.whitertc.core.buffer.BufferView
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class CryptoProviderTest {

    @Test
    fun testCrc32() {
        val data = "123456789".encodeToByteArray()
        val crc = CryptoProvider.crc32(data)
        assertEquals(0xCBF43926L, crc, "CRC32 of '123456789' must match standard IEEE 802.3")

        val buf = BufferView.wrap(data)
        val bufCrc = CryptoProvider.crc32(buf, 0, data.size)
        assertEquals(0xCBF43926L, bufCrc, "BufferView CRC32 must match ByteArray CRC32")
    }

    @Test
    fun testMd5() {
        val data = "The quick brown fox jumps over the lazy dog".encodeToByteArray()
        val hash = CryptoProvider.md5(data)
        val hex = hash.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
        assertEquals("9e107d9d372bb6826bd81d3542a419d6", hex)
    }

    @Test
    fun testSha256() {
        val data = "The quick brown fox jumps over the lazy dog".encodeToByteArray()
        val hash = CryptoProvider.sha256(data)
        val hex = hash.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
        assertEquals("d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592", hex)
    }

    @Test
    fun testHmacSha1() {
        val key = "key".encodeToByteArray()
        val data = "The quick brown fox jumps over the lazy dog".encodeToByteArray()
        val mac = CryptoProvider.hmacSha1(key, data)
        val hex = mac.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
        assertEquals("de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9", hex)

        val buf = BufferView.wrap(data)
        val bufMac = CryptoProvider.hmacSha1(key, buf, 0, data.size)
        assertContentEquals(mac, bufMac)
    }

    @Test
    fun testHmacSha256() {
        val key = "key".encodeToByteArray()
        val data = "The quick brown fox jumps over the lazy dog".encodeToByteArray()
        val mac = CryptoProvider.hmacSha256(key, data)
        val hex = mac.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
        assertEquals("f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8", hex)
    }

    @Test
    fun testChaCha20Poly1305ByteArrayRoundTrip() {
        val key = ByteArray(32) { (it * 7).toByte() }
        val nonce = ByteArray(12) { (it * 3).toByte() }
        val plaintext = "WhiteRTC KMP Pure ChaCha20-Poly1305 Protocol Test Payload".encodeToByteArray()
        val aad = "RFC8439".encodeToByteArray()

        val encrypted = CryptoProvider.chacha20Poly1305Encrypt(key, nonce, plaintext, aad)
        assertEquals(plaintext.size + 16, encrypted.size)

        val decrypted = CryptoProvider.chacha20Poly1305Decrypt(key, nonce, encrypted, 0, encrypted.size, aad)
        assertContentEquals(plaintext, decrypted)
    }

    @Test
    fun testChaCha20Poly1305InPlaceBufferViewRoundTrip() {
        val key = ByteArray(32) { (it * 13).toByte() }
        val nonce = ByteArray(12) { (it * 17).toByte() }
        val payload = "In-Place BufferView Zero-Copy Frame Test".encodeToByteArray()

        // Allocate buffer with padding for 16-byte tag
        val buf = BufferView.allocate(payload.size + 32)
        val offset = 8
        for (i in payload.indices) {
            buf.put(offset + i, payload[i])
        }

        val encLen = CryptoProvider.chacha20Poly1305Encrypt(
            key = key,
            nonce = nonce,
            buffer = buf,
            payloadOffset = offset,
            payloadLen = payload.size
        )
        assertEquals(payload.size + 16, encLen)

        val decLen = CryptoProvider.chacha20Poly1305Decrypt(
            key = key,
            nonce = nonce,
            buffer = buf,
            frameOffset = offset,
            frameLen = encLen
        )
        assertEquals(payload.size, decLen)

        val decrypted = ByteArray(decLen) { i -> buf.get(offset + i) }
        assertContentEquals(payload, decrypted)
    }

    @Test
    fun testAes128GcmRoundTrip() {
        val key = ByteArray(16) { (it * 11).toByte() }
        val iv = ByteArray(12) { (it * 5).toByte() }
        val plaintext = "AES-128-GCM RTCP Feedback and Covert DTLS Frame".encodeToByteArray()
        val aad = "DTLS12".encodeToByteArray()

        val ciphertext = CryptoProvider.aes128GcmEncrypt(key, iv, plaintext, 0, plaintext.size, aad)
        assertEquals(plaintext.size + 16, ciphertext.size)

        val decrypted = CryptoProvider.aes128GcmDecrypt(key, iv, ciphertext, 0, ciphertext.size, aad)
        assertContentEquals(plaintext, decrypted)
    }

    @Test
    fun testEcdsaP256KeyPairAndSigning() {
        val kp = CryptoProvider.generateEcdsaP256KeyPair()
        assertTrue(kp.privateKey.isNotEmpty(), "P-256 private key must not be empty")
        assertEquals(65, kp.publicPoint65.size)
        assertEquals(0x04.toByte(), kp.publicPoint65[0], "P-256 public point must be uncompressed (0x04)")
        assertEquals(91, kp.spkiDer.size, "P-256 SubjectPublicKeyInfo DER must be 91 bytes")

        val dataToSign = "Covert DTLS 1.2 Handshake Transcript".encodeToByteArray()
        val signature = CryptoProvider.signSha256Ecdsa(kp.privateKey, dataToSign)

        assertTrue(signature.size in 64..73, "ECDSA P-256 DER signature length typically 64..73 bytes, got ${signature.size}")
        assertEquals(0x30.toByte(), signature[0], "ECDSA signature must start with ASN.1 SEQUENCE (0x30)")
    }

    @Test
    fun testEcdhSharedSecretComputation() {
        val alice = CryptoProvider.generateEcdsaP256KeyPair()
        val bob = CryptoProvider.generateEcdsaP256KeyPair()

        val secretAlice = CryptoProvider.computeEcdhSharedSecret(alice.privateKey, bob.publicPoint65)
        val secretBob = CryptoProvider.computeEcdhSharedSecret(bob.privateKey, alice.publicPoint65)

        assertEquals(32, secretAlice.size, "ECDH shared secret (affine X) must be exactly 32 bytes")
        assertEquals(32, secretBob.size, "ECDH shared secret (affine X) must be exactly 32 bytes")
        assertContentEquals(secretAlice, secretBob, "Alice and Bob ECDH shared secrets must match 100%")

        val charlie = CryptoProvider.generateEcdsaP256KeyPair()
        val secretCharlie = CryptoProvider.computeEcdhSharedSecret(charlie.privateKey, alice.publicPoint65)
        var differs = false
        for (i in 0 until 32) {
            if (secretAlice[i] != secretCharlie[i]) {
                differs = true
                break
            }
        }
        assertTrue(differs, "Different peers must yield different ECDH shared secrets")
    }
}
