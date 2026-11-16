package com.whitertc.core.crypto

import kotlin.test.Test
import kotlin.test.assertEquals

class HkdfTest {

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.replace(" ", "").lowercase()
        val result = ByteArray(clean.length / 2)
        for (i in result.indices) {
            val high = clean[i * 2].digitToInt(16)
            val low = clean[i * 2 + 1].digitToInt(16)
            result[i] = ((high shl 4) or low).toByte()
        }
        return result
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }

    @Test
    fun testRfc5869TestCase1() {
        // RFC 5869 §4.1: Test Case 1
        val ikm = hexToBytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
        val salt = hexToBytes("000102030405060708090a0b0c")
        val info = hexToBytes("f0f1f2f3f4f5f6f7f8f9")
        val l = 42

        val prk = Hkdf.extract(ikm = ikm, salt = salt)
        val expectedPrk = "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        assertEquals(expectedPrk, bytesToHex(prk), "PRK in RFC 5869 Test Case 1 mismatch")

        val okm = Hkdf.expand(prk = prk, info = info, length = l)
        val expectedOkm = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        assertEquals(expectedOkm, bytesToHex(okm), "OKM in RFC 5869 Test Case 1 mismatch")

        // Also test extractAndExpand convenience helper
        val okmCombined = Hkdf.extractAndExpand(ikm = ikm, info = info, length = l, salt = salt)
        assertEquals(expectedOkm, bytesToHex(okmCombined), "Combined extractAndExpand mismatch")
    }

    @Test
    fun testRfc5869TestCase2() {
        // RFC 5869 §4.2: Test Case 2 (longer inputs)
        val ikm = hexToBytes(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" +
            "404142434445464748494a4b4c4d4e4f"
        )
        val salt = hexToBytes(
            "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f" +
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f" +
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
        )
        val info = hexToBytes(
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf" +
            "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef" +
            "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
        )
        val l = 82

        val prk = Hkdf.extract(ikm = ikm, salt = salt)
        val expectedPrk = "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
        assertEquals(expectedPrk, bytesToHex(prk), "PRK in RFC 5869 Test Case 2 mismatch")

        val okm = Hkdf.expand(prk = prk, info = info, length = l)
        val expectedOkm = "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
        assertEquals(expectedOkm, bytesToHex(okm), "OKM in RFC 5869 Test Case 2 mismatch")
    }

    @Test
    fun testRfc5869TestCase3ZeroSalt() {
        // RFC 5869 §4.3: Test Case 3 (Zero/Empty salt and info)
        val ikm = hexToBytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
        val salt = ByteArray(0) // Empty salt -> RFC 5869 default to 32 zero octets
        val info = ByteArray(0)
        val l = 42

        val prk = Hkdf.extract(ikm = ikm, salt = salt)
        val expectedPrk = "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
        assertEquals(expectedPrk, bytesToHex(prk), "PRK in RFC 5869 Test Case 3 mismatch")

        val okm = Hkdf.expand(prk = prk, info = info, length = l)
        val expectedOkm = "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        assertEquals(expectedOkm, bytesToHex(okm), "OKM in RFC 5869 Test Case 3 mismatch")

        // Also test with null salt
        val prkNullSalt = Hkdf.extract(ikm = ikm, salt = null)
        assertEquals(expectedPrk, bytesToHex(prkNullSalt), "PRK with null salt mismatch")
    }
}
