package com.whitertc.backend.qr

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class QrCodeGeneratorTest {

    @Test
    fun testGeneratePngProducesValidPng() {
        val testUrl = "white://198.51.100.1:3478?ports=3478,7882&secret=test1234567890#Alice"
        val pngBytes = QrCodeGenerator.generatePng(testUrl, 300)

        assertTrue(pngBytes.isNotEmpty(), "QR code byte array must not be empty")
        assertTrue(pngBytes.size > 100, "QR code image size must be plausible")

        // PNG Header magic bytes: 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A
        val expectedHeader = byteArrayOf(
            0x89.toByte(), 0x50.toByte(), 0x4E.toByte(), 0x47.toByte(),
            0x0D.toByte(), 0x0A.toByte(), 0x1A.toByte(), 0x0A.toByte()
        )

        for (i in expectedHeader.indices) {
            assertEquals(expectedHeader[i], pngBytes[i], "Byte at offset $i must match PNG signature")
        }
    }
}
