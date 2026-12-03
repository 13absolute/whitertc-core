package com.whitertc.backend.qr

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.common.BitMatrix
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.zip.CRC32
import java.util.zip.DeflaterOutputStream

object QrCodeGenerator {

    private val PNG_SIGNATURE = byteArrayOf(
        0x89.toByte(), 0x50, 0x4E, 0x47,
        0x0D, 0x0A, 0x1A, 0x0A
    )

    fun generatePng(content: String, size: Int = 400): ByteArray {
        val hints = mapOf(
            EncodeHintType.CHARACTER_SET to "UTF-8",
            EncodeHintType.MARGIN to 1,
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M
        )
        val bitMatrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, size, size, hints)
        return encodeGrayscalePng(bitMatrix)
    }

    private fun encodeGrayscalePng(matrix: BitMatrix): ByteArray {
        val width = matrix.width
        val height = matrix.height

        val ihdr = ByteArrayOutputStream(13).apply {
            DataOutputStream(this).use { dos ->
                dos.writeInt(width)
                dos.writeInt(height)
                dos.writeByte(8) // bit depth
                dos.writeByte(0) // color type: grayscale
                dos.writeByte(0) // compression
                dos.writeByte(0) // filter
                dos.writeByte(0) // interlace
            }
        }.toByteArray()

        val idatStream = ByteArrayOutputStream()
        DeflaterOutputStream(idatStream).use { deflater ->
            val row = ByteArray(width + 1)
            row[0] = 0 // filter type: None
            for (y in 0 until height) {
                for (x in 0 until width) {
                    row[x + 1] = if (matrix.get(x, y)) 0x00 else 0xFF.toByte()
                }
                deflater.write(row)
            }
        }

        val out = ByteArrayOutputStream()
        out.write(PNG_SIGNATURE)
        writeChunk(out, "IHDR", ihdr)
        writeChunk(out, "IDAT", idatStream.toByteArray())
        writeChunk(out, "IEND", ByteArray(0))
        return out.toByteArray()
    }

    private fun writeChunk(out: ByteArrayOutputStream, type: String, data: ByteArray) {
        val typeBytes = type.toByteArray(Charsets.US_ASCII)
        val crc = CRC32().apply {
            update(typeBytes)
            update(data)
        }.value

        DataOutputStream(out).apply {
            writeInt(data.size)
            write(typeBytes)
            write(data)
            writeInt(crc.toInt())
        }
    }
}
