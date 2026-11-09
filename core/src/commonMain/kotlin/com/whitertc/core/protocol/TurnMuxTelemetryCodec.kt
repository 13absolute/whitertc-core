package com.whitertc.core.protocol

import com.whitertc.core.buffer.BufferView

/**
 * Data model for a single subpath telemetry report.
 */
data class PathTelemetryReport(
    val pathId: Int,
    val sampleOwdUs: Long,
    val deliveredBps: Double,
    val lostPkts: Int,
    val totalPkts: Int
)

/**
 * Binary codec for serializing and deserializing TURN-Mux telemetry feedback frames (TYPE_TELEM_FEEDBACK).
 * Pure Kotlin Multiplatform implementation.
 *
 * Payload Layout:
 * 0..0:   reportCount (8-bit, 1..64)
 * For each report (13 bytes):
 *   0..0:   pathId (8-bit)
 *   1..4:   sampleOwdUs (32-bit int)
 *   5..8:   deliveredBps (32-bit int)
 *   9..10:  lostPkts (16-bit short)
 *   11..12: totalPkts (16-bit short)
 */
object TurnMuxTelemetryCodec {
    const val REPORT_RECORD_SIZE = 13
    const val MAX_REPORTS = 64

    /**
     * Encodes a list of [PathTelemetryReport]s into [buffer] at [offset].
     * Returns the total number of bytes written.
     */
    fun encode(buffer: BufferView, offset: Int, reports: List<PathTelemetryReport>): Int {
        val count = reports.size.coerceAtMost(MAX_REPORTS)
        val totalBytes = 1 + count * REPORT_RECORD_SIZE
        require(buffer.capacity() >= offset + totalBytes) {
            "Buffer capacity too small for telemetry reports: capacity=${buffer.capacity()}, needed=${offset + totalBytes}"
        }

        buffer.put(offset, count.toByte())
        var curOffset = offset + 1

        for (i in 0 until count) {
            val r = reports[i]
            buffer.put(curOffset, (r.pathId and 0xFF).toByte())
            buffer.putInt(curOffset + 1, (r.sampleOwdUs and 0xFFFFFFFFL).toInt())
            buffer.putInt(curOffset + 5, r.deliveredBps.toInt().coerceAtLeast(0))
            buffer.putShort(curOffset + 9, (r.lostPkts.coerceIn(0, 0xFFFF)).toShort())
            buffer.putShort(curOffset + 11, (r.totalPkts.coerceIn(0, 0xFFFF)).toShort())
            curOffset += REPORT_RECORD_SIZE
        }

        return totalBytes
    }

    /**
     * Decodes a list of [PathTelemetryReport]s from [buffer] at [offset].
     */
    fun decode(buffer: BufferView, offset: Int, length: Int): List<PathTelemetryReport> {
        if (length < 1) return emptyList()
        val count = buffer.get(offset).toInt() and 0xFF
        val expectedLen = 1 + count * REPORT_RECORD_SIZE
        if (length < expectedLen) return emptyList()

        val reports = ArrayList<PathTelemetryReport>(count)
        var curOffset = offset + 1

        for (i in 0 until count) {
            val pathId = buffer.get(curOffset).toInt() and 0xFF
            val sampleOwdUs = buffer.getInt(curOffset + 1).toLong() and 0xFFFFFFFFL
            val deliveredBps = (buffer.getInt(curOffset + 5).toLong() and 0xFFFFFFFFL).toDouble()
            val lostPkts = buffer.getShort(curOffset + 9).toInt() and 0xFFFF
            val totalPkts = buffer.getShort(curOffset + 11).toInt() and 0xFFFF

            reports.add(
                PathTelemetryReport(
                    pathId = pathId,
                    sampleOwdUs = sampleOwdUs,
                    deliveredBps = deliveredBps,
                    lostPkts = lostPkts,
                    totalPkts = totalPkts
                )
            )
            curOffset += REPORT_RECORD_SIZE
        }

        return reports
    }
}
