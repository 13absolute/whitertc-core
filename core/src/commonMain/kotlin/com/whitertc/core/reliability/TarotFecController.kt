package com.whitertc.core.reliability

import com.whitertc.core.buffer.BufferView
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.protocol.WebRtcMediaFramer

/**
 * Central controller for Dynamic TAROT Forward Error Correction (RFC 8681, ArXiv 2602.09880).
 * Orchestrates adaptive 1D/2D Sliding XOR encoding, streaming decoding, and real-time loss tracking.
 * Pure Kotlin Multiplatform implementation operating on [BufferView].
 */
class TarotFecController(
    initialMode: TarotFecMode = TarotFecMode.DISABLED,
    windowCapacity: Int = 64,
    val autoLengthPrefix: Boolean = false,
    var autoAdapt: Boolean = true
) {
    private val fec = SlidingWindowFec(initialMode.hStep, initialMode.dStep)
    private val encoder = fec.createEncoder().apply {
        updateMatrix(initialMode.hStep, initialMode.dStep)
    }
    private val decoder = fec.createDecoder(windowCapacity)
    val lossMonitor = TarotLossMonitor()

    var activeMode: TarotFecMode = initialMode
        private set
    private val lock = Any()

    fun setMode(mode: TarotFecMode) {
        synchronized(lock) {
            applyMode(mode)
        }
    }

    companion object {
        fun isParityPacket(buffer: BufferView, offset: Int = 0): Boolean {
            if (buffer.capacity() - offset < 1) return false
            return buffer.get(offset) == SlidingWindowFec.ParityPacket.MAGIC_BYTE
        }

        fun getParityPacketLength(buffer: BufferView, offset: Int = 0): Int {
            if (buffer.capacity() - offset < SlidingWindowFec.ParityPacket.HEADER_SIZE) return buffer.capacity() - offset
            val payloadLen = buffer.getShort(offset + 12).toInt() and 0xFFFF
            return SlidingWindowFec.ParityPacket.HEADER_SIZE + payloadLen
        }
    }

    /**
     * Frames an outgoing parity packet with WebRTC headers and dynamic padding using [framer].
     */
    fun frameParityPacket(
        parityBuf: BufferView,
        framer: WebRtcMediaFramer,
        bufferHeadroom: Int,
        includeChannelData: Boolean = true
    ): BufferView {
        val parityLen = getParityPacketLength(parityBuf, bufferHeadroom)
        return framer.framePacket(
            buffer = parityBuf,
            payloadOffset = bufferHeadroom,
            payloadLen = parityLen,
            includeChannelData = includeChannelData
        )
    }

    data class Telemetry(
        val mode: TarotFecMode,
        val smoothedLossPercent: Double,
        val overheadPercent: Int,
        val totalReceived: Long,
        val totalRecovered: Long
    )

    /**
     * Ingests an outgoing data packet. Returns serialized parity packets ready for network transmission.
     * Optionally leaves [bufferHeadroom] bytes at the beginning of each returned buffer for transport framing.
     */
    fun onOutgoingDataPacket(seq: Long, data: BufferView, bufferHeadroom: Int = 0): List<BufferView> {
        synchronized(lock) {
            if (activeMode == TarotFecMode.DISABLED) return emptyList()

            val fecData = if (autoLengthPrefix) {
                val rem = data.capacity()
                val wrapped = BufferView.allocate(rem + 2)
                wrapped.putShort(0, (rem + 2).toShort())
                for (i in 0 until rem) wrapped.put(2 + i, data.get(i))
                wrapped
            } else {
                data
            }

            val parities = encoder.onDataPacket(seq, fecData)
            if (parities.isEmpty()) return emptyList()

            return parities.map { p ->
                val payloadLen = p.payloadView.capacity()
                val parityPacketLen = SlidingWindowFec.ParityPacket.HEADER_SIZE + payloadLen
                val totalCap = bufferHeadroom + parityPacketLen + 300
                val buf = BufferView.allocate(totalCap)
                SlidingWindowFec.ParityPacket.encode(p, buf, bufferHeadroom)
                if (bufferHeadroom > 0) {
                    buf
                } else {
                    buf.slice(0, parityPacketLen)
                }
            }
        }
    }

    /**
     * Ingests an incoming data packet, updating loss metrics and receiver sliding window.
     */
    fun onIncomingDataPacket(seq: Long, packet: BufferView) {
        synchronized(lock) {
            if (autoAdapt) {
                val modeChanged = lossMonitor.onPacketReceived(seq)
                if (modeChanged) {
                    applyMode(lossMonitor.currentMode)
                }
            }
            val fecData = if (autoLengthPrefix) {
                val rem = packet.capacity()
                val wrapped = BufferView.allocate(rem + 2)
                wrapped.putShort(0, (rem + 2).toShort())
                for (i in 0 until rem) wrapped.put(2 + i, packet.get(i))
                wrapped
            } else {
                packet
            }
            decoder.onDataPacket(seq, fecData)
        }
    }

    /**
     * Ingests an incoming wire parity packet. Recovers any missing data packets.
     */
    fun onIncomingParityPacket(parityWireBuffer: BufferView, offset: Int = 0, length: Int = parityWireBuffer.capacity() - offset): List<RecoveredPacket> {
        synchronized(lock) {
            val parity = SlidingWindowFec.ParityPacket.decode(parityWireBuffer, offset, length) ?: return emptyList()
            val recovered = decoder.onParityPacket(parity)
            for (r in recovered) {
                lossMonitor.recordPacketRecovered()
            }
            if (!autoLengthPrefix) {
                return recovered
            }
            return recovered.map { r ->
                val buf = r.bufferView
                val original = if (buf.capacity() >= 2) {
                    val lengthPrefix = buf.getShort(0).toInt() and 0xFFFF
                    val payloadLen = (lengthPrefix - 2).coerceIn(0, buf.capacity() - 2)
                    buf.slice(2, payloadLen)
                } else {
                    buf
                }
                RecoveredPacket(r.seq, original)
            }
        }
    }

    private fun applyMode(mode: TarotFecMode) {
        activeMode = mode
        encoder.updateMatrix(mode.hStep, mode.dStep)
    }

    /**
     * Injects a measured loss percentage to drive adaptation.
     */
    fun onLossMeasurement(lossRatio: Double) {
        synchronized(lock) {
            val changed = lossMonitor.injectLossMeasurement(lossRatio)
            if (changed) {
                applyMode(lossMonitor.currentMode)
            }
        }
    }

    fun reset() {
        synchronized(lock) {
            activeMode = TarotFecMode.DISABLED
            lossMonitor.reset()
            encoder.reset()
            decoder.reset()
        }
    }

    fun getTelemetry(): Telemetry = synchronized(lock) {
        Telemetry(
            mode = activeMode,
            smoothedLossPercent = lossMonitor.smoothedLossRatio * 100.0,
            overheadPercent = activeMode.overheadPercent,
            totalReceived = lossMonitor.totalPacketsReceived,
            totalRecovered = lossMonitor.totalPacketsRecovered
        )
    }
}
