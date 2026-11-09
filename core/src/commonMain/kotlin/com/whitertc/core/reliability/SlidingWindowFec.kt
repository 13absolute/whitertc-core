package com.whitertc.core.reliability

import com.whitertc.core.buffer.BufferView

/**
 * 2D Staggered Sliding-Window XOR Forward Error Correction (RFC 8681).
 * Zero block-latency for outgoing packets, streaming XOR recovery on receiver.
 * Pure Kotlin Multiplatform implementation operating on [BufferView].
 */
class SlidingWindowFec(
    private val horizontalStep: Int = 5,
    private val diagonalStep: Int = 7
) {
    fun createEncoder(): Encoder = Encoder(horizontalStep, diagonalStep)
    fun createDecoder(windowCapacity: Int = 64): Decoder = Decoder(windowCapacity)

    data class ParityPacket(
        val isDiagonal: Boolean,
        val baseSeq: Long,
        val packetCount: Int,
        val payloadView: BufferView
    ) {
        companion object {
            const val MAGIC_BYTE: Byte = 0xFE.toByte()
            const val HEADER_SIZE: Int = 14

            fun encode(packet: ParityPacket, target: BufferView, offset: Int = 0): Int {
                val payloadLen = packet.payloadView.capacity()
                target.put(offset, MAGIC_BYTE)
                target.put(offset + 1, if (packet.isDiagonal) 1.toByte() else 0.toByte())
                target.putLong(offset + 2, packet.baseSeq)
                target.putShort(offset + 10, packet.packetCount.toShort())
                target.putShort(offset + 12, payloadLen.toShort())
                for (i in 0 until payloadLen) {
                    target.put(offset + HEADER_SIZE + i, packet.payloadView.get(i))
                }
                return HEADER_SIZE + payloadLen
            }

            fun decode(source: BufferView, offset: Int = 0, length: Int = source.capacity() - offset): ParityPacket? {
                if (length < HEADER_SIZE) return null
                val magic = source.get(offset)
                if (magic != MAGIC_BYTE) {
                    return null
                }
                val isDiagonal = source.get(offset + 1).toInt() != 0
                val baseSeq = source.getLong(offset + 2)
                val packetCount = source.getShort(offset + 10).toInt() and 0xFFFF
                val payloadLen = source.getShort(offset + 12).toInt() and 0xFFFF
                if (length < HEADER_SIZE + payloadLen) {
                    return null
                }
                val payload = source.slice(offset + HEADER_SIZE, payloadLen)
                return ParityPacket(isDiagonal, baseSeq, packetCount, payload)
            }
        }
    }

    class Encoder(
        private var hStep: Int = 5,
        private var dStep: Int = 7
    ) {
        private var hCounter = 0
        private var dCounter = 0
        private val hWindow = ArrayList<BufferView>()
        private val dWindow = ArrayList<BufferView>()

        fun updateMatrix(newHStep: Int, newDStep: Int) {
            hStep = newHStep
            dStep = newDStep
            if (hStep <= 0) {
                hWindow.clear()
                hCounter = 0
            }
            if (dStep <= 0) {
                dWindow.clear()
                dCounter = 0
            }
        }

        fun onDataPacket(seq: Long, data: BufferView): List<ParityPacket> {
            if (hStep <= 0 && dStep <= 0) return emptyList()

            val result = mutableListOf<ParityPacket>()

            // Update Horizontal parity
            if (hStep > 0) {
                val dataCopyH = BufferView.allocate(data.capacity())
                for (i in 0 until data.capacity()) dataCopyH.put(i, data.get(i))
                hWindow.add(dataCopyH)
                hCounter++
                if (hCounter >= hStep) {
                    val parityBuf = computeParityBuffer(hWindow)
                    result.add(
                        ParityPacket(
                            isDiagonal = false,
                            baseSeq = seq - hStep + 1,
                            packetCount = hStep,
                            payloadView = parityBuf
                        )
                    )
                    hWindow.clear()
                    hCounter = 0
                }
            }

            // Update Diagonal parity
            if (dStep > 0) {
                val dataCopyD = BufferView.allocate(data.capacity())
                for (i in 0 until data.capacity()) dataCopyD.put(i, data.get(i))
                dWindow.add(dataCopyD)
                dCounter++
                if (dCounter >= dStep) {
                    val parityBuf = computeParityBuffer(dWindow)
                    result.add(
                        ParityPacket(
                            isDiagonal = true,
                            baseSeq = seq - dStep + 1,
                            packetCount = dStep,
                            payloadView = parityBuf
                        )
                    )
                    dWindow.clear()
                    dCounter = 0
                }
            }

            return result
        }

        private fun computeParityBuffer(packets: List<BufferView>): BufferView {
            var maxLen = 0
            for (p in packets) {
                if (p.capacity() > maxLen) maxLen = p.capacity()
            }
            val parity = BufferView.allocate(maxLen)
            for (p in packets) {
                FastBufferXor.xorBuffers(
                    dest = parity,
                    destOffset = 0,
                    src = p,
                    srcOffset = 0,
                    maxBytes = p.capacity()
                )
            }
            return parity
        }

        fun reset() {
            hWindow.clear()
            dWindow.clear()
            hCounter = 0
            dCounter = 0
        }
    }

    class Decoder(private val windowCapacity: Int = 64) {
        private val receivedData = HashMap<Long, BufferView>()
        private val pendingParities = mutableListOf<ParityPacket>()

        fun reset() {
            receivedData.clear()
            pendingParities.clear()
        }

        fun onDataPacket(seq: Long, packet: BufferView) {
            val copy = BufferView.allocate(packet.capacity())
            for (i in 0 until packet.capacity()) copy.put(i, packet.get(i))
            receivedData[seq] = copy
            evictOldPackets(seq)
            attemptRecovery()
        }

        fun onParityPacket(parity: ParityPacket): List<RecoveredPacket> {
            pendingParities.add(parity)
            return attemptRecovery()
        }

        private fun attemptRecovery(): List<RecoveredPacket> {
            val recovered = mutableListOf<RecoveredPacket>()
            var progress = true

            while (progress) {
                progress = false
                val iterator = pendingParities.iterator()
                while (iterator.hasNext()) {
                    val p = iterator.next()
                    var missingSeq = -1L
                    var missingCount = 0

                    for (i in 0 until p.packetCount) {
                        val seq = p.baseSeq + i
                        if (!receivedData.containsKey(seq)) {
                            missingSeq = seq
                            missingCount++
                        }
                    }

                    if (missingCount == 1) {
                        // Exactly 1 packet missing in this parity equation -> RECOVER IT!
                        val recoveredBuf = BufferView.allocate(p.payloadView.capacity())
                        for (i in 0 until p.payloadView.capacity()) {
                            recoveredBuf.put(i, p.payloadView.get(i))
                        }

                        for (i in 0 until p.packetCount) {
                            val seq = p.baseSeq + i
                            if (seq != missingSeq) {
                                val present = receivedData[seq]!!
                                FastBufferXor.xorBuffers(
                                    dest = recoveredBuf,
                                    destOffset = 0,
                                    src = present,
                                    srcOffset = 0,
                                    maxBytes = minOf(recoveredBuf.capacity(), present.capacity())
                                )
                            }
                        }

                        val lengthPrefix = if (recoveredBuf.capacity() >= 2) {
                            recoveredBuf.getShort(0).toInt() and 0xFFFF
                        } else recoveredBuf.capacity()

                        val actualLen = if (lengthPrefix in 2..recoveredBuf.capacity()) {
                            lengthPrefix
                        } else recoveredBuf.capacity()

                        val finalSlice = recoveredBuf.slice(0, actualLen)
                        receivedData[missingSeq] = finalSlice
                        recovered.add(RecoveredPacket(missingSeq, finalSlice))
                        iterator.remove()
                        progress = true
                    } else if (missingCount == 0) {
                        iterator.remove()
                    }
                }
            }

            return recovered
        }

        private fun evictOldPackets(currentSeq: Long) {
            if (receivedData.size > windowCapacity) {
                val cutoff = currentSeq - windowCapacity
                val toRemove = receivedData.keys.filter { it < cutoff }
                for (k in toRemove) receivedData.remove(k)
                pendingParities.removeAll { it.baseSeq + it.packetCount < cutoff }
            }
        }
    }
}
