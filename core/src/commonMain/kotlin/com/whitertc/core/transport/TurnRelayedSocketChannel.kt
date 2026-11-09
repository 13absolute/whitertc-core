package com.whitertc.core.transport

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.concurrency.synchronized
import kotlin.time.Clock
import kotlin.time.Duration.Companion.milliseconds

/**
 * Universal RFC 5766 / RFC 8656 TURN ChannelData wrapper over [UdpSocketChannel].
 *
 * Outbound:
 *  - Automatically encapsulates outgoing application data (SRTP, SRTCP, Covert-DTLS)
 *    into a 4-byte ChannelData header (channelNumber + length) sent to the TURN relay.
 *
 * Inbound:
 *  - Demultiplexes incoming traffic:
 *    - ChannelData (0x4000..0x7FFE): strips 4-byte header and returns payload to tunnel engine.
 *    - STUN (0..3): routes control messages (Refresh, ChannelBind, Allocate) to [controlMailbox]
 *      for [TurnAllocationClient], eliminating packet read races between data worker and keepalive.
 */
class TurnRelayedSocketChannel(
    val underlying: UdpSocketChannel,
    val channelNumber: Short = 0x4001.toShort()
) : UdpSocketChannel {

    override val isOpen: Boolean get() = underlying.isOpen
    override val isConnected: Boolean get() = underlying.isConnected
    override val remoteEndpoint: SocketEndpoint? get() = underlying.remoteEndpoint
    override val unwrapped: UdpSocketChannel get() = underlying.unwrapped

    private val controlMailbox = Channel<ByteArray>(capacity = 16)
    private val dataMailbox = Channel<ByteArray>(capacity = 16)

    @OptIn(ExperimentalCoroutinesApi::class)
    override val hasBufferedData: Boolean get() = !dataMailbox.isEmpty

    private val sendWireBuffer = BufferView.allocate(2048)
    private val recvWireBuffer = BufferView.allocate(2048)
    private val sendLock = Any()
    private val recvLock = Any()

    override fun send(buffer: BufferView, offset: Int, length: Int): Int {
        if (!isOpen || length <= 0) return 0
        val totalWireLen = 4 + length
        synchronized(sendLock) {
            sendWireBuffer.putShort(0, channelNumber)
            sendWireBuffer.putShort(2, length.toShort())
            for (i in 0 until length) {
                sendWireBuffer.put(4 + i, buffer.get(offset + i))
            }
            val sent = underlying.send(sendWireBuffer, 0, totalWireLen)
            return if (sent >= 4) sent - 4 else 0
        }
    }

    /**
     * Sends a raw STUN control packet directly to the TURN server (without ChannelData header).
     */
    fun sendControl(buffer: BufferView, offset: Int = 0, length: Int = buffer.capacity()): Int {
        if (!isOpen || length <= 0) return 0
        synchronized(sendLock) {
            return underlying.send(buffer, offset, length)
        }
    }

    override fun receive(buffer: BufferView): Int {
        if (!isOpen) return -1

        // Check if data packet was buffered while control was being polled
        val queuedData = dataMailbox.tryReceive().getOrNull()
        if (queuedData != null) {
            val len = queuedData.size.coerceAtMost(buffer.capacity())
            for (i in 0 until len) {
                buffer.put(i, queuedData[i])
            }
            return len
        }

        synchronized(recvLock) {
            while (true) {
                val bytesRead = underlying.receive(recvWireBuffer)
                if (bytesRead <= 0) return bytesRead

                val b0 = recvWireBuffer.get(0).toInt() and 0xFF
                // 0..3: STUN control message (Allocate, Refresh, ChannelBind response)
                if (b0 in 0..3) {
                    val controlBytes = ByteArray(bytesRead)
                    for (i in 0 until bytesRead) {
                        controlBytes[i] = recvWireBuffer.get(i)
                    }
                    controlMailbox.trySend(controlBytes)
                    continue
                }

                // 0x40..0x7F: ChannelData message
                if (b0 in 0x40..0x7F) {
                    if (bytesRead < 4) continue
                    val chan = recvWireBuffer.getShort(0)
                    if (chan != channelNumber) {
                        // Different channel number, ignore
                        continue
                    }
                    val payloadLen = (recvWireBuffer.getShort(2).toInt() and 0xFFFF).coerceAtMost(bytesRead - 4)
                    for (i in 0 until payloadLen) {
                        buffer.put(i, recvWireBuffer.get(4 + i))
                    }
                    return payloadLen
                }
            }
        }
        @Suppress("UNREACHABLE_CODE")
        return 0
    }

    /**
     * Awaits a STUN control packet from the [controlMailbox] or polls underlying socket directly.
     * Returns bytes read into [buffer], or -1 on timeout.
     */
    suspend fun receiveControl(buffer: BufferView, timeoutMillis: Long): Int {
        val deadline = Clock.System.now().toEpochMilliseconds() + timeoutMillis

        while (Clock.System.now().toEpochMilliseconds() < deadline) {
            val queuedControl = controlMailbox.tryReceive().getOrNull()
            if (queuedControl != null) {
                val len = queuedControl.size.coerceAtMost(buffer.capacity())
                for (i in 0 until len) {
                    buffer.put(i, queuedControl[i])
                }
                return len
            }

            val read = synchronized(recvLock) {
                underlying.receive(recvWireBuffer)
            }
            if (read > 0) {
                val b0 = recvWireBuffer.get(0).toInt() and 0xFF
                if (b0 in 0..3) {
                    val len = read.coerceAtMost(buffer.capacity())
                    for (i in 0 until len) {
                        buffer.put(i, recvWireBuffer.get(i))
                    }
                    return len
                } else if (b0 in 0x40..0x7F) {
                    if (read >= 4) {
                        val chan = recvWireBuffer.getShort(0)
                        if (chan == channelNumber) {
                            val payloadLen = (recvWireBuffer.getShort(2).toInt() and 0xFFFF).coerceAtMost(read - 4)
                            val dataBytes = ByteArray(payloadLen)
                            for (i in 0 until payloadLen) {
                                dataBytes[i] = recvWireBuffer.get(4 + i)
                            }
                            dataMailbox.trySend(dataBytes)
                        }
                    }
                }
            }
            delay(5.milliseconds)
        }
        return -1
    }

    override fun close() {
        controlMailbox.close()
        dataMailbox.close()
        underlying.close()
    }

    override fun receiveBatch(directBuffer: BufferView, outOffsets: IntArray, outLengths: IntArray, maxPackets: Int, slotSize: Int): Int {
        var count = 0
        for (i in 0 until maxPackets) {
            val offset = i * slotSize
            val slice = directBuffer.slice(offset, slotSize)
            val read = receive(slice)
            if (read <= 0) break
            outOffsets[i] = offset
            outLengths[i] = read
            count++
        }
        return count
    }

    override fun sendBatch(directBuffer: BufferView, inOffsets: IntArray, inLengths: IntArray, count: Int): Int {
        var sent = 0
        for (i in 0 until count) {
            val len = inLengths[i]
            if (len > 0) {
                val slice = directBuffer.slice(inOffsets[i], len)
                send(slice)
                sent++
            }
        }
        return sent
    }
}
