package com.whitertc.core.transport

import com.whitertc.core.buffer.BufferView

data class SocketEndpoint(
    val host: String,
    val port: Int
) {
    override fun toString(): String = "$host:$port"
}

/**
 * Platform-independent UDP socket abstraction for Pure Kotlin Multiplatform.
 */
interface UdpSocketChannel : AutoCloseable {
    val isOpen: Boolean
    val isConnected: Boolean
    val remoteEndpoint: SocketEndpoint?

    /**
     * If this channel wraps another underlying channel (e.g. TurnRelayedSocketChannel),
     * returns the innermost raw transport socket channel. Otherwise returns this.
     */
    val unwrapped: UdpSocketChannel get() = this

    /**
     * Returns true if there are in-memory demultiplexed packets ready to be read immediately
     * without querying the OS socket multiplexer.
     */
    val hasBufferedData: Boolean get() = false

    /**
     * Sends packet from [buffer] with given [offset] and [length].
     * Returns number of bytes sent.
     */
    fun send(buffer: BufferView, offset: Int = 0, length: Int = buffer.capacity()): Int

    /**
     * Non-blocking receive into [buffer].
     * Returns number of bytes read, or 0 if no packet available, or -1 on closed socket.
     */
    fun receive(buffer: BufferView): Int

    fun receiveBatch(directBuffer: BufferView, outOffsets: IntArray, outLengths: IntArray, maxPackets: Int, slotSize: Int): Int {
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

    fun sendBatch(directBuffer: BufferView, inOffsets: IntArray, inLengths: IntArray, count: Int): Int {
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

    override fun close()
}

/**
 * Multiplexer for concurrent polling of multiple UDP channels (NIO Selector on JVM, POSIX poll on Native).
 */
interface MultipathSocketMultiplexer : AutoCloseable {
    /**
     * Selects channels that have inbound data ready to read.
     * Returns list of indices in [channels] that are readable.
     */
    fun selectReadable(channels: List<UdpSocketChannel>, timeoutMs: Long): List<Int>

    override fun close()
}

interface UdpSocketFactory {
    suspend fun createConnectedChannel(
        target: SocketEndpoint,
        preConnect: ((UdpSocketChannel) -> Unit)? = null
    ): UdpSocketChannel
    fun createMultiplexer(): MultipathSocketMultiplexer
}

expect fun defaultUdpSocketFactory(): UdpSocketFactory
