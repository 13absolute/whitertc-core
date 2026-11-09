package com.whitertc.core.turn

import kotlinx.coroutines.delay
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.transport.TurnRelayedSocketChannel
import com.whitertc.core.transport.UdpSocketChannel
import kotlin.time.Clock
import kotlin.time.Duration.Companion.milliseconds

/**
 * Universal KMP implementation of [TurnTransport] backed by [UdpSocketChannel].
 */
class SocketChannelTurnTransport(
    private val channel: UdpSocketChannel
) : TurnTransport {
    override suspend fun send(buffer: BufferView, length: Int) {
        if (channel is TurnRelayedSocketChannel) {
            channel.sendControl(buffer, offset = 0, length = length)
        } else {
            channel.send(buffer, offset = 0, length = length)
        }
    }

    override suspend fun receive(buffer: BufferView, timeoutMillis: Long): Int {
        if (channel is TurnRelayedSocketChannel) {
            return channel.receiveControl(buffer, timeoutMillis)
        }
        val deadline = Clock.System.now().toEpochMilliseconds() + timeoutMillis
        while (Clock.System.now().toEpochMilliseconds() < deadline) {
            val bytes = channel.receive(buffer)
            if (bytes > 0) return bytes
            delay(5.milliseconds)
        }
        return -1
    }

    override fun close() {
        channel.close()
    }
}
