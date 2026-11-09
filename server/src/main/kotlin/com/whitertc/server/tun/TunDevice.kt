package com.whitertc.server.tun

import java.nio.ByteBuffer
import java.util.concurrent.LinkedBlockingQueue

interface TunDevice : AutoCloseable {
    val interfaceName: String
    fun readPacket(targetBuffer: ByteBuffer): Int
    fun writePacket(sourceBuffer: ByteBuffer, length: Int): Int
}

class VirtualLoopbackTun(
    override val interfaceName: String = "vtun0"
) : TunDevice {
    private val inboundQueue = LinkedBlockingQueue<ByteArray>()
    private val outboundQueue = LinkedBlockingQueue<ByteArray>()

    override fun readPacket(targetBuffer: ByteBuffer): Int {
        val packet = outboundQueue.poll() ?: return 0
        val len = minOf(packet.size, targetBuffer.remaining())
        targetBuffer.put(packet, 0, len)
        return len
    }

    override fun writePacket(sourceBuffer: ByteBuffer, length: Int): Int {
        val bytes = ByteArray(length)
        val pos = sourceBuffer.position()
        sourceBuffer.get(bytes)
        sourceBuffer.position(pos)
        inboundQueue.offer(bytes)
        return length
    }

    fun injectOutboundPacket(packet: ByteArray) {
        outboundQueue.offer(packet)
    }

    fun pollInboundPacket(): ByteArray? {
        return inboundQueue.poll()
    }

    override fun close() {
        inboundQueue.clear()
        outboundQueue.clear()
    }
}
