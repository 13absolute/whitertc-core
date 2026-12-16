package com.whitertc.server.tun

import java.nio.ByteBuffer
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock

interface TunDevice : AutoCloseable {
    val interfaceName: String
    fun readPacket(targetBuffer: ByteBuffer): Int
    fun writePacket(sourceBuffer: ByteBuffer, length: Int): Int
    fun awaitReadable(timeoutMs: Int = 100): Boolean = false
}

class VirtualLoopbackTun(
    override val interfaceName: String = "vtun0"
) : TunDevice {
    private val inboundQueue = LinkedBlockingQueue<ByteArray>()
    private val outboundQueue = LinkedBlockingQueue<ByteArray>()
    private val packetLock = ReentrantLock()
    private val packetAvailable = packetLock.newCondition()
    @Volatile
    private var closed = false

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

    override fun awaitReadable(timeoutMs: Int): Boolean {
        if (closed || !outboundQueue.isEmpty()) return !closed
        packetLock.lock()
        try {
            if (!closed && outboundQueue.isEmpty()) {
                packetAvailable.await(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } finally {
            packetLock.unlock()
        }
        return !closed && !outboundQueue.isEmpty()
    }

    fun injectOutboundPacket(packet: ByteArray) {
        outboundQueue.offer(packet)
        packetLock.lock()
        try {
            packetAvailable.signalAll()
        } finally {
            packetLock.unlock()
        }
    }

    fun pollInboundPacket(): ByteArray? {
        return inboundQueue.poll()
    }

    override fun close() {
        closed = true
        inboundQueue.clear()
        outboundQueue.clear()
        packetLock.lock()
        try {
            packetAvailable.signalAll()
        } finally {
            packetLock.unlock()
        }
    }
}
