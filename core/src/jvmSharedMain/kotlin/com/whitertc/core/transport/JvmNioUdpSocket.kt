package com.whitertc.core.transport

import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.whitertc.core.buffer.BufferView

open class JvmNioUdpSocketChannel(
    val channel: DatagramChannel,
    override val remoteEndpoint: SocketEndpoint
) : UdpSocketChannel {
    override val isOpen: Boolean get() = channel.isOpen
    override val isConnected: Boolean get() = channel.isConnected

    override fun send(buffer: BufferView, offset: Int, length: Int): Int {
        val nioBuf = buffer.nioBuffer.duplicate()
        nioBuf.position(offset)
        nioBuf.limit(offset + length)
        return channel.write(nioBuf)
    }

    override fun receive(buffer: BufferView): Int {
        val nioBuf = buffer.nioBuffer.duplicate()
        nioBuf.clear()
        val read = try {
            channel.read(nioBuf)
        } catch (_: Exception) {
            -1
        }
        return read
    }

    override fun close() {
        runCatching { channel.close() }
    }

    private var cachedFd: Int = -1
    private var fdChecked: Boolean = false

    private fun getOrInitFd(): Int {
        if (!fdChecked) {
            fdChecked = true
            if (NativeVectorIo.isAvailable() && channel.isOpen) {
                cachedFd = NativeVectorIo.getSocketFd(channel)
            }
        }
        return cachedFd
    }

    override fun receiveBatch(directBuffer: com.whitertc.core.buffer.BufferView, outOffsets: IntArray, outLengths: IntArray, maxPackets: Int, slotSize: Int): Int {
        val fd = getOrInitFd()
        if (fd > 0 && NativeVectorIo.isAvailable()) {
            val nio = directBuffer.nioBuffer
            if (nio.isDirect) {
                val count = NativeVectorIo.nativeRecvMmsg(fd, nio, outOffsets, outLengths, maxPackets, slotSize)
                if (count >= 0) return count
            }
        }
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

    override fun sendBatch(directBuffer: com.whitertc.core.buffer.BufferView, inOffsets: IntArray, inLengths: IntArray, count: Int): Int {
        val fd = getOrInitFd()
        if (fd > 0 && NativeVectorIo.isAvailable()) {
            val nio = directBuffer.nioBuffer
            if (nio.isDirect) {
                val sent = NativeVectorIo.nativeSendMmsg(fd, nio, inOffsets, inLengths, count)
                if (sent >= 0) return sent
            }
        }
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

class JvmNioMultiplexer : MultipathSocketMultiplexer {
    private var selector: Selector? = Selector.open()
    private var lastRegisteredChannels: List<UdpSocketChannel> = emptyList()

    override fun selectReadable(channels: List<UdpSocketChannel>, timeoutMs: Long): List<Int> {
        val sel = selector ?: return emptyList()
        if (channels != lastRegisteredChannels) {
            runCatching { sel.close() }
            val newSel = Selector.open()
            for (i in channels.indices) {
                val realCh = channels[i].unwrapped
                if (realCh is JvmNioUdpSocketChannel && realCh.isOpen && !realCh.channel.isBlocking) {
                    runCatching { realCh.channel.register(newSel, SelectionKey.OP_READ, i) }
                }
            }
            selector = newSel
            lastRegisteredChannels = channels
        }

        // Fast-path: check if any channel already has buffered data in memory
        val bufferedIndices = mutableListOf<Int>()
        for (i in channels.indices) {
            if (channels[i].hasBufferedData) {
                bufferedIndices.add(i)
            }
        }
        if (bufferedIndices.isNotEmpty()) {
            return bufferedIndices
        }

        val activeSel = selector ?: return emptyList()
        val count = try {
            activeSel.select(timeoutMs)
        } catch (_: Exception) {
            0
        }
        if (count <= 0) return emptyList()

        val readableIndices = mutableListOf<Int>()
        val it = activeSel.selectedKeys().iterator()
        while (it.hasNext()) {
            val key = it.next()
            it.remove()
            if (key.isValid && key.isReadable) {
                val idx = key.attachment() as? Int ?: -1
                if (idx in channels.indices && !readableIndices.contains(idx)) {
                    readableIndices.add(idx)
                }
            }
        }
        return readableIndices
    }

    override fun close() {
        runCatching { selector?.close() }
        selector = null
    }
}

class JvmUdpSocketFactory : UdpSocketFactory {
    override suspend fun createConnectedChannel(
        target: SocketEndpoint,
        preConnect: ((UdpSocketChannel) -> Unit)?
    ): UdpSocketChannel = withContext(Dispatchers.IO) {
        val channel = DatagramChannel.open().apply {
            configureBlocking(false)
            socket().reuseAddress = true
            socket().receiveBufferSize = 8 * 1024 * 1024
            socket().sendBufferSize = 8 * 1024 * 1024
        }
        val wrapper = JvmNioUdpSocketChannel(channel, target)
        preConnect?.invoke(wrapper)
        val inetAddr = runCatching { InetAddress.getByName(target.host) }.getOrNull()
        val targetAddr = if (inetAddr != null) {
            InetSocketAddress(inetAddr, target.port)
        } else {
            InetSocketAddress(target.host, target.port)
        }
        channel.connect(targetAddr)
        wrapper
    }

    override fun createMultiplexer(): MultipathSocketMultiplexer {
        return JvmNioMultiplexer()
    }
}

actual fun defaultUdpSocketFactory(): UdpSocketFactory = JvmUdpSocketFactory()
