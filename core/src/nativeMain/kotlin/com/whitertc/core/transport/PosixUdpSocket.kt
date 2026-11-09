package com.whitertc.core.transport

import kotlinx.cinterop.Arena
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.get
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.pointed
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import com.whitertc.core.buffer.BufferView
import platform.posix.AF_INET
import platform.posix.AF_INET6
import platform.posix.AF_UNSPEC
import platform.posix.F_GETFL
import platform.posix.F_SETFL
import platform.posix.O_NONBLOCK
import platform.posix.POLLIN
import platform.posix.SOCK_DGRAM
import platform.posix.addrinfo
import platform.posix.close
import platform.posix.connect
import platform.posix.fcntl
import platform.posix.freeaddrinfo
import platform.posix.getaddrinfo
import platform.posix.memset
import platform.posix.pollfd
import platform.posix.recv
import platform.posix.send
import platform.posix.socket

@OptIn(ExperimentalForeignApi::class)
internal expect fun posixPoll(fds: CPointer<pollfd>, count: Int, timeoutMs: Int): Int

@OptIn(ExperimentalForeignApi::class)
class PosixUdpSocketChannel(
    val fd: Int,
    override val remoteEndpoint: SocketEndpoint
) : UdpSocketChannel {
    private var closed = false

    override val isOpen: Boolean get() = !closed && fd >= 0
    override val isConnected: Boolean get() = isOpen

    override fun send(buffer: BufferView, offset: Int, length: Int): Int {
        if (!isOpen || length <= 0) return 0
        return buffer.array.usePinned { pinned ->
            val ptr = pinned.addressOf(buffer.offset + offset)
            val sent = send(fd, ptr, length.toULong(), 0)
            if (sent < 0) -1 else sent.toInt()
        }
    }

    override fun receive(buffer: BufferView): Int {
        if (!isOpen) return -1
        return buffer.array.usePinned { pinned ->
            val ptr = pinned.addressOf(buffer.offset)
            val read = recv(fd, ptr, buffer.capacity().toULong(), 0)
            if (read < 0) {
                0
            } else {
                read.toInt()
            }
        }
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

    override fun close() {
        if (!closed) {
            closed = true
            if (fd >= 0) close(fd)
        }
    }
}

@OptIn(ExperimentalForeignApi::class)
class PosixMultiplexer : MultipathSocketMultiplexer {
    override fun selectReadable(channels: List<UdpSocketChannel>, timeoutMs: Long): List<Int> {
        if (channels.isEmpty()) return emptyList()

        val buffered = channels.mapIndexedNotNull { index, ch ->
            if (ch.hasBufferedData) index else null
        }
        if (buffered.isNotEmpty()) return buffered

        val posixChannels = channels.mapIndexedNotNull { index, ch ->
            val posix = ch.unwrapped as? PosixUdpSocketChannel
            if (posix != null && posix.isOpen) index to posix else null
        }
        if (posixChannels.isEmpty()) return emptyList()

        return memScoped {
            val fds = allocArray<pollfd>(posixChannels.size)
            for (i in posixChannels.indices) {
                fds[i].fd = posixChannels[i].second.fd
                fds[i].events = POLLIN.toShort()
                fds[i].revents = 0
            }
            val res = posixPoll(fds, posixChannels.size, timeoutMs.toInt())
            if (res <= 0) return emptyList()

            val readable = mutableListOf<Int>()
            for (i in posixChannels.indices) {
                if ((fds[i].revents.toInt() and POLLIN) != 0) {
                    readable.add(posixChannels[i].first)
                }
            }
            readable
        }
    }

    override fun close() {
        // No resources to close for poll
    }
}

@OptIn(ExperimentalForeignApi::class)
class PosixUdpSocketFactory : UdpSocketFactory {
    override suspend fun createConnectedChannel(
        target: SocketEndpoint,
        preConnect: ((UdpSocketChannel) -> Unit)?
    ): UdpSocketChannel {
        return memScoped {
            val hints = alloc<addrinfo>()
            memset(hints.ptr, 0, kotlinx.cinterop.sizeOf<addrinfo>().toULong())
            hints.ai_family = AF_UNSPEC
            hints.ai_socktype = SOCK_DGRAM

            val result = alloc<kotlinx.cinterop.CPointerVar<addrinfo>>()
            val portStr = target.port.toString()
            val status = getaddrinfo(target.host, portStr, hints.ptr, result.ptr)
            if (status != 0 || result.value == null) {
                error("Failed to resolve host ${target.host}: status=$status")
            }

            var connectedFd = -1
            var curr = result.value
            while (curr != null) {
                val info = curr.pointed
                val fd = socket(info.ai_family, info.ai_socktype, info.ai_protocol)
                if (fd >= 0) {
                    val flags = fcntl(fd, F_GETFL, 0)
                    if (flags >= 0) {
                        fcntl(fd, F_SETFL, flags or O_NONBLOCK)
                    }
                    val wrapper = PosixUdpSocketChannel(fd, target)
                    preConnect?.invoke(wrapper)
                    if (connect(fd, info.ai_addr, info.ai_addrlen) == 0) {
                        connectedFd = fd
                        break
                    }
                    close(fd)
                }
                curr = info.ai_next
            }
            freeaddrinfo(result.value)

            if (connectedFd < 0) {
                error("Failed to connect UDP socket to $target")
            }
            PosixUdpSocketChannel(connectedFd, target)
        }
    }

    override fun createMultiplexer(): MultipathSocketMultiplexer {
        return PosixMultiplexer()
    }
}

actual fun defaultUdpSocketFactory(): UdpSocketFactory = PosixUdpSocketFactory()
