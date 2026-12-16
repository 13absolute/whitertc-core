package com.whitertc.server.tun

import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle
import java.nio.ByteBuffer

/**
 * Linux TUN Device (/dev/net/tun) Controller for L3 IP packet routing.
 * Uses Java 22+ Foreign Function & Memory (FFM) API for zero-overhead,
 * pure native Linux downcalls without JNA or reflection.
 */
class LinuxTunDevice private constructor(
    val fd: Int,
    override val interfaceName: String
) : TunDevice {

    companion object {
        private const val DEV_NET_TUN = "/dev/net/tun"
        private const val O_RDWR = 0x0002
        private const val O_NONBLOCK = 0x0800
        private const val O_CLOEXEC = 0x80000

        // _IOW('T', 202, int) -> 0x400454CA on Linux x86_64 and aarch64
        private const val TUNSETIFF: Long = 0x400454CAL
        private const val IFF_TUN: Short = 0x0001
        private const val IFF_NO_PI: Short = 0x1000
        private const val EAGAIN = 11
        private const val POLLIN: Short = 0x0001
        private const val POLLERR: Int = 0x0008
        private const val POLLHUP: Int = 0x0010
        private const val POLLNVAL: Int = 0x0020

        private val linker: Linker = Linker.nativeLinker()
        private val stdLib = linker.defaultLookup()

        private val openHandle: MethodHandle = linker.downcallHandle(
            stdLib.find("open").orElseThrow { IllegalStateException("Symbol 'open' not found in libc") },
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT)
        )

        private val ioctlHandle: MethodHandle = linker.downcallHandle(
            stdLib.find("ioctl").orElseThrow { IllegalStateException("Symbol 'ioctl' not found in libc") },
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS)
        )

        private val readHandle: MethodHandle = linker.downcallHandle(
            stdLib.find("read").orElseThrow { IllegalStateException("Symbol 'read' not found in libc") },
            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG)
        )

        private val writeHandle: MethodHandle = linker.downcallHandle(
            stdLib.find("write").orElseThrow { IllegalStateException("Symbol 'write' not found in libc") },
            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG)
        )

        private val closeHandle: MethodHandle = linker.downcallHandle(
            stdLib.find("close").orElseThrow { IllegalStateException("Symbol 'close' not found in libc") },
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT)
        )

        private val pollHandle: MethodHandle = linker.downcallHandle(
            stdLib.find("poll").orElseThrow { IllegalStateException("Symbol 'poll' not found in libc") },
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT)
        )

        private val errnoLocationHandle: MethodHandle = linker.downcallHandle(
            stdLib.find("__errno_location").orElseThrow { IllegalStateException("Symbol '__errno_location' not found in libc") },
            FunctionDescriptor.of(ValueLayout.ADDRESS)
        )

        private fun getErrno(): Int {
            val seg = (errnoLocationHandle.invoke() as MemorySegment).reinterpret(4L)
            return seg.get(ValueLayout.JAVA_INT, 0L)
        }

        /**
         * Opens /dev/net/tun and configures interface with [requestedName].
         */
        fun open(requestedName: String = "tun0"): LinuxTunDevice {
            Arena.ofConfined().use { arena ->
                val pathBytes = (DEV_NET_TUN + "\u0000").toByteArray(Charsets.UTF_8)
                val devPath = arena.allocate(pathBytes.size.toLong())
                for (i in pathBytes.indices) {
                    devPath.set(ValueLayout.JAVA_BYTE, i.toLong(), pathBytes[i])
                }

                val fd = openHandle.invoke(devPath, O_RDWR or O_CLOEXEC) as Int
                if (fd < 0) {
                    val err = getErrno()
                    throw IllegalStateException("Failed to open $DEV_NET_TUN, errno=$err (require root/CAP_NET_ADMIN)")
                }

                // 40-byte struct ifreq on Linux 64-bit
                val ifreq = arena.allocate(40L)

                val nameBytes = requestedName.encodeToByteArray()
                require(nameBytes.size < 16) { "Interface name exceeds IFNAMSIZ (15 chars)" }
                for (i in nameBytes.indices) {
                    ifreq.set(ValueLayout.JAVA_BYTE, i.toLong(), nameBytes[i])
                }

                val flags = (IFF_TUN.toInt() or IFF_NO_PI.toInt()).toShort()
                ifreq.set(ValueLayout.JAVA_SHORT, 16L, flags)

                val res = ioctlHandle.invoke(fd, TUNSETIFF, ifreq) as Int
                if (res < 0) {
                    val err = getErrno()
                    closeHandle.invoke(fd)
                    throw IllegalStateException("Failed ioctl(TUNSETIFF) for $requestedName, errno=$err")
                }

                val nameBuf = ByteArray(16)
                var nameLen = 0
                while (nameLen < 16) {
                    val b = ifreq.get(ValueLayout.JAVA_BYTE, nameLen.toLong())
                    if (b == 0.toByte()) break
                    nameBuf[nameLen] = b
                    nameLen++
                }
                val actualName = String(nameBuf, 0, nameLen, Charsets.UTF_8)
                return LinuxTunDevice(fd, actualName)
            }
        }
    }

    /**
     * Non-blocking read of an L3 IP packet from tun into [targetBuffer].
     * Returns number of bytes read, or 0 if EAGAIN (no packets pending).
     */
    override fun readPacket(targetBuffer: ByteBuffer): Int {
        val count = targetBuffer.remaining().toLong()
        val segment = MemorySegment.ofBuffer(targetBuffer)
        val read = readHandle.invoke(fd, segment, count) as Long
        if (read == 0L) return -1
        if (read < 0) {
            val err = getErrno()
            if (err == EAGAIN) return 0
            if (err == 9 /* EBADF */ || err == 4 /* EINTR */) return -1
            throw IllegalStateException("Error reading from TUN fd=$fd, errno=$err")
        }
        targetBuffer.position(targetBuffer.position() + read.toInt())
        return read.toInt()
    }

    private val writeDirectBuffer = ThreadLocal.withInitial { ByteBuffer.allocateDirect(4096) }
    private val pollFdSegment = ThreadLocal.withInitial { Arena.ofAuto().allocate(8L) }

    override fun awaitReadable(timeoutMs: Int): Boolean {
        val pollfd = pollFdSegment.get()!!
        pollfd.set(ValueLayout.JAVA_INT, 0L, fd)
        pollfd.set(ValueLayout.JAVA_SHORT, 4L, POLLIN)
        pollfd.set(ValueLayout.JAVA_SHORT, 6L, 0.toShort())
        val rc = pollHandle.invoke(pollfd, 1L, timeoutMs) as Int
        if (rc > 0) {
            val revents = pollfd.get(ValueLayout.JAVA_SHORT, 6L).toInt()
            return (revents and (POLLIN.toInt() or POLLERR or POLLHUP or POLLNVAL)) != 0
        }
        return false
    }

    /**
     * Non-blocking write of an L3 IP packet from [sourceBuffer] into tun.
     */
    override fun writePacket(sourceBuffer: ByteBuffer, length: Int): Int {
        val segment = if (sourceBuffer.isDirect) {
            MemorySegment.ofBuffer(sourceBuffer)
        } else {
            val direct = writeDirectBuffer.get()!!
            direct.clear()
            val slice = sourceBuffer.duplicate()
            slice.limit(slice.position() + length)
            direct.put(slice)
            direct.flip()
            MemorySegment.ofBuffer(direct)
        }
        val written = writeHandle.invoke(fd, segment, length.toLong()) as Long
        if (written < 0) {
            val err = getErrno()
            if (err == EAGAIN) return 0
            throw IllegalStateException("Error writing to TUN fd=$fd, errno=$err")
        }
        return written.toInt()
    }

    override fun close() {
        closeHandle.invoke(fd)
    }
}
