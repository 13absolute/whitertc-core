package com.whitertc.core.transport

import java.io.File
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel

object NativeVectorIo {
    @Volatile
    private var isLoaded = false

    init {
        try {
            // 1. Standard System.loadLibrary (works on Android or if -Djava.library.path is configured)
            System.loadLibrary("whitertc_io")
            isLoaded = true
        } catch (_: Throwable) {
            // 2. Linux JVM: extract bundled resource from classpath or fallback paths
            try {
                val osName = System.getProperty("os.name")?.lowercase() ?: ""
                val osArch = System.getProperty("os.arch")?.lowercase() ?: ""
                if (osName.contains("linux")) {
                    val resourcePath = when {
                        osArch.contains("aarch64") || osArch.contains("arm64") -> "/linux-aarch64/libwhitertc_io.so"
                        else -> "/linux-x86-64/libwhitertc_io.so"
                    }
                    val stream = NativeVectorIo::class.java.getResourceAsStream(resourcePath)
                    if (stream != null) {
                        val tempFile = File.createTempFile("libwhitertc_io_", ".so")
                        tempFile.deleteOnExit()
                        tempFile.outputStream().use { out -> stream.copyTo(out) }
                        System.load(tempFile.absolutePath)
                        isLoaded = true
                    } else {
                        val fallbackPaths = listOf(
                            "/opt/whitertc-client/lib/libwhitertc_io.so",
                            "/usr/local/lib/libwhitertc_io.so",
                            "/tmp/libwhitertc_io.so"
                        )
                        for (p in fallbackPaths) {
                            val f = File(p)
                            if (f.exists()) {
                                System.load(f.absolutePath)
                                isLoaded = true
                                break
                            }
                        }
                    }
                }
            } catch (_: Throwable) {
                isLoaded = false
            }
        }
    }

    fun isAvailable(): Boolean = isLoaded

    fun getSocketFd(channel: DatagramChannel): Int {
        if (!isLoaded || !channel.isOpen) return -1
        return try {
            nativeGetChannelFd(channel)
        } catch (_: Throwable) {
            -1
        }
    }

    external fun nativeRecvMmsg(
        fd: Int,
        directBuf: ByteBuffer,
        outOffsets: IntArray,
        outLengths: IntArray,
        maxPackets: Int,
        slotSize: Int
    ): Int

    external fun nativeSendMmsg(
        fd: Int,
        directBuf: ByteBuffer,
        inOffsets: IntArray,
        inLengths: IntArray,
        count: Int
    ): Int

    external fun nativeWriteTunBatch(
        tunFd: Int,
        directBuf: ByteBuffer,
        inOffsets: IntArray,
        inLengths: IntArray,
        count: Int
    ): Int

    external fun nativeGetFd(fileDescriptor: Any): Int

    external fun nativeGetChannelFd(channel: Any): Int
}
