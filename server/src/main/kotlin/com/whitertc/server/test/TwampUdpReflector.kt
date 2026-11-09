package com.whitertc.server.test

import java.net.InetSocketAddress
import java.net.StandardSocketOptions
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.util.concurrent.atomic.AtomicBoolean
import org.slf4j.LoggerFactory

/**
 * TWAMP Light (RFC 5357) UDP Echo Reflector.
 * Reflects incoming test packets immediately back to the client endpoint
 * with zero-allocation steady state for high-precision jitter and loss measurements.
 */
class TwampUdpReflector(
    private val port: Int = 8625
) : AutoCloseable {

    companion object {
        private val logger = LoggerFactory.getLogger(TwampUdpReflector::class.java)
    }

    private val isRunning = AtomicBoolean(false)
    private var channel: DatagramChannel? = null
    private var workerThread: Thread? = null

    fun start() {
        if (!isRunning.compareAndSet(false, true)) return

        try {
            val ch = DatagramChannel.open()
            ch.setOption(StandardSocketOptions.SO_REUSEADDR, true)
            ch.bind(InetSocketAddress(port))
            ch.configureBlocking(true)
            channel = ch

            val t = Thread({
                val buffer = ByteBuffer.allocateDirect(2048)
                logger.info("TWAMP Light UDP Reflector active on 0.0.0.0:{}", port)
                while (isRunning.get()) {
                    try {
                        buffer.clear()
                        val clientAddress = ch.receive(buffer) ?: continue
                        buffer.flip()
                        ch.send(buffer, clientAddress)
                    } catch (e: Exception) {
                        if (isRunning.get()) {
                            logger.debug("TWAMP reflector receive error: {}", e.message)
                        }
                    }
                }
            }, "twamp-reflector")
            t.isDaemon = true
            t.start()
            workerThread = t
        } catch (e: Exception) {
            isRunning.set(false)
            logger.error("Failed to start TWAMP UDP Reflector on port {}: {}", port, e.message)
        }
    }

    override fun close() {
        if (isRunning.compareAndSet(true, false)) {
            try {
                channel?.close()
            } catch (_: Exception) {}
            workerThread?.interrupt()
            logger.info("TWAMP Light UDP Reflector stopped")
        }
    }
}
