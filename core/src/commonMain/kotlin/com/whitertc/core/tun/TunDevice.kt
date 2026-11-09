package com.whitertc.core.tun

import com.whitertc.core.buffer.BufferView
import com.whitertc.core.transport.UdpSocketChannel

/**
 * Platform-independent abstraction of a virtual L3 TUN interface.
 * Used identically on Android (ParcelFileDescriptor wrapper) and Desktop (Linux /dev/net/tun).
 */
interface TunDevice : AutoCloseable {
    val name: String

    /**
     * Reads a raw L3 IP packet (IPv4 or IPv6) from the TUN device into [buffer].
     * Returns the number of bytes read, or -1 on EOF / closed device.
     */
    fun read(buffer: BufferView): Int

    /**
     * Injects a raw L3 IP packet (IPv4 or IPv6) into the host OS networking stack via TUN.
     */
    fun write(buffer: BufferView)
    fun writeBatch(buffers: Array<BufferView>, lengths: IntArray, count: Int): Int {
        var written = 0
        for (i in 0 until count) {
            val len = lengths[i]
            if (len > 0) {
                write(buffers[i].slice(0, len))
                written++
            }
        }
        return written
    }

    /**
     * Marks or binds an outer UDP socket so that traffic does not loop back into the TUN interface.
     * On Android: delegates to VpnService.protect(socket).
     * On Desktop: no-op or SO_BINDTODEVICE.
     */
    fun protectSocket(channel: UdpSocketChannel) = Unit

    /**
     * Called by the tunnel engine once underlay network channels are established and authenticated,
     * immediately before packet pumping workers are started.
     * Platform implementations (e.g. Android VpnService.Builder.establish()) can defer bringing
     * up the OS-level TUN interface and routing until this point to avoid black-holing traffic.
     * Returns true if the device is ready to pump traffic, false otherwise.
     */
    fun onUnderlayReady(): Boolean = true
}
