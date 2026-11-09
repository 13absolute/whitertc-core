package com.whitertc.core.transport

import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.turn.SocketChannelTurnTransport

class TurnRelayedSocketChannelTest {

    class MockUdpChannel : UdpSocketChannel {
        override val isOpen: Boolean = true
        override val isConnected: Boolean = true
        override val remoteEndpoint: SocketEndpoint = SocketEndpoint("127.0.0.1", 3478)

        val sentPackets = ConcurrentLinkedQueue<ByteArray>()
        val inboundPackets = ConcurrentLinkedQueue<ByteArray>()

        override fun send(buffer: BufferView, offset: Int, length: Int): Int {
            val copy = ByteArray(length)
            for (i in 0 until length) {
                copy[i] = buffer.get(offset + i)
            }
            sentPackets.add(copy)
            return length
        }

        override fun receive(buffer: BufferView): Int {
            val next = inboundPackets.poll() ?: return 0
            val len = next.size.coerceAtMost(buffer.capacity())
            for (i in 0 until len) {
                buffer.put(i, next[i])
            }
            return len
        }

        override fun close() {}
    }

    @Test
    fun testSendEncapsulatesChannelData() {
        val mock = MockUdpChannel()
        val chanNumber: Short = 0x4002.toShort()
        val relayed = TurnRelayedSocketChannel(mock, channelNumber = chanNumber)

        val payload = BufferView.allocate(100)
        for (i in 0 until 100) payload.put(i, (i + 1).toByte())

        val sent = relayed.send(payload, offset = 0, length = 100)
        assertEquals(100, sent)

        val wirePkt = mock.sentPackets.poll()
        assertTrue(wirePkt != null, "Must have transmitted to underlying channel")
        assertEquals(104, wirePkt.size, "Wire packet must be 4-byte header + 100 payload")

        // Byte 0..1: Channel number (0x4002)
        assertEquals(0x40.toByte(), wirePkt[0])
        assertEquals(0x02.toByte(), wirePkt[1])
        // Byte 2..3: Length (100 = 0x0064)
        assertEquals(0x00.toByte(), wirePkt[2])
        assertEquals(0x64.toByte(), wirePkt[3])

        for (i in 0 until 100) {
            assertEquals((i + 1).toByte(), wirePkt[4 + i])
        }
    }

    @Test
    fun testReceiveDecapsulatesChannelData() {
        val mock = MockUdpChannel()
        val chanNumber: Short = 0x4001.toShort()
        val relayed = TurnRelayedSocketChannel(mock, channelNumber = chanNumber)

        val wirePkt = ByteArray(104)
        wirePkt[0] = 0x40
        wirePkt[1] = 0x01
        wirePkt[2] = 0x00
        wirePkt[3] = 0x64
        for (i in 0 until 100) {
            wirePkt[4 + i] = (i + 10).toByte()
        }
        mock.inboundPackets.add(wirePkt)

        val recvBuf = BufferView.allocate(256)
        val read = relayed.receive(recvBuf)
        assertEquals(100, read)
        for (i in 0 until 100) {
            assertEquals((i + 10).toByte(), recvBuf.get(i))
        }
    }

    @Test
    fun testReceiveDemuxesStunToControlMailbox() = runTest {
        val mock = MockUdpChannel()
        val relayed = TurnRelayedSocketChannel(mock, channelNumber = 0x4001.toShort())

        // 1. Create a STUN packet (first byte 0x00)
        val stunPkt = BufferView.allocate(32)
        val txId = ByteArray(12) { 0x77.toByte() }
        val stunLen = StunCodec.createBindingRequest(txId, stunPkt)
        val stunBytes = ByteArray(stunLen) { stunPkt.get(it) }

        // 2. Put STUN packet into mock channel
        mock.inboundPackets.add(stunBytes)

        // 3. Worker calls receive() - it must NOT return STUN as data
        val dataBuf = BufferView.allocate(256)
        val dataRead = relayed.receive(dataBuf)
        assertEquals(0, dataRead, "receive() must filter out STUN control packets and return 0 data bytes")

        // 4. Turn client calls receiveControl() - it must receive the exact STUN packet
        val controlBuf = BufferView.allocate(256)
        val controlRead = relayed.receiveControl(controlBuf, timeoutMillis = 1000L)
        assertEquals(stunLen, controlRead)

        val decoded = StunCodec.decodeMessage(controlBuf, 0, controlRead)
        assertTrue(decoded != null)
        assertEquals(StunCodec.BINDING_REQUEST, decoded.messageType)
        assertTrue(decoded.transactionId.contentEquals(txId))
    }

    @Test
    fun testSendControlTransmitsRawStunWithoutHeader() {
        val mock = MockUdpChannel()
        val relayed = TurnRelayedSocketChannel(mock, channelNumber = 0x4001.toShort())

        val stunPkt = BufferView.allocate(32)
        val txId = ByteArray(12) { 0x99.toByte() }
        val stunLen = StunCodec.createBindingRequest(txId, stunPkt)

        val sent = relayed.sendControl(stunPkt, offset = 0, length = stunLen)
        assertEquals(stunLen, sent)

        val wire = mock.sentPackets.poll()
        assertTrue(wire != null)
        assertEquals(stunLen, wire.size, "sendControl must not add ChannelData header")
        assertEquals(0x00.toByte(), wire[0], "First byte must be STUN message type 0x00")
    }

    @Test
    fun testSocketChannelTurnTransportIntegration() = runTest {
        val mock = MockUdpChannel()
        val relayed = TurnRelayedSocketChannel(mock, channelNumber = 0x4001.toShort())
        val transport = SocketChannelTurnTransport(relayed)

        // Send control via transport
        val sendBuf = BufferView.allocate(20)
        for (i in 0 until 20) sendBuf.put(i, (i + 5).toByte())
        transport.send(sendBuf, 20)

        val wire = mock.sentPackets.poll()
        assertTrue(wire != null)
        assertEquals(20, wire.size)
        assertEquals(5.toByte(), wire[0])

        // Receive control via transport
        val mockResp = ByteArray(24) { (it + 1).toByte() }
        mockResp[0] = 0x01 // STUN first byte in 0..3
        mock.inboundPackets.add(mockResp)

        val recvBuf = BufferView.allocate(64)
        val read = transport.receive(recvBuf, timeoutMillis = 1000L)
        assertEquals(24, read)
        assertEquals(0x01.toByte(), recvBuf.get(0))
    }
}
