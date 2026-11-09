package com.whitertc.core

import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.protocol.*
import com.whitertc.core.protocol.WebRtcMediaFramer
import com.whitertc.core.transport.SocketEndpoint
import com.whitertc.core.turn.TurnAllocationClient
import com.whitertc.core.turn.TurnCredentials
import com.whitertc.core.turn.TurnTransport

class TurnAllocationClientTest {

    class MockTurnServerTransport : TurnTransport {
        val sentBuffers = ConcurrentLinkedQueue<ByteArray>()
        val responseQueue = ConcurrentLinkedQueue<ByteArray>()

        override suspend fun send(buffer: BufferView, length: Int) {
            val copy = ByteArray(length)
            for (i in 0 until length) {
                copy[i] = buffer.get(i)
            }
            sentBuffers.add(copy)

            // Auto-respond according to RFC 5766 TURN server behavior
            val reqBuf = BufferView.wrap(copy)
            val req = StunCodec.decodeMessage(reqBuf, 0, length) ?: return

            when (req.messageType) {
                StunCodec.ALLOCATE_REQUEST -> {
                    val mi = req.getAttribute(StunCodec.ATTR_MESSAGE_INTEGRITY)
                    if (mi == null) {
                        // 1. Initial allocate -> respond with 401 Unauthorized
                        val respBuf = BufferView.allocate(512)
                        val attrs = listOf(
                            StunCodec.StunAttribute.ErrorCode(401, "Unauthorized"),
                            StunCodec.StunAttribute.Text(StunCodec.ATTR_REALM, "relay.whitertc.internal"),
                            StunCodec.StunAttribute.Text(StunCodec.ATTR_NONCE, "mock-nonce-12345")
                        )
                        val written = StunCodec.encodeMessage(StunCodec.ALLOCATE_ERROR, req.transactionId, attrs, respBuf)
                        val bytes = ByteArray(written)
                        for (i in 0 until written) bytes[i] = respBuf.get(i)
                        responseQueue.add(bytes)
                    } else {
                        // 2. Authenticated allocate -> respond with ALLOCATE_SUCCESS
                        val respBuf = BufferView.allocate(512)
                        val attrs = listOf(
                            StunCodec.StunAttribute.Lifetime(600),
                            StunCodec.StunAttribute.XorSocketAddress(
                                StunCodec.ATTR_XOR_RELAYED_ADDRESS,
                                InetSocketAddress("203.0.113.10", 34780)
                            )
                        )
                        val written = StunCodec.encodeMessage(StunCodec.ALLOCATE_SUCCESS, req.transactionId, attrs, respBuf)
                        val bytes = ByteArray(written)
                        for (i in 0 until written) bytes[i] = respBuf.get(i)
                        responseQueue.add(bytes)
                    }
                }
                StunCodec.CREATE_PERMISSION_REQUEST -> {
                    val respBuf = BufferView.allocate(512)
                    val written = StunCodec.encodeMessage(StunCodec.CREATE_PERMISSION_SUCCESS, req.transactionId, emptyList(), respBuf)
                    val bytes = ByteArray(written)
                    for (i in 0 until written) bytes[i] = respBuf.get(i)
                    responseQueue.add(bytes)
                }
                StunCodec.CHANNEL_BIND_REQUEST -> {
                    val respBuf = BufferView.allocate(512)
                    val written = StunCodec.encodeMessage(StunCodec.CHANNEL_BIND_SUCCESS, req.transactionId, emptyList(), respBuf)
                    val bytes = ByteArray(written)
                    for (i in 0 until written) bytes[i] = respBuf.get(i)
                    responseQueue.add(bytes)
                }
                StunCodec.REFRESH_REQUEST -> {
                    val respBuf = BufferView.allocate(512)
                    val attrs = listOf(StunCodec.StunAttribute.Lifetime(600))
                    val written = StunCodec.encodeMessage(StunCodec.REFRESH_SUCCESS, req.transactionId, attrs, respBuf)
                    val bytes = ByteArray(written)
                    for (i in 0 until written) bytes[i] = respBuf.get(i)
                    responseQueue.add(bytes)
                }
            }
        }

        override suspend fun receive(buffer: BufferView, timeoutMillis: Long): Int {
            val resp = responseQueue.poll() ?: return -1
            for (i in resp.indices) {
                buffer.put(i, resp[i])
            }
            return resp.size
        }

        override fun close() {}
    }

    @Test
    fun testFullTurnAllocationAndChannelBind() = runTest {
        val mockTransport = MockTurnServerTransport()
        val credentials = TurnCredentials(username = "vk_user_test", password = "secret_password")
        val vpsAddress = SocketEndpoint("198.51.100.5", 56000)

        val client = TurnAllocationClient(
            transport = mockTransport,
            credentials = credentials,
            vpsPeerAddress = vpsAddress,
            channelNumber = 0x4001.toShort()
        )

        val result = client.allocateAndBind(requestedLifetimeSeconds = 600L)

        assertEquals(0x4001.toShort(), result.channelNumber)
        assertEquals(600L, result.lifetimeSeconds)
        assertNotNull(result.relayedAddress)
        assertEquals("203.0.113.10", result.relayedAddress.hostString)
        assertEquals(34780, result.relayedAddress.port)

        // Verify sent messages sequence:
        // 1. Initial Allocate
        // 2. Authenticated Allocate
        // 3. Create Permission
        // 4. Channel Bind
        assertEquals(4, mockTransport.sentBuffers.size)

        // Test refresh keepalive
        val refreshOk = client.refresh(lifetimeSeconds = 600L)
        assertTrue(refreshOk)
        assertEquals(5, mockTransport.sentBuffers.size)

        // Test deallocate
        client.deallocate()
        assertEquals(6, mockTransport.sentBuffers.size)
        val deallocBuf = BufferView.wrap(mockTransport.sentBuffers.last())
        val deallocMsg = StunCodec.decodeMessage(deallocBuf)
        assertNotNull(deallocMsg)
        assertEquals(StunCodec.REFRESH_REQUEST, deallocMsg.messageType)
        val lifetimeAttr = deallocMsg.getAttribute(StunCodec.ATTR_LIFETIME) as? StunCodec.StunAttribute.Lifetime
        assertNotNull(lifetimeAttr)
        assertEquals(0L, lifetimeAttr.seconds)
    }

    @Test
    fun testChannelDataDemultiplexingHelper() {
        // ChannelData range: 0x4000..0x7FFF
        assertTrue(StunCodec.isChannelData(0x4001.toShort()))
        assertTrue(StunCodec.isChannelData(0x4000.toShort()))
        assertTrue(StunCodec.isChannelData(0x7FFF.toShort()))

        // STUN control range: 0x0000..0x3FFF
        kotlin.test.assertFalse(StunCodec.isChannelData(0x0001.toShort()))
        kotlin.test.assertFalse(StunCodec.isChannelData(0x0003.toShort()))
        kotlin.test.assertFalse(StunCodec.isChannelData(0x0103.toShort()))
    }

    @Test
    fun testStunBindingProbe() = runTest {
        val mockTransport = MockTurnServerTransport()
        val credentials = TurnCredentials("user", "pass")
        val client = TurnAllocationClient(
            transport = mockTransport,
            credentials = credentials,
            vpsPeerAddress = SocketEndpoint("127.0.0.1", 3478)
        )

        // Enqueue BINDING_SUCCESS response with XOR-PEER-ADDRESS
        val respBuf = BufferView.allocate(256)
        val expectedAddress = InetSocketAddress("198.51.100.45", 54321)
        val written = StunCodec.createBindingSuccess(
            transactionId = ByteArray(12),
            clientAddress = expectedAddress,
            targetBuffer = respBuf,
            includeFingerprint = true
        )
        val copy = ByteArray(written)
        for (i in 0 until written) copy[i] = respBuf.get(i)
        mockTransport.responseQueue.add(copy)

        val probeResult = client.probeBinding()
        assertNotNull(probeResult)
        assertEquals(expectedAddress.hostString, probeResult.hostString)
        assertEquals(expectedAddress.port, probeResult.port)
    }

    @Test
    fun testRefreshStaleNonceRecovery() = runTest {
        val mockTransport = MockTurnServerTransport()
        val credentials = TurnCredentials("user", "pass")
        val client = TurnAllocationClient(
            transport = mockTransport,
            credentials = credentials,
            vpsPeerAddress = SocketEndpoint("127.0.0.1", 3478)
        )

        // Establish initial allocation first
        client.allocateAndBind(600L)

        // 1. Enqueue REFRESH_ERROR with 438 Stale Nonce and a new nonce
        val errBuf = BufferView.allocate(256)
        val errAttrs = listOf(
            StunCodec.StunAttribute.ErrorCode(438, "Stale Nonce"),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_NONCE, "new-rotated-nonce-67890")
        )
        val writtenErr = StunCodec.encodeMessage(StunCodec.REFRESH_ERROR, ByteArray(12), errAttrs, errBuf)
        val errCopy = ByteArray(writtenErr)
        for (i in 0 until writtenErr) errCopy[i] = errBuf.get(i)
        mockTransport.responseQueue.add(errCopy)

        // 2. Enqueue subsequent REFRESH_SUCCESS
        val succBuf = BufferView.allocate(256)
        val succAttrs = listOf(StunCodec.StunAttribute.Lifetime(600L))
        val writtenSucc = StunCodec.encodeMessage(StunCodec.REFRESH_SUCCESS, ByteArray(12), succAttrs, succBuf)
        val succCopy = ByteArray(writtenSucc)
        for (i in 0 until writtenSucc) succCopy[i] = succBuf.get(i)
        mockTransport.responseQueue.add(succCopy)

        // Refresh should automatically handle 438, update nonce, retry, and succeed!
        val refreshOk = client.refresh(600L)
        assertTrue(refreshOk, "Refresh should recover from 438 Stale Nonce")
    }

    @Test
    fun testPeriodicChannelBindSuccess() = runTest {
        val mockTransport = MockTurnServerTransport()
        val credentials = TurnCredentials("user", "pass")
        val client = TurnAllocationClient(
            transport = mockTransport,
            credentials = credentials,
            vpsPeerAddress = SocketEndpoint("127.0.0.1", 3478)
        )

        // Initial allocation
        client.allocateAndBind(600L)

        // Mock CHANNEL_BIND_SUCCESS for periodic refresh
        val succBuf = BufferView.allocate(256)
        val writtenSucc = StunCodec.encodeMessage(StunCodec.CHANNEL_BIND_SUCCESS, ByteArray(12), emptyList(), succBuf)
        val succCopy = ByteArray(writtenSucc)
        for (i in 0 until writtenSucc) succCopy[i] = succBuf.get(i)
        mockTransport.responseQueue.add(succCopy)

        val bindOk = client.bindChannel()
        assertTrue(bindOk, "bindChannel must succeed when server returns CHANNEL_BIND_SUCCESS")
    }

    @Test
    fun testFingerprintAndDataIndicationCodec() {
        val sendBuf = BufferView.allocate(512)
        val sampleData = "HelloWorldSTUNDataPayload".encodeToByteArray()
        val peerAddress = InetSocketAddress("1.2.3.4", 9876)

        // Test createSendIndication
        val sendLen = StunCodec.createSendIndication(
            peerAddress = peerAddress,
            data = sampleData,
            transactionId = ByteArray(12),
            targetBuffer = sendBuf
        )

        val decoded = StunCodec.decodeMessage(sendBuf, 0, sendLen)
        assertNotNull(decoded)
        assertEquals(StunCodec.SEND_INDICATION, decoded.messageType)

        val dataAttr = decoded.getAttribute(StunCodec.ATTR_DATA) as? StunCodec.StunAttribute.Data
        assertNotNull(dataAttr)
        assertTrue(sampleData.contentEquals(dataAttr.data))

        val peerAttr = decoded.getAttribute(StunCodec.ATTR_XOR_PEER_ADDRESS) as? StunCodec.StunAttribute.XorSocketAddress
        assertNotNull(peerAttr)
        assertEquals("1.2.3.4", peerAttr.address.hostString)
        assertEquals(9876, peerAttr.address.port)

        // Test FINGERPRINT encoding & decoding
        val fpBuf = BufferView.allocate(512)
        val attrs = listOf(
            StunCodec.StunAttribute.RequestedAddressFamily(StunCodec.ADDRESS_FAMILY_IPV4),
            StunCodec.StunAttribute.Lifetime(300L)
        )
        val fpLen = StunCodec.encodeMessage(
            messageType = StunCodec.BINDING_REQUEST,
            transactionId = ByteArray(12),
            attributes = attrs,
            targetBuffer = fpBuf,
            includeFingerprint = true
        )

        val decodedFp = StunCodec.decodeMessage(fpBuf, 0, fpLen)
        assertNotNull(decodedFp)
        val fpAttr = decodedFp.getAttribute(StunCodec.ATTR_FINGERPRINT) as? StunCodec.StunAttribute.Fingerprint
        assertNotNull(fpAttr)

        val familyAttr = decodedFp.getAttribute(StunCodec.ATTR_REQUESTED_ADDRESS_FAMILY) as? StunCodec.StunAttribute.RequestedAddressFamily
        assertNotNull(familyAttr)
        assertEquals(StunCodec.ADDRESS_FAMILY_IPV4, familyAttr.family)

        // Test calculateSafeTunnelMtu
        val safeMtu = WebRtcMediaFramer.calculateSafeTunnelMtu(1500)
        assertEquals(1419, safeMtu)
    }
}
