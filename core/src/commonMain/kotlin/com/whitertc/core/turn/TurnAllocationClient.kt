package com.whitertc.core.turn

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.crypto.CryptoProvider
import com.whitertc.core.protocol.StunCodec
import com.whitertc.core.reliability.AtomicState
import com.whitertc.core.transport.SocketEndpoint

/**
 * Transport abstraction for TURN communication.
 * Enables both production socket execution and fast, isolated unit testing.
 */
interface TurnTransport : AutoCloseable {
    suspend fun send(buffer: BufferView, length: Int)
    suspend fun send(buffer: BufferView) = send(buffer, buffer.capacity())
    suspend fun receive(buffer: BufferView, timeoutMillis: Long): Int
    override fun close()
}

data class TurnCredentials(
    val username: String,
    val password: String
)

data class TurnAllocationResult(
    val relayedAddress: StunCodec.StunAttribute.XorSocketAddress?,
    val channelNumber: Short,
    val lifetimeSeconds: Long
)

class TurnAllocationException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * RFC 5766 / RFC 5389 TURN Signaling Client.
 * Pure Kotlin Multiplatform implementation operating on [BufferView] and [StunCodec].
 * Implements 3-point relay establishment:
 * 1. Initial ALLOCATE_REQUEST -> 401 Unauthorized (extract Realm & Nonce)
 * 2. Authenticated ALLOCATE_REQUEST with MESSAGE-INTEGRITY -> ALLOCATE_SUCCESS
 * 3. CREATE_PERMISSION_REQUEST for VPS peer address -> CREATE_PERMISSION_SUCCESS
 * 4. CHANNEL_BIND_REQUEST for channel 0x4001 -> CHANNEL_BIND_SUCCESS
 * 5. Periodic REFRESH_REQUEST keepalive
 */
class TurnAllocationClient(
    val transport: TurnTransport,
    val credentials: TurnCredentials,
    val vpsPeerAddress: StunCodec.StunAttribute.XorSocketAddress,
    val channelNumber: Short = 0x4001.toShort()
) {
    constructor(
        transport: TurnTransport,
        credentials: TurnCredentials,
        vpsPeerAddress: SocketEndpoint,
        channelNumber: Short = 0x4001.toShort()
    ) : this(
        transport = transport,
        credentials = credentials,
        vpsPeerAddress = StunCodec.StunAttribute.XorSocketAddress(
            attrType = StunCodec.ATTR_XOR_PEER_ADDRESS,
            host = vpsPeerAddress.host,
            port = vpsPeerAddress.port,
            rawIp = ByteArray(0)
        ),
        channelNumber = channelNumber
    )

    private var realm: String? = null
    private var nonce: String? = null
    private var integrityKey: ByteArray? = null
    private val isAllocated = AtomicState(false)

    /**
     * Executes the full RFC 5766 TURN handshake.
     */
    suspend fun allocateAndBind(requestedLifetimeSeconds: Long = 600L): TurnAllocationResult {
        // Step 1: Initial ALLOCATE_REQUEST (without auth, triggers 401 with realm and nonce)
        val txId1 = generateTransactionId()
        val sendBuf = BufferView.allocate(1024)
        val initialAttrs = listOf(
            StunCodec.StunAttribute.Raw(StunCodec.ATTR_REQUESTED_TRANSPORT, byteArrayOf(17, 0, 0, 0)), // UDP
            StunCodec.StunAttribute.Lifetime(requestedLifetimeSeconds)
        )
        val written1 = StunCodec.encodeMessage(
            messageType = StunCodec.ALLOCATE_REQUEST,
            transactionId = txId1,
            attributes = initialAttrs,
            targetBuffer = sendBuf
        )
        transport.send(sendBuf, written1)

        // Receive 401 response
        val recvBuf = BufferView.allocate(2048)
        val bytesRead1 = transport.receive(recvBuf, timeoutMillis = 3000L)
        if (bytesRead1 <= 0) {
            throw TurnAllocationException("Timeout waiting for TURN Allocate 401 response")
        }

        val response1 = StunCodec.decodeMessage(recvBuf, 0, bytesRead1)
            ?: throw TurnAllocationException("Failed to decode STUN message from server")

        if (response1.messageType != StunCodec.ALLOCATE_ERROR) {
            throw TurnAllocationException("Expected ALLOCATE_ERROR (401), got messageType: 0x${response1.messageType.toString(16)}")
        }

        val err = response1.getErrorCode()
        if (err?.first != 401) {
            throw TurnAllocationException("Expected 401 Unauthorized, got: ${err?.first} (${err?.second})")
        }

        val realmText = (response1.getAttribute(StunCodec.ATTR_REALM) as? StunCodec.StunAttribute.Text)?.text
            ?: throw TurnAllocationException("TURN 401 response missing REALM attribute")
        val nonceText = (response1.getAttribute(StunCodec.ATTR_NONCE) as? StunCodec.StunAttribute.Text)?.text
            ?: throw TurnAllocationException("TURN 401 response missing NONCE attribute")

        this.realm = realmText
        this.nonce = nonceText
        val key = StunCodec.computeKey(credentials.username, realmText, credentials.password)
        this.integrityKey = key

        // Step 2: Authenticated ALLOCATE_REQUEST with MESSAGE-INTEGRITY
        val txId2 = generateTransactionId()
        val authAllocateAttrs = listOf(
            StunCodec.StunAttribute.Raw(StunCodec.ATTR_REQUESTED_TRANSPORT, byteArrayOf(17, 0, 0, 0)),
            StunCodec.StunAttribute.Lifetime(requestedLifetimeSeconds),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_USERNAME, credentials.username),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_REALM, realmText),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_NONCE, nonceText)
        )
        val written2 = StunCodec.encodeMessage(
            messageType = StunCodec.ALLOCATE_REQUEST,
            transactionId = txId2,
            attributes = authAllocateAttrs,
            targetBuffer = sendBuf,
            integrityKey = key
        )
        transport.send(sendBuf, written2)

        // Receive ALLOCATE_SUCCESS
        val bytesRead2 = transport.receive(recvBuf, timeoutMillis = 3000L)
        if (bytesRead2 <= 0) {
            throw TurnAllocationException("Timeout waiting for ALLOCATE_SUCCESS")
        }

        val response2 = StunCodec.decodeMessage(recvBuf, 0, bytesRead2)
            ?: throw TurnAllocationException("Failed to decode ALLOCATE response")

        if (response2.messageType != StunCodec.ALLOCATE_SUCCESS) {
            val err2 = response2.getErrorCode()
            throw TurnAllocationException("Allocate failed: ${err2?.first} - ${err2?.second}")
        }

        val relayedAddr = response2.getAttribute(StunCodec.ATTR_XOR_RELAYED_ADDRESS) as? StunCodec.StunAttribute.XorSocketAddress
        val lifetime = (response2.getAttribute(StunCodec.ATTR_LIFETIME) as? StunCodec.StunAttribute.Lifetime)?.seconds
            ?: requestedLifetimeSeconds

        // Step 3: CREATE_PERMISSION_REQUEST for VPS Peer Address
        val txId3 = generateTransactionId()
        val permAttrs = listOf(
            StunCodec.StunAttribute.XorSocketAddress(
                StunCodec.ATTR_XOR_PEER_ADDRESS,
                vpsPeerAddress.host,
                vpsPeerAddress.port,
                vpsPeerAddress.rawIp
            ),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_USERNAME, credentials.username),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_REALM, realmText),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_NONCE, nonceText)
        )
        val written3 = StunCodec.encodeMessage(
            messageType = StunCodec.CREATE_PERMISSION_REQUEST,
            transactionId = txId3,
            attributes = permAttrs,
            targetBuffer = sendBuf,
            integrityKey = key
        )
        transport.send(sendBuf, written3)

        // Receive CREATE_PERMISSION_SUCCESS
        val bytesRead3 = transport.receive(recvBuf, timeoutMillis = 3000L)
        if (bytesRead3 <= 0) {
            throw TurnAllocationException("Timeout waiting for CREATE_PERMISSION_SUCCESS")
        }

        val response3 = StunCodec.decodeMessage(recvBuf, 0, bytesRead3)
            ?: throw TurnAllocationException("Failed to decode CREATE_PERMISSION response")

        if (response3.messageType == StunCodec.CREATE_PERMISSION_ERROR || response3.messageType != StunCodec.CREATE_PERMISSION_SUCCESS) {
            val err3 = response3.getErrorCode()
            throw TurnAllocationException("CreatePermission failed (${response3.messageType}): ${err3?.first} - ${err3?.second}")
        }

        // Step 4: CHANNEL_BIND_REQUEST for channelNumber
        val txId4 = generateTransactionId()
        val bindAttrs = listOf(
            StunCodec.StunAttribute.ChannelNumber(channelNumber),
            StunCodec.StunAttribute.XorSocketAddress(
                StunCodec.ATTR_XOR_PEER_ADDRESS,
                vpsPeerAddress.host,
                vpsPeerAddress.port,
                vpsPeerAddress.rawIp
            ),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_USERNAME, credentials.username),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_REALM, realmText),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_NONCE, nonceText)
        )
        val written4 = StunCodec.encodeMessage(
            messageType = StunCodec.CHANNEL_BIND_REQUEST,
            transactionId = txId4,
            attributes = bindAttrs,
            targetBuffer = sendBuf,
            integrityKey = key
        )
        transport.send(sendBuf, written4)

        // Receive CHANNEL_BIND_SUCCESS
        val bytesRead4 = transport.receive(recvBuf, timeoutMillis = 3000L)
        if (bytesRead4 <= 0) {
            throw TurnAllocationException("Timeout waiting for CHANNEL_BIND_SUCCESS")
        }

        val response4 = StunCodec.decodeMessage(recvBuf, 0, bytesRead4)
            ?: throw TurnAllocationException("Failed to decode CHANNEL_BIND response")

        if (response4.messageType == StunCodec.CHANNEL_BIND_ERROR || response4.messageType != StunCodec.CHANNEL_BIND_SUCCESS) {
            val err4 = response4.getErrorCode()
            throw TurnAllocationException("ChannelBind failed (${response4.messageType}): ${err4?.first} - ${err4?.second}")
        }

        isAllocated.set(true)
        return TurnAllocationResult(
            relayedAddress = relayedAddr,
            channelNumber = channelNumber,
            lifetimeSeconds = lifetime
        )
    }

    /**
     * Refreshes the active allocation via REFRESH_REQUEST.
     * Automatically handles 438 Stale Nonce via REFRESH_ERROR to survive TURN nonce rotations.
     */
    suspend fun refresh(lifetimeSeconds: Long = 600L): Boolean {
        val r = realm ?: return false
        val n = nonce ?: return false
        val key = integrityKey ?: return false

        val txId = generateTransactionId()
        val sendBuf = BufferView.allocate(512)
        val attrs = listOf(
            StunCodec.StunAttribute.Lifetime(lifetimeSeconds),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_USERNAME, credentials.username),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_REALM, r),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_NONCE, n)
        )
        val written = StunCodec.encodeMessage(
            messageType = StunCodec.REFRESH_REQUEST,
            transactionId = txId,
            attributes = attrs,
            targetBuffer = sendBuf,
            integrityKey = key
        )
        transport.send(sendBuf, written)

        val recvBuf = BufferView.allocate(1024)
        val read = transport.receive(recvBuf, timeoutMillis = 2000L)
        if (read <= 0) return false

        val resp = StunCodec.decodeMessage(recvBuf, 0, read) ?: return false
        if (resp.messageType == StunCodec.REFRESH_SUCCESS) {
            return true
        }

        // Handle 438 Stale Nonce in REFRESH_ERROR to survive TURN server nonce rotation
        if (resp.messageType == StunCodec.REFRESH_ERROR) {
            val err = resp.getErrorCode()
            if (err?.first == 438) {
                val newNonce = (resp.getAttribute(StunCodec.ATTR_NONCE) as? StunCodec.StunAttribute.Text)?.text
                if (newNonce != null && newNonce != n) {
                    this.nonce = newNonce
                    return refresh(lifetimeSeconds)
                }
            }
        }

        return false
    }

    /**
     * Probes STUN server connectivity and discovers client's reflexive public address
     * using STUN BINDING_REQUEST (RFC 5389).
     */
    suspend fun probeBinding(timeoutMillis: Long = 2000L): StunCodec.StunAttribute.XorSocketAddress? {
        val txId = generateTransactionId()
        val sendBuf = BufferView.allocate(64)
        val written = StunCodec.createBindingRequest(
            transactionId = txId,
            targetBuffer = sendBuf
        )
        transport.send(sendBuf, written)

        val recvBuf = BufferView.allocate(512)
        val read = transport.receive(recvBuf, timeoutMillis = timeoutMillis)
        if (read <= 0) return null

        val resp = StunCodec.decodeMessage(recvBuf, 0, read) ?: return null
        if (resp.messageType == StunCodec.BINDING_SUCCESS) {
            return (resp.getAttribute(StunCodec.ATTR_XOR_PEER_ADDRESS) as? StunCodec.StunAttribute.XorSocketAddress)
                ?: (resp.getAttribute(StunCodec.ATTR_MAPPED_ADDRESS) as? StunCodec.StunAttribute.XorSocketAddress)
        }
        return null
    }

    /**
     * Sends an explicit RFC 5766 deallocation request (REFRESH with LIFETIME = 0).
     * Releases the allocation immediately on the TURN server without waiting for response.
     */
    suspend fun deallocate() {
        val r = realm ?: return
        val n = nonce ?: return
        val key = integrityKey ?: return
        isAllocated.set(false)

        val txId = generateTransactionId()
        val sendBuf = BufferView.allocate(512)
        val attrs = listOf(
            StunCodec.StunAttribute.Lifetime(0L),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_USERNAME, credentials.username),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_REALM, r),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_NONCE, n)
        )
        val written = StunCodec.encodeMessage(
            messageType = StunCodec.REFRESH_REQUEST,
            transactionId = txId,
            attributes = attrs,
            targetBuffer = sendBuf,
            integrityKey = key
        )
        runCatching {
            transport.send(sendBuf, written)
        }
    }

    /**
     * Refreshes or binds channelNumber via CHANNEL_BIND_REQUEST (RFC 5766 Section 11).
     * Automatically handles 438 Stale Nonce to survive TURN nonce rotations.
     */
    suspend fun bindChannel(channelNumber: Short = this.channelNumber): Boolean {
        val r = realm ?: return false
        val n = nonce ?: return false
        val key = integrityKey ?: return false

        val txId = generateTransactionId()
        val sendBuf = BufferView.allocate(512)
        val bindAttrs = listOf(
            StunCodec.StunAttribute.ChannelNumber(channelNumber),
            StunCodec.StunAttribute.XorSocketAddress(
                StunCodec.ATTR_XOR_PEER_ADDRESS,
                vpsPeerAddress.host,
                vpsPeerAddress.port,
                vpsPeerAddress.rawIp
            ),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_USERNAME, credentials.username),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_REALM, r),
            StunCodec.StunAttribute.Text(StunCodec.ATTR_NONCE, n)
        )
        val written = StunCodec.encodeMessage(
            messageType = StunCodec.CHANNEL_BIND_REQUEST,
            transactionId = txId,
            attributes = bindAttrs,
            targetBuffer = sendBuf,
            integrityKey = key
        )
        transport.send(sendBuf, written)

        val recvBuf = BufferView.allocate(1024)
        val read = transport.receive(recvBuf, timeoutMillis = 2000L)
        if (read <= 0) return false

        val resp = StunCodec.decodeMessage(recvBuf, 0, read) ?: return false
        if (resp.messageType == StunCodec.CHANNEL_BIND_SUCCESS) {
            return true
        }

        // Handle 438 Stale Nonce in CHANNEL_BIND_ERROR
        if (resp.messageType == StunCodec.CHANNEL_BIND_ERROR) {
            val err = resp.getErrorCode()
            if (err?.first == 438) {
                val newNonce = (resp.getAttribute(StunCodec.ATTR_NONCE) as? StunCodec.StunAttribute.Text)?.text
                if (newNonce != null && newNonce != n) {
                    this.nonce = newNonce
                    return bindChannel(channelNumber)
                }
            }
        }

        return false
    }

    /**
     * Starts a periodic background coroutine that calls [refresh] and periodic [bindChannel]
     * matching Chromium WebRTC turn_port.cc:1800 (delay = kTurnPermissionTimeout - 1 min = 240s).
     */
    fun startKeepalive(
        scope: CoroutineScope,
        refreshIntervalSeconds: Long = 60L,
        channelBindIntervalSeconds: Long = 240L
    ): Job {
        return scope.launch {
            var elapsedSeconds = 0L
            while (isActive && isAllocated.get()) {
                delay(refreshIntervalSeconds * 1000L)
                elapsedSeconds += refreshIntervalSeconds
                try {
                    refresh()
                    if (elapsedSeconds >= channelBindIntervalSeconds) {
                        bindChannel()
                        elapsedSeconds = 0L
                    }
                } catch (_: Exception) {
                    // Ignore keepalive transient error, retry on next loop
                }
            }
        }
    }

    private fun generateTransactionId(): ByteArray {
        val bytes = ByteArray(12)
        CryptoProvider.secureRandomBytes(bytes)
        return bytes
    }
}
