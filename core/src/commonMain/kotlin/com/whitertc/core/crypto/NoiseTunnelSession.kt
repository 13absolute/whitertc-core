package com.whitertc.core.crypto

import com.whitertc.core.buffer.BufferView
import com.whitertc.core.concurrency.synchronized
import com.whitertc.core.reliability.AtomicCounter

/**
 * Role of the tunnel endpoint, determining direction of packet encryption and Nonce space.
 */
enum class TunnelRole {
    CLIENT,
    SERVER
}

/**
 * Unidirectional AEAD keys derived via HKDF-SHA256 (RFC 5869) from pre-shared secret.
 */
data class DerivedTunnelKeys(
    val clientWriteKey: ByteArray,
    val serverWriteKey: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DerivedTunnelKeys) return false
        return clientWriteKey.contentEquals(other.clientWriteKey) &&
                serverWriteKey.contentEquals(other.serverWriteKey)
    }

    override fun hashCode(): Int {
        var result = clientWriteKey.contentHashCode()
        result = 31 * result + serverWriteKey.contentHashCode()
        return result
    }
}

/**
 * End-to-End Cryptographic Container for the VPN tunnel:
 * ChaCha20-Poly1305 AEAD with in-place buffer mutation
 * and a 65,536-packet Anti-Replay sliding window (RFC 6479).
 * Pure Kotlin Multiplatform implementation operating on [BufferView].
 */
class NoiseTunnelSession(
    sendKeyBytes: ByteArray,
    recvKeyBytes: ByteArray,
    val sessionIndex: Int,
    val role: TunnelRole = TunnelRole.CLIENT
) {
    private val sendCipher = CryptoProvider.createAeadCipher(sendKeyBytes)
    private val recvCipher = CryptoProvider.createAeadCipher(recvKeyBytes)
    private val sendCounter = AtomicCounter(0L)
    private val lock = Any()

    // 12-byte nonce direction separation (RFC 8439):
    // Uplink (Client -> Server): 0x00
    // Downlink (Server -> Client): 0x80
    private val sendNonceByte: Byte = if (role == TunnelRole.CLIENT) 0x00 else 0x80.toByte()
    private val recvNonceByte: Byte = if (role == TunnelRole.CLIENT) 0x80.toByte() else 0x00

    // Anti-Replay bitmap for 65,536 packets (1024 words * 64 bits = 8 KB RAM)
    // Ensures large multi-channel skew (>30s) across parallel TURN paths is not falsely dropped
    private val replayBitmap = LongArray(REPLAY_WINDOW_WORDS)
    private var highestVerifiedCounter: Long = -1L

    var lastDecryptError: String? = null

    private var sessionResynced: Boolean = false

    fun takeSessionResynced(): Boolean = synchronized(lock) {
        val res = sessionResynced
        sessionResynced = false
        res
    }

    companion object {
        const val HEADER_SIZE = 12 // SessionIndex (4) + Counter (8)
        const val TAG_SIZE = 16    // Poly1305 Auth Tag
        const val CRYPTO_OVERHEAD = HEADER_SIZE + TAG_SIZE

        const val ERR_TOO_SHORT = -1
        const val ERR_REPLAY = -2
        const val ERR_CIPHER = -3

        const val REPLAY_WINDOW_WORDS = 1024 // 1024 * 64 = 65,536 packets
        const val REPLAY_WINDOW_SIZE = REPLAY_WINDOW_WORDS * 64
        const val REPLAY_WINDOW_MASK = (REPLAY_WINDOW_WORDS - 1).toLong()

        const val INFO_CLIENT_TO_SERVER = "whitertc client to server key"
        const val INFO_SERVER_TO_CLIENT = "whitertc server to client key"

        /**
         * Derives unidirectional AEAD keys for client and server from [sharedSecret] via HKDF-SHA256 (RFC 5869).
         */
        fun deriveKeys(sharedSecret: ByteArray, salt: ByteArray? = null): DerivedTunnelKeys {
            val prk = Hkdf.extract(ikm = sharedSecret, salt = salt)
            val clientKey = Hkdf.expand(prk = prk, info = INFO_CLIENT_TO_SERVER.encodeToByteArray(), length = 32)
            val serverKey = Hkdf.expand(prk = prk, info = INFO_SERVER_TO_CLIENT.encodeToByteArray(), length = 32)
            return DerivedTunnelKeys(clientWriteKey = clientKey, serverWriteKey = serverKey)
        }

        /**
         * Constructs a client-side [NoiseTunnelSession]:
         * - Sends (uplink) using [DerivedTunnelKeys.clientWriteKey] with Nonce MSB = 0x00
         * - Receives (downlink) using [DerivedTunnelKeys.serverWriteKey] with Nonce MSB = 0x80
         */
        fun createClient(
            sharedSecret: ByteArray,
            sessionIndex: Int,
            salt: ByteArray? = null
        ): NoiseTunnelSession {
            val keys = deriveKeys(sharedSecret, salt)
            return NoiseTunnelSession(
                sendKeyBytes = keys.clientWriteKey,
                recvKeyBytes = keys.serverWriteKey,
                sessionIndex = sessionIndex,
                role = TunnelRole.CLIENT
            )
        }

        /**
         * Constructs a server-side [NoiseTunnelSession]:
         * - Sends (downlink) using [DerivedTunnelKeys.serverWriteKey] with Nonce MSB = 0x80
         * - Receives (uplink) using [DerivedTunnelKeys.clientWriteKey] with Nonce MSB = 0x00
         */
        fun createServer(
            sharedSecret: ByteArray,
            sessionIndex: Int,
            salt: ByteArray? = null
        ): NoiseTunnelSession {
            val keys = deriveKeys(sharedSecret, salt)
            return NoiseTunnelSession(
                sendKeyBytes = keys.serverWriteKey,
                recvKeyBytes = keys.clientWriteKey,
                sessionIndex = sessionIndex,
                role = TunnelRole.SERVER
            )
        }
    }

    /**
     * Encrypts the L3 packet in-place within [buffer].
     * Expects [payloadLen] bytes starting at [payloadOffset].
     * Writes [HEADER_SIZE] bytes before [payloadOffset] and appends [TAG_SIZE] tag.
     * Returns total size of encrypted frame (12 + payloadLen + 16).
     */
    fun encryptInPlace(
        buffer: BufferView,
        payloadOffset: Int,
        payloadLen: Int
    ): Int = encryptInPlace(buffer, payloadOffset, payloadLen, aadOffset = -1, aadLen = 0)

    fun encryptInPlace(
        buffer: BufferView,
        payloadOffset: Int,
        payloadLen: Int,
        aadOffset: Int,
        aadLen: Int
    ): Int {
        val counter = sendCounter.getAndIncrement()
        val nonce = ByteArray(12)

        // 12-byte nonce (RFC 8439):
        // byte 0 = direction indicator (0x00 = uplink/client, 0x80 = downlink/server)
        // bytes 1..3 = reserved (0)
        // bytes 4..11 = 64-bit Little-Endian counter
        nonce[0] = sendNonceByte
        for (i in 0..7) {
            nonce[4 + i] = ((counter ushr (i * 8)) and 0xFF).toByte()
        }

        val headerOffset = payloadOffset - HEADER_SIZE
        buffer.putInt(headerOffset, sessionIndex)
        buffer.putLong(headerOffset + 4, counter)

        val written = sendCipher.encrypt(
            nonce = nonce,
            buffer = buffer,
            payloadOffset = payloadOffset,
            payloadLen = payloadLen,
            aadOffset = aadOffset,
            aadLen = aadLen
        )
        return HEADER_SIZE + written
    }

    /**
     * Validates anti-replay window and decrypts packet in-place.
     * Returns decrypted plaintext length, or negative error code if packet is replay, forged, or invalid.
     * Error codes: ERR_TOO_SHORT (-1), ERR_REPLAY (-2), ERR_CIPHER (-3).
     */
    fun decryptInPlace(
        buffer: BufferView,
        frameOffset: Int,
        frameLen: Int
    ): Int = decryptInPlace(buffer, frameOffset, frameLen, aadOffset = -1, aadLen = 0)

    fun decryptInPlace(
        buffer: BufferView,
        frameOffset: Int,
        frameLen: Int,
        aadOffset: Int,
        aadLen: Int
    ): Int = synchronized(lock) {
        if (frameLen < CRYPTO_OVERHEAD) {
            lastDecryptError = "Frame too short: frameLen=$frameLen < $CRYPTO_OVERHEAD"
            return ERR_TOO_SHORT
        }
        val counter = buffer.getLong(frameOffset + 4)
        val isCounterValid = isCounterValid(counter)
        val isPotentialReconnect = counter < 32L && highestVerifiedCounter >= 32L

        if (!isCounterValid && !isPotentialReconnect) {
            val diff = highestVerifiedCounter - counter
            lastDecryptError = "Anti-replay drop: counter=$counter, highest=$highestVerifiedCounter, diff=$diff"
            return ERR_REPLAY
        }

        val nonce = ByteArray(12)
        nonce[0] = recvNonceByte
        for (i in 0..7) {
            nonce[4 + i] = ((counter ushr (i * 8)) and 0xFF).toByte()
        }

        return try {
            val plainLen = recvCipher.decrypt(
                nonce = nonce,
                buffer = buffer,
                frameOffset = frameOffset + HEADER_SIZE,
                frameLen = frameLen - HEADER_SIZE,
                aadOffset = aadOffset,
                aadLen = aadLen
            )
            if (isPotentialReconnect && !isCounterValid) {
                // Legitimate reconnect from client or server restart: authenticated successfully with counter < 32
                resetReplayWindow(counter)
                sessionResynced = true
            } else {
                acceptCounter(counter)
            }
            lastDecryptError = null
            plainLen
        } catch (e: Exception) {
            lastDecryptError = "Cipher exception: ${e::class.simpleName}: ${e.message} (counter=$counter)"
            ERR_CIPHER
        }
    }

    fun resetReplayWindow() = resetReplayWindow(-1L)

    /**
     * Authenticates a `counter < 32` reconnect candidate when the transport layer
     * (e.g. DNS stream `streamOffset=0, ackOffset=0`) detects a fresh client session
     * even if the previous session sent fewer than 32 packets.
     */
    fun decryptReconnectCandidate(
        buffer: BufferView,
        frameOffset: Int,
        frameLen: Int
    ): Int = synchronized(lock) {
        if (frameLen < CRYPTO_OVERHEAD) return ERR_TOO_SHORT
        val counter = buffer.getLong(frameOffset + 4)
        if (counter < 0L || counter >= 32L) return ERR_REPLAY

        val nonce = ByteArray(12)
        nonce[0] = recvNonceByte
        for (i in 0..7) {
            nonce[4 + i] = ((counter ushr (i * 8)) and 0xFF).toByte()
        }

        return try {
            val plainLen = recvCipher.decrypt(
                nonce = nonce,
                buffer = buffer,
                frameOffset = frameOffset + HEADER_SIZE,
                frameLen = frameLen - HEADER_SIZE,
                aadOffset = -1,
                aadLen = 0
            )
            resetReplayWindow(counter)
            sessionResynced = true
            lastDecryptError = null
            plainLen
        } catch (e: Exception) {
            lastDecryptError = "Reconnect cipher exception: ${e::class.simpleName}: ${e.message} (counter=$counter)"
            ERR_CIPHER
        }
    }

    fun resetReplayWindow(counter: Long) = synchronized(lock) {
        replayBitmap.fill(0L)
        highestVerifiedCounter = counter
        if (counter >= 0L) {
            val wordIdx = ((counter ushr 6) and REPLAY_WINDOW_MASK).toInt()
            replayBitmap[wordIdx] = 1L shl (counter.toInt() and 63)
        }
    }

    private fun isCounterValid(counter: Long): Boolean {
        if (counter < 0) return false
        if (highestVerifiedCounter < 0L || counter > highestVerifiedCounter) return true
        val diff = highestVerifiedCounter - counter
        if (diff >= REPLAY_WINDOW_SIZE) return false
        val wordIdx = ((counter ushr 6) and REPLAY_WINDOW_MASK).toInt()
        val bitMask = 1L shl (counter.toInt() and 63)
        return (replayBitmap[wordIdx] and bitMask) == 0L
    }

    private fun acceptCounter(counter: Long) {
        if (highestVerifiedCounter < 0L) {
            replayBitmap.fill(0L)
            highestVerifiedCounter = counter
        } else if (counter > highestVerifiedCounter) {
            val shiftWords = ((counter ushr 6) - (highestVerifiedCounter ushr 6)).coerceIn(0L, REPLAY_WINDOW_WORDS.toLong()).toInt()
            for (i in 1..shiftWords) {
                val clearIdx = (((highestVerifiedCounter ushr 6) + i) and REPLAY_WINDOW_MASK).toInt()
                replayBitmap[clearIdx] = 0L
            }
            highestVerifiedCounter = counter
        }
        val wordIdx = ((counter ushr 6) and REPLAY_WINDOW_MASK).toInt()
        replayBitmap[wordIdx] = replayBitmap[wordIdx] or (1L shl (counter.toInt() and 63))
    }
}
