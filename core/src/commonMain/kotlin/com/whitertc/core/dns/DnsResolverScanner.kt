package com.whitertc.core.dns

import kotlin.random.Random
import kotlin.time.Clock
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withTimeoutOrNull
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.connectivity.DnsPacketBuilder
import com.whitertc.core.crypto.CryptoProvider
import com.whitertc.core.logging.WhiteLogger
import com.whitertc.core.transport.SocketEndpoint
import com.whitertc.core.transport.UdpSocketFactory
import com.whitertc.core.tun.TunDevice

enum class DnsResolverStatus {
    VERIFIED,
    HIJACKED,
    TRUNCATED,
    REJECTED,
    UNREACHABLE
}

data class DnsResolverCandidate(
    val endpoint: DnsResolverEndpoint,
    val status: DnsResolverStatus,
    val rttMs: Long,
    val ednsPayloadSize: Int
)

/**
 * Cryptographic probe codec (Prism-style HMAC challenge) carried inside a DNS TXT query
 * so the authoritative server can verify end-to-end tunnelability without establishing a full session.
 */
object DnsProbeCodec {
    const val PROBE_SESSION_INDEX: Int = 0x57525052 // "WRPR"
    const val PROBE_FLAG: Int = 0x08
    private const val NONCE_LEN = 8
    private const val TAG_LEN = 8
    private const val QUERY_PAYLOAD_LEN = DnsMuxHeader.HEADER_SIZE + NONCE_LEN + TAG_LEN
    private const val RESPONSE_HEADER_AND_AUTH_LEN = DnsMuxHeader.HEADER_SIZE + NONCE_LEN + TAG_LEN
    // Pad probe responses to test realistic downlink TXT UDP MTU so EDNS/TXT-truncating resolvers fail scan.
    const val PROBE_RESPONSE_BYTES = 800
    const val MIN_VERIFIED_TXT_BYTES = 700
    private const val RESPONSE_DOMAIN_TAG: Byte = 0x01

    fun buildProbePayload(sharedSecret: ByteArray): Pair<ByteArray, ByteArray> {
        val nonce = ByteArray(NONCE_LEN).apply { CryptoProvider.secureRandomBytes(this) }
        val tag = CryptoProvider.hmacSha256(sharedSecret, nonce).copyOf(TAG_LEN)

        val buf = ByteArray(QUERY_PAYLOAD_LEN)
        val header = DnsMuxHeader(
            sessionIndex = PROBE_SESSION_INDEX,
            flags = PROBE_FLAG,
            streamOffset = 0,
            ackOffset = 0,
            recvWindowBytes = DnsWireCodec.EDNS_OPT_PAYLOAD_SIZE
        )
        header.encodeInto(buf, 0)
        nonce.copyInto(buf, DnsMuxHeader.HEADER_SIZE)
        tag.copyInto(buf, DnsMuxHeader.HEADER_SIZE + NONCE_LEN)
        return buf to nonce
    }

    fun isProbeHeader(header: DnsMuxHeader): Boolean =
        header.sessionIndex == PROBE_SESSION_INDEX && (header.flags and PROBE_FLAG) != 0

    fun handleProbeOnServer(queryPayload: ByteArray, sharedSecret: ByteArray): ByteArray? {
        if (queryPayload.size < QUERY_PAYLOAD_LEN) return null
        val header = DnsMuxHeader.decode(queryPayload, 0, queryPayload.size) ?: return null
        if (!isProbeHeader(header)) return null

        val nonce = queryPayload.copyOfRange(DnsMuxHeader.HEADER_SIZE, DnsMuxHeader.HEADER_SIZE + NONCE_LEN)
        val clientTag = queryPayload.copyOfRange(
            DnsMuxHeader.HEADER_SIZE + NONCE_LEN,
            DnsMuxHeader.HEADER_SIZE + NONCE_LEN + TAG_LEN
        )
        val expectedClientTag = CryptoProvider.hmacSha256(sharedSecret, nonce).copyOf(TAG_LEN)
        if (!constantTimeEquals(clientTag, expectedClientTag)) return null

        val respInput = ByteArray(NONCE_LEN + 1)
        nonce.copyInto(respInput, 0)
        respInput[NONCE_LEN] = RESPONSE_DOMAIN_TAG
        val serverTag = CryptoProvider.hmacSha256(sharedSecret, respInput).copyOf(TAG_LEN)

        val out = ByteArray(PROBE_RESPONSE_BYTES)
        val respHeader = DnsMuxHeader(
            sessionIndex = PROBE_SESSION_INDEX,
            flags = PROBE_FLAG,
            streamOffset = 0,
            ackOffset = 0,
            recvWindowBytes = header.recvWindowBytes
        )
        respHeader.encodeInto(out, 0)
        nonce.copyInto(out, DnsMuxHeader.HEADER_SIZE)
        serverTag.copyInto(out, DnsMuxHeader.HEADER_SIZE + NONCE_LEN)
        for (i in RESPONSE_HEADER_AND_AUTH_LEN until out.size) {
            out[i] = ((i * 31) and 0xFF).toByte()
        }
        return out
    }

    fun verifyProbeResponse(
        responseTxt: ByteArray,
        expectedNonce: ByteArray,
        sharedSecret: ByteArray
    ): Boolean {
        if (responseTxt.size < RESPONSE_HEADER_AND_AUTH_LEN) return false
        val header = DnsMuxHeader.decode(responseTxt, 0, responseTxt.size) ?: return false
        if (!isProbeHeader(header)) return false

        val respNonce = responseTxt.copyOfRange(DnsMuxHeader.HEADER_SIZE, DnsMuxHeader.HEADER_SIZE + NONCE_LEN)
        if (!constantTimeEquals(respNonce, expectedNonce)) return false

        val respInput = ByteArray(NONCE_LEN + 1)
        expectedNonce.copyInto(respInput, 0)
        respInput[NONCE_LEN] = RESPONSE_DOMAIN_TAG
        val expectedTag = CryptoProvider.hmacSha256(sharedSecret, respInput).copyOf(TAG_LEN)
        val actualTag = responseTxt.copyOfRange(
            DnsMuxHeader.HEADER_SIZE + NONCE_LEN,
            DnsMuxHeader.HEADER_SIZE + NONCE_LEN + TAG_LEN
        )
        return constantTimeEquals(actualTag, expectedTag)
    }

    private fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }
}

/**
 * Concurrent multiplatform DNS resolver scanner.
 * Filters out transparent hijackers, verifies EDNS0 1232 + TXT delivery to [tunnelDomain],
 * and optionally validates end-to-end HMAC challenge against our authoritative server.
 */
class DnsResolverScanner(
    private val socketFactory: UdpSocketFactory,
    private val tunDevice: TunDevice? = null
) {
    companion object {
        const val DEFAULT_CONCURRENCY = 32
        const val DEFAULT_TIMEOUT_MS = 1800L
        const val DEFAULT_MAX_RESULTS = 48
    }

    suspend fun scan(
        candidates: List<DnsResolverEndpoint>,
        tunnelDomain: DnsDomain,
        sharedSecret: ByteArray?,
        checkHijack: Boolean = true,
        concurrency: Int = DEFAULT_CONCURRENCY,
        timeoutMs: Long = DEFAULT_TIMEOUT_MS,
        maxVerified: Int = DEFAULT_MAX_RESULTS
    ): List<DnsResolverCandidate> = coroutineScope {
        if (candidates.isEmpty()) return@coroutineScope emptyList()
        val semaphore = Semaphore(concurrency.coerceAtLeast(1))
        val uniqueCandidates = candidates.distinct()

        val results = uniqueCandidates.map { endpoint ->
            async {
                semaphore.withPermit {
                    probeSingle(
                        endpoint = endpoint,
                        tunnelDomain = tunnelDomain,
                        sharedSecret = sharedSecret,
                        checkHijack = checkHijack,
                        timeoutMs = timeoutMs
                    )
                }
            }
        }.awaitAll()

        val verified = results
            .filter { it.status == DnsResolverStatus.VERIFIED }
            .sortedWith(compareBy<DnsResolverCandidate> { it.rttMs }.thenByDescending { it.ednsPayloadSize })
            .take(maxVerified)

        WhiteLogger.i("DnsResolverScanner") {
            "Scanned ${uniqueCandidates.size} resolvers -> verified=${verified.size} " +
                "(bestRtt=${verified.firstOrNull()?.rttMs ?: -1}ms)"
        }
        verified
    }

    suspend fun probeSingle(
        endpoint: DnsResolverEndpoint,
        tunnelDomain: DnsDomain,
        sharedSecret: ByteArray?,
        checkHijack: Boolean = true,
        timeoutMs: Long = DEFAULT_TIMEOUT_MS
    ): DnsResolverCandidate {
        val sockEndpoint = SocketEndpoint(endpoint.host, endpoint.port)
        val channel = try {
            socketFactory.createConnectedChannel(sockEndpoint) { ch ->
                tunDevice?.protectSocket(ch)
            }.also { ch ->
                tunDevice?.protectSocket(ch)
            }
        } catch (_: Throwable) {
            return DnsResolverCandidate(endpoint, DnsResolverStatus.UNREACHABLE, timeoutMs, 0)
        }

        try {
            if (checkHijack) {
                val hijackQueryId = Random.nextInt(1, 0x7FFF)
                val nxdDomain = "nxd-${Random.nextInt(100_000, 999_999)}.invalid"
                val nxdPacket = DnsPacketBuilder.buildQuery(nxdDomain, hijackQueryId.toShort())
                val nxdResp = sendAndWaitResponse(channel, nxdPacket, hijackQueryId, (timeoutMs / 2).coerceAtLeast(400L))
                if (nxdResp == null) {
                    return DnsResolverCandidate(endpoint, DnsResolverStatus.UNREACHABLE, timeoutMs, 0)
                }
                if (nxdResp.rcode == DnsResponseCode.NOERROR.wireCode && nxdResp.answerCount > 0) {
                    return DnsResolverCandidate(endpoint, DnsResolverStatus.HIJACKED, timeoutMs, 0)
                }
            }

            val queryId = Random.nextInt(1, 0x7FFF)
            val (payload, expectedNonce) = if (sharedSecret != null) {
                DnsProbeCodec.buildProbePayload(sharedSecret)
            } else {
                val randomMarker = ByteArray(16).apply { Random.nextBytes(this) }
                randomMarker to ByteArray(0)
            }

            val queryBytes = DnsWireCodec.buildTunnelQuery(
                queryId = queryId,
                domain = tunnelDomain,
                payload = payload,
                ednsPayloadSize = DnsWireCodec.EDNS_OPT_PAYLOAD_SIZE
            )

            val startMs = Clock.System.now().toEpochMilliseconds()
            val parsed = sendAndWaitResponse(channel, queryBytes, queryId, timeoutMs)
                ?: return DnsResolverCandidate(endpoint, DnsResolverStatus.UNREACHABLE, timeoutMs, 0)
            val rttMs = (Clock.System.now().toEpochMilliseconds() - startMs).coerceAtLeast(1L)

            if (parsed.truncated) {
                return DnsResolverCandidate(endpoint, DnsResolverStatus.TRUNCATED, rttMs, parsed.ednsPayloadSize)
            }
            if (parsed.rcode == DnsResponseCode.REFUSED.wireCode ||
                parsed.rcode == DnsResponseCode.SERVFAIL.wireCode ||
                parsed.rcode == DnsResponseCode.FORMERR.wireCode
            ) {
                return DnsResolverCandidate(endpoint, DnsResolverStatus.REJECTED, rttMs, parsed.ednsPayloadSize)
            }

            if (sharedSecret != null) {
                val hmacOk = parsed.rcode == DnsResponseCode.NOERROR.wireCode &&
                    DnsProbeCodec.verifyProbeResponse(parsed.txtPayload, expectedNonce, sharedSecret)
                if (!hmacOk) {
                    return DnsResolverCandidate(endpoint, DnsResolverStatus.REJECTED, rttMs, parsed.ednsPayloadSize)
                }
                val status = if (parsed.txtPayload.size >= DnsProbeCodec.MIN_VERIFIED_TXT_BYTES) {
                    DnsResolverStatus.VERIFIED
                } else {
                    DnsResolverStatus.TRUNCATED
                }
                return DnsResolverCandidate(endpoint, status, rttMs, parsed.ednsPayloadSize)
            }

            return DnsResolverCandidate(endpoint, DnsResolverStatus.VERIFIED, rttMs, parsed.ednsPayloadSize)
        } finally {
            runCatching { channel.close() }
        }
    }

    private suspend fun sendAndWaitResponse(
        channel: com.whitertc.core.transport.UdpSocketChannel,
        queryBytes: ByteArray,
        expectedQueryId: Int,
        timeoutMs: Long
    ): DnsResponseParseResult.Valid? = withTimeoutOrNull(timeoutMs) {
        val sendBuf = BufferView.allocate(queryBytes.size)
        sendBuf.putBytes(0, queryBytes)
        channel.send(sendBuf, 0, queryBytes.size)

        val recvBuf = BufferView.allocate(2048)
        val arr = ByteArray(2048)
        val deadlineMs = Clock.System.now().toEpochMilliseconds() + timeoutMs
        while (Clock.System.now().toEpochMilliseconds() < deadlineMs) {
            val read = channel.receive(recvBuf)
            if (read >= DnsWireCodec.DNS_HEADER_SIZE) {
                recvBuf.getBytes(0, arr, 0, read)
                val parsed = DnsWireCodec.parseTunnelResponse(arr, 0, read, expectedQueryId = expectedQueryId)
                if (parsed is DnsResponseParseResult.Valid) {
                    return@withTimeoutOrNull parsed
                }
            }
            delay(10)
        }
        null
    }
}
