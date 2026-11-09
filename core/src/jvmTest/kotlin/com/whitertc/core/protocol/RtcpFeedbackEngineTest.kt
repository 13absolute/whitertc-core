package com.whitertc.core.protocol

import java.security.SecureRandom
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class RtcpFeedbackEngineTest {

    @Test
    fun testCompoundSrtcpGenerationAndDecryption() {
        val random = SecureRandom()
        val srtpKey = ByteArray(16).also { random.nextBytes(it) }
        val srtpSalt = ByteArray(12).also { random.nextBytes(it) }

        val localSsrc = 0x11223344
        val remoteSsrc = 0x55667788

        val senderEngine = RtcpFeedbackEngine(
            localSsrc = localSsrc,
            remoteSsrc = remoteSsrc,
            rtpClockRateHz = 90_000,
            srtpKey = srtpKey,
            srtpSalt = srtpSalt,
            cname = "test-cname-sender"
        )

        val receiverEngine = RtcpFeedbackEngine(
            localSsrc = remoteSsrc,
            remoteSsrc = localSsrc,
            rtpClockRateHz = 90_000,
            srtpKey = srtpKey,
            srtpSalt = srtpSalt,
            cname = "test-cname-receiver"
        )

        // 1. Simulate sender sending RTP packets and receiver receiving them
        val nowNanos = System.nanoTime()
        for (i in 1..10) {
            senderEngine.onRtpPacketSent(1000)
            receiverEngine.onRtpPacketReceived(
                senderSsrc = localSsrc,
                rtpSeq = i,
                rtpTimestamp = (100_000L + i * 3000L),
                twccSeq = i,
                arrivalNanos = nowNanos + (i * 33_000_000L)
            )
        }

        // 2. Build compound SRTCP from receiver (contains SR + TWCC feedback)
        val srtcpPacket = receiverEngine.buildCompoundSrtcpPacket(
            nowWallMs = System.currentTimeMillis(),
            nowMonoNanos = System.nanoTime(),
            currentRtpTimestamp = 500_000L
        )

        assertNotNull(srtcpPacket)
        assertTrue(srtcpPacket.size >= 76, "Compound SRTCP must include SR (52B) + AEAD tag (16B) + trailer (4B) + TWCC")

        // 3. Demux check: must classify as SRTCP
        assertEquals(Rfc7983PacketType.SRTCP, Rfc7983Demux.classify(srtcpPacket, 0, srtcpPacket.size))

        // 4. Sender decrypts receiver's compound SRTCP
        val success = senderEngine.processInboundSrtcpPacket(srtcpPacket, 0, srtcpPacket.size)
        assertTrue(success, "Sender must successfully decrypt and validate receiver's compound SRTCP")

        // 5. Corrupted packet must fail authentication
        val corrupted = srtcpPacket.copyOf()
        corrupted[15] = (corrupted[15].toInt() xor 0xFF).toByte()
        val corruptedResult = senderEngine.processInboundSrtcpPacket(corrupted, 0, corrupted.size)
        assertTrue(!corruptedResult, "Corrupted SRTCP packet must fail AEAD authentication")
    }
}
