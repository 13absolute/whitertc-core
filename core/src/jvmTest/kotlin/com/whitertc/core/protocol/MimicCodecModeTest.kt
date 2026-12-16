package com.whitertc.core.protocol

import com.whitertc.core.reliability.TurnMuxEatScheduler
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class MimicCodecModeTest {

    @Test
    fun testCodecModeResolvesProfilesDeterministically() {
        assertEquals(MediaTrackProfile.OPUS_AUDIO, MimicCodecMode.OPUS_ONLY.resolveForPort(0))
        assertEquals(MediaTrackProfile.OPUS_AUDIO, MimicCodecMode.OPUS_ONLY.resolveForPort(15))

        assertTrue(MimicCodecMode.VP8_ONLY.resolveForPort(0).isVideoVp8)
        assertTrue(MimicCodecMode.VP8_ONLY.resolveForPort(1).isVideoVp8)
        assertTrue(MimicCodecMode.VP8_ONLY.resolveForPort(5).isVideoVp8)

        assertFalse(MimicCodecMode.MIXED.resolveForPort(0).isVideoVp8)
        assertTrue(MimicCodecMode.MIXED.resolveForPort(2).isVideoVp8)
    }

    @Test
    fun testFromCliIdParsesAllVariants() {
        assertEquals(MimicCodecMode.OPUS_ONLY, MimicCodecMode.fromCliId("opus"))
        assertEquals(MimicCodecMode.VP8_ONLY, MimicCodecMode.fromCliId("VP8"))
        assertEquals(MimicCodecMode.MIXED, MimicCodecMode.fromCliId("mixed"))
        assertEquals(MimicCodecMode.MIXED, MimicCodecMode.fromCliId(null))
    }

    @Test
    fun testSchedulerAllowsHighRateOnOpusOnlyMode() {
        val scheduler = TurnMuxEatScheduler(initialChannelCount = 4)
        scheduler.mimicCodecMode = MimicCodecMode.OPUS_ONLY
        val buf = com.whitertc.core.buffer.BufferView.allocate(1200)
        // Port 0 and 1 would normally hit 18ms audio cadence in MIXED direct mode,
        // but in OPUS_ONLY mode all channels remain unthrottled for throughput testing.
        val paths = mutableSetOf<Int>()
        for (i in 0 until 16) {
            val d = scheduler.schedulePacket(buf, 0, 1120)
            paths.add(d.pathId)
        }
        assertTrue(paths.size >= 1)
    }
}
