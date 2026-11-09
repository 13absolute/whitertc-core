package com.whitertc.server.router

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class TurnDataplaneRtcpJitterTest {

    @Test
    fun testRtcpIntervalJitterDistributionMatchesRfc3550() {
        val intervals = mutableListOf<Long>()
        val nominal = 50L

        // Expected bounds per RFC 3550 Section 6.2 and libwebrtc rtcp_sender.cc:
        // [nominal / 2 .. nominal * 3 / 2] -> [25L .. 75L]
        val expectedMin = 25L
        val expectedMax = 75L

        for (i in 0 until 500) {
            val interval = TurnDataplaneRouter.calculateNextRtcpIntervalMs(nominal)
            intervals.add(interval)
            assertTrue(
                interval in expectedMin..expectedMax,
                "RTCP interval $interval ms must be within [$expectedMin..$expectedMax] for nominal=$nominal ms"
            )
        }

        // Verify statistical entropy:
        val distinctCount = intervals.distinct().size
        assertTrue(
            distinctCount >= 30,
            "RTCP intervals must show randomized jitter distribution; expected >= 30 distinct values in 500 trials, got $distinctCount"
        )

        // Verify mean is approximately centered around nominal
        val average = intervals.average()
        assertTrue(
            average in 45.0..55.0,
            "Average RTCP interval must be centered near nominal ($nominal ms), got $average"
        )
    }

    @Test
    fun testRtcpIntervalClampingForSmallNominal() {
        // Even with small nominal (e.g. 5ms), it must be clamped to safe minimum (>= 5ms)
        for (i in 0 until 100) {
            val interval = TurnDataplaneRouter.calculateNextRtcpIntervalMs(5L)
            assertTrue(interval >= 5L, "Interval must be clamped to safe minimum >= 5ms, got $interval")
        }
    }
}
