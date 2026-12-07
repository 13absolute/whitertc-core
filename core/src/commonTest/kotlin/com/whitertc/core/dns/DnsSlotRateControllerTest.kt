package com.whitertc.core.dns

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DnsSlotRateControllerTest {

    @Test
    fun isolatedRandomLossDoesNotCollapseStartupOrCruiseRate() {
        val cc = DnsSlotRateController(slotId = 0, initialRttMs = 150L, startedAtSec = 0.0)
        var t = 0.02
        repeat(35) {
            cc.onDispatched()
            cc.onResponse(t, 0.15, DnsResponseCode.NOERROR.wireCode, tcEmpty = false, edeCode = DnsResponseParseResult.NO_EDE, sentTag = cc.state)
            t += 1.0 / cc.rateQps
        }
        val rateBefore = cc.rateQps
        assertTrue(rateBefore > DnsSlotRateController.R_INIT)

        // Two isolated losses (<3 consecutive, <8% in window) must be ignored for rate_hi/target
        assertNull(cc.onLoss(t, cc.state))
        assertNull(cc.onLoss(t + 0.01, cc.state))
        assertEquals(rateBefore, cc.rateQps)
        assertTrue(cc.state != SlotCcState.DRAIN)
    }

    @Test
    fun threeConsecutiveLossesOrEmptyTcTriggerPolicerCliffAndDrain() {
        val cc = DnsSlotRateController(slotId = 1, initialRttMs = 150L, startedAtSec = 0.0)
        var t = 0.2
        repeat(30) {
            cc.onResponse(t, 0.15, DnsResponseCode.NOERROR.wireCode, tcEmpty = false, edeCode = DnsResponseParseResult.NO_EDE, sentTag = cc.state)
            t += 0.01
        }
        val rateAtPeak = cc.rateQps

        cc.onLoss(t + 0.01, cc.state)
        cc.onLoss(t + 0.02, cc.state)
        cc.onLoss(t + 0.03, cc.state)

        assertEquals(SlotCcState.DRAIN, cc.state)
        assertTrue(cc.targetRate < rateAtPeak)

        // Tail loss while already in DRAIN must not self-ratchet targetRate further down
        val targetDuringDrain = cc.targetRate
        cc.onLoss(t + 0.04, SlotCcState.CRUISE)
        assertEquals(targetDuringDrain, cc.targetRate)
    }

    @Test
    fun nxdomainRequestsImmediateReplacementAndServfailEntersQuarantine() {
        val ccNx = DnsSlotRateController(slotId = 2, initialRttMs = 150L, startedAtSec = 0.0)
        val nxOutcome = ccNx.onResponse(0.2, 0.15, DnsResponseCode.NXDOMAIN.wireCode, tcEmpty = false, edeCode = DnsResponseParseResult.NO_EDE, sentTag = SlotCcState.STARTUP)
        assertNotNull(nxOutcome)
        assertTrue(nxOutcome.replaceSlot)
        assertEquals(SlotCcState.QUARANTINE, ccNx.state)

        val ccSf = DnsSlotRateController(slotId = 3, initialRttMs = 150L, startedAtSec = 0.0)
        assertNull(ccSf.onResponse(0.2, 0.15, DnsResponseCode.SERVFAIL.wireCode, tcEmpty = false, edeCode = 22, sentTag = SlotCcState.STARTUP))
        assertNull(ccSf.onResponse(0.3, 0.15, DnsResponseCode.SERVFAIL.wireCode, tcEmpty = false, edeCode = 22, sentTag = SlotCcState.STARTUP))
        val sfOutcome = ccSf.onResponse(0.4, 0.15, DnsResponseCode.SERVFAIL.wireCode, tcEmpty = false, edeCode = 22, sentTag = SlotCcState.STARTUP)
        assertNotNull(sfOutcome)
        assertEquals(SlotCcState.QUARANTINE, ccSf.state)
    }

    @Test
    fun silentBlackholeTriggersQuarantineWithoutFalselyQuarantiningActiveSlot() {
        val cc = DnsSlotRateController(slotId = 4, initialRttMs = 150L, startedAtSec = 0.0)
        var t = 0.1
        repeat(20) {
            cc.onResponse(t, 0.15, DnsResponseCode.NOERROR.wireCode, tcEmpty = false, edeCode = DnsResponseParseResult.NO_EDE, sentTag = cc.state)
            t += 0.02
        }

        // Simultaneous burst of timeouts at +2.2s silence (single tick / zero spread) must drain & cut rate, NOT quarantine
        val ackAt = t - 0.02
        repeat(12) {
            assertNull(cc.onLoss(ackAt + 2.2, cc.state))
        }
        assertEquals(SlotCcState.DRAIN, cc.state)
        assertTrue(cc.rateHi.isFinite())
        val learnedCeiling = cc.rateHi

        // Sustained silence past >=4.6s with losses spread >=2.2s enters QUARANTINE
        cc.onLoss(ackAt + 3.5, cc.state)
        val outcome = cc.onLoss(ackAt + 4.7, cc.state)
        assertNotNull(outcome)
        assertEquals(SlotCcState.QUARANTINE, cc.state)

        // Exiting quarantine must preserve learned rateHi instead of resetting to infinity
        assertTrue(cc.maybeExitQuarantine(ackAt + 20.0))
        assertEquals(learnedCeiling, cc.rateHi)
        assertTrue(cc.targetRate < learnedCeiling)
    }
}
