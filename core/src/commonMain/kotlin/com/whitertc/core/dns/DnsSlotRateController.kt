package com.whitertc.core.dns

import kotlin.math.abs
import kotlin.math.ceil
import kotlin.random.Random

enum class SlotCcState(val shortCode: Char) {
    STARTUP('S'),
    DRAIN('D'),
    CRUISE('C'),
    PROBE_UP('P'),
    QUARANTINE('Q')
}

data class SlotResponseOutcome(
    val replaceSlot: Boolean,
    val reason: String
)

/**
 * Per-resolver Policer-Aware BBR (PA-BBR) rate controller.
 *
 * Models each public recursive DNS resolver as an independent rate-limited path with an unknown,
 * time-varying token-bucket policer, distinguishing isolated random drops from policer cliffs,
 * queueing bloat, and explicit RFC 8914 EDE / DNS RCODE signals.
 */
class DnsSlotRateController(
    val slotId: Int,
    initialRttMs: Long,
    private val startedAtSec: Double
) {
    companion object {
        const val R_INIT = 32.0
        const val R_MIN = 8.0
        const val R_MAX = 220.0
        const val STARTUP_SOFT_CAP = 75.0
        const val MAX_SLOT_INFLIGHT = 64
        const val SLOW_RTT_THRESHOLD_SEC = 0.380
        const val STARTUP_GAIN = 1.50
        const val HEADROOM_ETA = 0.90
        const val PROBE_GAIN = 1.25
        const val PROBE_FAST_GAIN = 1.45
        const val CEILING_PROBE_GAIN = 1.10
        const val BETA_CUT = 0.80
        const val RECOVERY_CUT_SILENT_BURST = 0.70
        const val DRAIN_MULT = 0.75
        const val PROBE_DUR_RTTS = 3.5
        const val DRAIN_DUR_RTTS = 2.0
        const val QUARANTINE_INITIAL_SEC = 15.0
        const val QUARANTINE_MAX_SEC = 120.0
        private const val OUTCOME_WINDOW = 40
        private const val RTT_TREND_WINDOW = 20
        private const val MIN_RTT_WINDOW_SEC = 10.0
        private const val INITIAL_PROBE_INTERVAL_SEC = 1.5
        private const val MAX_CEILING_PROBE_INTERVAL_SEC = 10.0
        private const val CONSEC_LOSS_QUARANTINE_THRESHOLD = 8
        private const val CONSEC_LOSS_REPLACE_THRESHOLD = 14
        private const val BLACKHOLE_SILENCE_SEC = 4.6
        private const val BLACKHOLE_SPREAD_SEC = 2.2
        private const val CLIFF_COOLDOWN_SEC = 2.4

        private const val EDE_BLOCKED = 15
        private const val EDE_CENSORED = 16
        private const val EDE_FILTERED = 17
        private const val EDE_PROHIBITED = 18
        private const val EDE_CACHED_ERROR = 13
        private const val EDE_NO_REACHABLE_AUTHORITY = 22
        private const val EDE_NETWORK_ERROR = 23
        private const val EDE_RATE_LIMITED = 31
        private const val EDE_OVER_QUOTA = 32
    }

    var state: SlotCcState = SlotCcState.STARTUP
        private set
    var rateQps: Double = R_INIT
        private set
    var targetRate: Double = R_INIT
        private set
    var rateHi: Double = Double.POSITIVE_INFINITY
        private set
    var srttSec: Double = (initialRttMs.coerceIn(10L, 2000L)) / 1000.0
        private set
    var rttVarSec: Double = (srttSec * 0.25).coerceAtLeast(0.015)
        private set
    var minRtt10s: Double = srttSec
        private set
    private var baselineMinRttSec: Double = srttSec

    private var minRttSetAtSec: Double = startedAtSec
    private var lastAckSec: Double = startedAtSec
    private var firstSilentLossSec: Double = 0.0
    private var cliffCooldownUntilSec: Double = 0.0
    private var stateEnterSec: Double = startedAtSec
    private var nextRoundSec: Double = startedAtSec + srttSec
    private var lastProbeSec: Double = startedAtSec
    private var probeIntervalSec: Double = INITIAL_PROBE_INTERVAL_SEC
    private var fullBw: Double = 0.0
    private var roundsNoGrowth: Int = 0
    private var consecLosses: Int = 0
    private var lossesSinceLastAck: Int = 0
    private var consecServFail: Int = 0
    private var quarantineStrikes: Int = 0
    private var sentInRound: Int = 0
    private var probeSent: Int = 0
    private var probeAcked: Int = 0
    private var probeLost: Int = 0
    private var quarantineUntilSec: Double = 0.0
    private var longTermLossEwma: Double = 0.0

    private val outcomeRing = ArrayDeque<Int>(OUTCOME_WINDOW)
    private val ackTs1s = ArrayDeque<Double>(256)
    private val rttSamples = ArrayDeque<Double>(RTT_TREND_WINDOW)

    fun onDispatched() {
        sentInRound++
        if (state == SlotCcState.PROBE_UP) {
            probeSent++
        }
    }

    fun maxInflight(): Int {
        val propRttSec = minOf(srttSec, maxOf(baselineMinRttSec * 1.40, 0.05))
        val cap = if (baselineMinRttSec > SLOW_RTT_THRESHOLD_SEC) minOf(MAX_SLOT_INFLIGHT, 16) else MAX_SLOT_INFLIGHT
        return ceil(1.50 * effectiveRateQps() * propRttSec).toInt().coerceIn(4, cap)
    }

    private fun effectiveRateMax(): Double = if (baselineMinRttSec <= SLOW_RTT_THRESHOLD_SEC) {
        R_MAX
    } else {
        (R_MAX * (SLOW_RTT_THRESHOLD_SEC / baselineMinRttSec)).coerceIn(R_MIN, 80.0)
    }

    private fun effectiveRateQps(): Double = minOf(rateQps, effectiveRateMax())

    fun nextInterSendNanos(random: Random): Long {
        val jitter = 0.90 + 0.20 * random.nextDouble()
        val intervalSec = (1.0 / maxOf(effectiveRateQps(), R_MIN)) * jitter
        return (intervalSec * 1_000_000_000.0).toLong().coerceAtLeast(1_000_000L)
    }

    fun recentLossRatio(): Double {
        if (outcomeRing.isEmpty()) return 0.0
        var losses = 0
        for (v in outcomeRing) losses += v
        return losses.toDouble() / outcomeRing.size
    }

    /**
     * Persistent loss reputation across DRAIN/cliff resets for Tier-A/B/C ranking.
     */
    fun persistentLossRatio(): Double = maxOf(longTermLossEwma, recentLossRatio() * 0.5)

    fun maybeExitQuarantine(nowSec: Double): Boolean {
        if (state != SlotCcState.QUARANTINE) return true
        if (nowSec < quarantineUntilSec) return false
        val learnedCap = if (rateHi.isFinite()) rateHi * HEADROOM_ETA else 16.0
        targetRate = maxOf(R_MIN, minOf(16.0, learnedCap))
        rateQps = targetRate
        fullBw = 0.0
        roundsNoGrowth = 0
        consecLosses = 0
        lossesSinceLastAck = 0
        firstSilentLossSec = 0.0
        consecServFail = 0
        lastAckSec = nowSec
        outcomeRing.clear()
        enterState(SlotCcState.STARTUP, nowSec)
        return true
    }

    fun maybeExitDrain(nowSec: Double) {
        if (state == SlotCcState.DRAIN && nowSec - stateEnterSec >= DRAIN_DUR_RTTS * srttSec) {
            outcomeRing.clear()
            lastProbeSec = nowSec
            sentInRound = 0
            rateQps = maxOf(R_MIN, targetRate)
            enterState(SlotCcState.CRUISE, nowSec)
        }
    }

    fun onResponse(
        nowSec: Double,
        rttSec: Double,
        rcode: Int,
        tcEmpty: Boolean,
        edeCode: Int,
        sentTag: SlotCcState
    ): SlotResponseOutcome? {
        // 1. Explicit DNS/EDE policy & backoff classification
        if (rcode == DnsResponseCode.NXDOMAIN.wireCode ||
            edeCode == EDE_BLOCKED || edeCode == EDE_CENSORED || edeCode == EDE_FILTERED
        ) {
            enterQuarantine(nowSec)
            return SlotResponseOutcome(replaceSlot = true, reason = "NXDOMAIN/EDE=$edeCode")
        }

        if (rcode == DnsResponseCode.SERVFAIL.wireCode ||
            edeCode == EDE_CACHED_ERROR || edeCode == EDE_NO_REACHABLE_AUTHORITY || edeCode == EDE_NETWORK_ERROR
        ) {
            if (++consecServFail >= 3) {
                enterQuarantine(nowSec)
                val replace = quarantineStrikes >= 3
                return SlotResponseOutcome(replaceSlot = replace, reason = "SERVFAIL/EDE=$edeCode")
            }
            return null
        }

        if (tcEmpty || rcode == DnsResponseCode.REFUSED.wireCode ||
            edeCode == EDE_PROHIBITED || edeCode == EDE_RATE_LIMITED || edeCode == EDE_OVER_QUOTA
        ) {
            if (state != SlotCcState.DRAIN && state != SlotCcState.QUARANTINE) {
                onPolicerCliff(nowSec, explicit = true)
            }
            return null
        }

        if (rcode != DnsResponseCode.NOERROR.wireCode) {
            return null
        }

        // 2. Valid tunnel response: update RTT & 1.0s steady delivery window
        consecLosses = 0
        lossesSinceLastAck = 0
        firstSilentLossSec = 0.0
        consecServFail = 0
        lastAckSec = nowSec
        val clampedRtt = rttSec.coerceIn(0.005, 3.0)
        rttVarSec = 0.75 * rttVarSec + 0.25 * abs(srttSec - clampedRtt)
        srttSec = 0.875 * srttSec + 0.125 * clampedRtt
        updateMinRtt10s(nowSec, clampedRtt)

        ackTs1s.addLast(nowSec)
        while (ackTs1s.isNotEmpty() && nowSec - ackTs1s.first() > 1.0) {
            ackTs1s.removeFirst()
        }
        val windowSpan = minOf(1.0, maxOf(nowSec - startedAtSec, 0.2))
        val steadyDeliv = ackTs1s.size / windowSpan

        pushOutcome(0)
        if (sentTag == SlotCcState.PROBE_UP && state == SlotCcState.PROBE_UP) {
            probeAcked++
        }

        // 3. Queueing-bloat early drain across all active states before packet drops appear
        if ((state == SlotCcState.STARTUP || state == SlotCcState.CRUISE || state == SlotCcState.PROBE_UP) &&
            detectSustainedBloat(srttSec)
        ) {
            targetRate = maxOf(R_MIN, targetRate * 0.90)
            rttSamples.clear()
            enterState(SlotCcState.DRAIN, nowSec)
            return null
        }

        // 4. PA-BBR state transitions
        when (state) {
            SlotCcState.STARTUP -> {
                val learnedCap = if (rateHi.isFinite()) maxOf(R_MIN, rateHi * HEADROOM_ETA) else Double.POSITIVE_INFINITY
                val startupCap = minOf(effectiveRateMax(), STARTUP_SOFT_CAP, learnedCap)
                if (nowSec >= nextRoundSec) {
                    val roundDuration = maxOf(srttSec, 0.05)
                    nextRoundSec = nowSec + roundDuration
                    val expectedRoundPkts = maxOf(2.0, 0.65 * targetRate * roundDuration)
                    val appLimited = sentInRound < expectedRoundPkts
                    sentInRound = 0
                    if (targetRate >= startupCap) {
                        targetRate = startupCap
                        if (!rateHi.isFinite()) {
                            rateHi = maxOf(R_MIN, targetRate / HEADROOM_ETA)
                        }
                        lastProbeSec = nowSec
                        enterState(SlotCcState.CRUISE, nowSec)
                    } else if (appLimited) {
                        // App did not saturate this slot during the round; keep current rate without clamping down
                        roundsNoGrowth = 0
                    } else if (fullBw == 0.0 || steadyDeliv >= 1.10 * fullBw) {
                        fullBw = maxOf(fullBw, steadyDeliv)
                        targetRate = minOf(startupCap, targetRate * STARTUP_GAIN)
                        roundsNoGrowth = 0
                    } else if (++roundsNoGrowth >= 3) {
                        val estHi = maxOf(R_MIN, steadyDeliv)
                        rateHi = if (rateHi.isFinite()) minOf(rateHi, estHi) else estHi
                        targetRate = maxOf(R_MIN, HEADROOM_ETA * rateHi)
                        enterState(SlotCcState.DRAIN, nowSec)
                    }
                }
                rateQps = minOf(startupCap, targetRate)
            }
            SlotCcState.DRAIN -> {
                rateQps = maxOf(R_MIN, targetRate * DRAIN_MULT)
                if (nowSec - stateEnterSec >= DRAIN_DUR_RTTS * srttSec) {
                    outcomeRing.clear() // Flush pre-drain tail losses
                    lastProbeSec = nowSec
                    sentInRound = 0
                    enterState(SlotCcState.CRUISE, nowSec)
                }
            }
            SlotCcState.CRUISE -> {
                rateQps = maxOf(R_MIN, targetRate)
                if (nowSec - lastProbeSec >= probeIntervalSec && recentLossRatio() < 0.04) {
                    probeSent = 0
                    probeAcked = 0
                    probeLost = 0
                    lastProbeSec = nowSec
                    rateQps = if (rateHi.isFinite()) {
                        minOf(effectiveRateMax(), maxOf(targetRate * CEILING_PROBE_GAIN, rateHi * 1.02))
                    } else {
                        val gain = if (targetRate < 90.0) PROBE_FAST_GAIN else PROBE_GAIN
                        minOf(effectiveRateMax(), targetRate * gain)
                    }
                    enterState(SlotCcState.PROBE_UP, nowSec)
                }
            }
            SlotCcState.PROBE_UP -> {
                val probeDur = maxOf(1.10, maxOf(PROBE_DUR_RTTS * srttSec, 8.0 / maxOf(rateQps, R_MIN)))
                val elapsedProbe = nowSec - stateEnterSec
                if (elapsedProbe >= probeDur) {
                    val totalProbe = probeAcked + probeLost
                    val pLoss = probeLost.toDouble() / maxOf(totalProbe, 1)
                    val sendRate = probeSent / elapsedProbe
                    val probedFaster = probeSent >= 12 && sendRate > targetRate * 1.05
                    val saturatedPlateau = probedFaster && steadyDeliv < 0.88 * sendRate
                    if (probeLost >= 3 && pLoss > 0.05) {
                        val observedHi = if (steadyDeliv >= 0.65 * targetRate) {
                            maxOf(R_MIN, minOf(steadyDeliv, targetRate))
                        } else {
                            maxOf(R_MIN, targetRate * 0.90)
                        }
                        rateHi = if (rateHi.isFinite()) minOf(rateHi, observedHi) else observedHi
                        targetRate = maxOf(R_MIN, HEADROOM_ETA * rateHi)
                        probeIntervalSec = minOf(MAX_CEILING_PROBE_INTERVAL_SEC, probeIntervalSec * 1.60)
                    } else if (saturatedPlateau) {
                        val plateauHi = maxOf(R_MIN, steadyDeliv)
                        rateHi = if (rateHi.isFinite()) minOf(rateHi, plateauHi) else plateauHi
                        targetRate = minOf(targetRate, maxOf(R_MIN, HEADROOM_ETA * rateHi))
                        probeIntervalSec = minOf(MAX_CEILING_PROBE_INTERVAL_SEC, probeIntervalSec * 1.60)
                    } else if (probedFaster && probeAcked >= 3) {
                        targetRate = minOf(effectiveRateMax(), minOf(rateQps, maxOf(targetRate, steadyDeliv * 1.05)))
                        if (rateHi.isFinite() && probeLost == 0 && targetRate > HEADROOM_ETA * rateHi) {
                            rateHi = targetRate / HEADROOM_ETA
                        } else if (rateHi.isFinite()) {
                            targetRate = minOf(targetRate, maxOf(R_MIN, HEADROOM_ETA * rateHi))
                        }
                        probeIntervalSec = maxOf(2.0, probeIntervalSec * 0.85)
                    }
                    // If probeLost == 0 && probeAcked < 3 (app-limited), keep targetRate unchanged
                    rateQps = maxOf(R_MIN, targetRate)
                    enterState(SlotCcState.CRUISE, nowSec)
                }
            }
            SlotCcState.QUARANTINE -> {
                maybeExitQuarantine(nowSec)
            }
        }
        return null
    }

    fun onLoss(nowSec: Double, sentTag: SlotCcState): SlotResponseOutcome? {
        consecLosses++
        lossesSinceLastAck++
        if (lossesSinceLastAck == 1 || firstSilentLossSec <= 0.0) {
            firstSilentLossSec = nowSec
        }
        pushOutcome(1)
        if (sentTag == SlotCcState.PROBE_UP && state == SlotCcState.PROBE_UP) {
            probeLost++
        }
        if (state == SlotCcState.QUARANTINE) {
            return null
        }
        if (lossesSinceLastAck >= CONSEC_LOSS_QUARANTINE_THRESHOLD &&
            nowSec - lastAckSec >= BLACKHOLE_SILENCE_SEC &&
            nowSec - firstSilentLossSec >= BLACKHOLE_SPREAD_SEC
        ) {
            val totalSilentLosses = lossesSinceLastAck
            enterQuarantine(nowSec)
            val replace = quarantineStrikes >= 2 || totalSilentLosses >= CONSEC_LOSS_REPLACE_THRESHOLD
            return if (replace) {
                SlotResponseOutcome(replaceSlot = true, reason = "blackhole losses=$totalSilentLosses strikes=$quarantineStrikes")
            } else {
                null
            }
        }
        if (state == SlotCcState.DRAIN || nowSec < cliffCooldownUntilSec) {
            return null
        }

        val n = outcomeRing.size
        var losses = 0
        for (v in outcomeRing) losses += v

        val isCliff = (consecLosses >= 3) || (n >= 15 && losses >= 5 && losses.toDouble() / n >= 0.10)
        if (isCliff) {
            val silentBurst = lossesSinceLastAck >= CONSEC_LOSS_QUARANTINE_THRESHOLD
            onPolicerCliff(nowSec, explicit = false, silentBurst = silentBurst)
            if (targetRate <= R_MIN + 0.5 && losses >= 12) {
                return SlotResponseOutcome(replaceSlot = true, reason = "collapsed rateQps=$rateQps losses=$losses/$n")
            }
        }
        return null
    }

    private fun onPolicerCliff(nowSec: Double, explicit: Boolean, silentBurst: Boolean = false) {
        val windowSpan = minOf(1.0, maxOf(nowSec - startedAtSec, 0.2))
        val steadyDeliv = ackTs1s.size / windowSpan
        val cut = when {
            explicit || silentBurst -> RECOVERY_CUT_SILENT_BURST
            else -> BETA_CUT
        }
        val candidateHi = when (state) {
            SlotCcState.PROBE_UP -> maxOf(
                R_MIN,
                minOf(
                    if (steadyDeliv >= 0.65 * rateQps) steadyDeliv * 1.02 else rateQps * cut,
                    rateQps / PROBE_GAIN / HEADROOM_ETA
                )
            )
            else -> {
                val anchored = if (steadyDeliv >= 0.65 * rateQps) minOf(steadyDeliv, rateQps * cut) else rateQps * cut
                maxOf(R_MIN, anchored)
            }
        }
        rateHi = if (rateHi.isFinite()) minOf(rateHi, candidateHi) else candidateHi
        targetRate = maxOf(R_MIN, HEADROOM_ETA * rateHi)
        probeIntervalSec = if (silentBurst) {
            minOf(MAX_CEILING_PROBE_INTERVAL_SEC, maxOf(probeIntervalSec * 1.60, 4.5))
        } else {
            minOf(MAX_CEILING_PROBE_INTERVAL_SEC, maxOf(2.0, probeIntervalSec * 1.40))
        }
        consecLosses = 0
        outcomeRing.clear()
        cliffCooldownUntilSec = nowSec + CLIFF_COOLDOWN_SEC
        enterState(SlotCcState.DRAIN, nowSec)
    }

    private fun enterQuarantine(nowSec: Double) {
        quarantineStrikes++
        lossesSinceLastAck = 0
        firstSilentLossSec = 0.0
        val shift = (quarantineStrikes - 1).coerceIn(0, 3)
        val duration = (QUARANTINE_INITIAL_SEC * (1 shl shift)).coerceAtMost(QUARANTINE_MAX_SEC)
        quarantineUntilSec = nowSec + duration
        enterState(SlotCcState.QUARANTINE, nowSec)
    }

    private fun enterState(next: SlotCcState, nowSec: Double) {
        state = next
        stateEnterSec = nowSec
    }

    private fun pushOutcome(value: Int) {
        if (outcomeRing.size >= OUTCOME_WINDOW) {
            outcomeRing.removeFirst()
        }
        outcomeRing.addLast(value)
        // Smooth persistent loss EWMA (~100-packet half-life) never cleared on DRAIN
        longTermLossEwma = longTermLossEwma * 0.99 + value.toDouble() * 0.01
    }

    private fun updateMinRtt10s(nowSec: Double, rttSec: Double) {
        if (rttSec < baselineMinRttSec) {
            baselineMinRttSec = rttSec
        }
        if (rttSec < minRtt10s || nowSec - minRttSetAtSec >= MIN_RTT_WINDOW_SEC) {
            minRtt10s = rttSec
            minRttSetAtSec = nowSec
        }
    }

    private fun detectSustainedBloat(smoothedRttSec: Double): Boolean {
        if (rttSamples.size >= RTT_TREND_WINDOW) {
            rttSamples.removeFirst()
        }
        rttSamples.addLast(smoothedRttSec)
        if (rttSamples.size < 12) return false
        if (smoothedRttSec <= 0.280 || (smoothedRttSec - minRtt10s) <= 0.140) return false

        // Simple linear regression slope over the last RTT samples
        val n = rttSamples.size
        val meanX = (n - 1) / 2.0
        var sumY = 0.0
        for (y in rttSamples) sumY += y
        val meanY = sumY / n
        var num = 0.0
        var den = 0.0
        var idx = 0
        for (y in rttSamples) {
            val dx = idx - meanX
            num += dx * (y - meanY)
            den += dx * dx
            idx++
        }
        val slope = if (den > 0.0) num / den else 0.0
        return slope > 0.002
    }
}
