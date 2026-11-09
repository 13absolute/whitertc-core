package com.whitertc.core.reliability

/**
 * Adaptive FEC Modes according to TAROT (Towards Optimization-Driven Adaptive FEC Parameter Tuning).
 * Seamlessly adapts 1D/2D Sliding XOR matrix to prevent TCP RTO backoff in LTE/5G.
 * Pure Kotlin Multiplatform implementation.
 */
enum class TarotFecMode(
    val hStep: Int,
    val dStep: Int,
    val overheadPercent: Int
) {
    /** Loss < 2%: FEC disabled, 0% overhead */
    DISABLED(0, 0, 0),

    /** Loss 2–7%: 1D Sliding XOR [H=10], 10% overhead */
    SLIDING_1D(10, 0, 10),

    /** Loss 7–18%: 2D Staggered XOR [H=5, D=7], 34% overhead */
    STAGGERED_2D_STANDARD(5, 7, 34),

    /** Loss > 18%: 2D Staggered XOR [H=3, D=4], 58% overhead */
    STAGGERED_2D_AGGRESSIVE(3, 4, 58);

    companion object {
        fun selectForLoss(lossRatio: Double): TarotFecMode = when {
            lossRatio < 0.02 -> DISABLED
            lossRatio < 0.07 -> SLIDING_1D
            lossRatio < 0.18 -> STAGGERED_2D_STANDARD
            else -> STAGGERED_2D_AGGRESSIVE
        }
    }
}
