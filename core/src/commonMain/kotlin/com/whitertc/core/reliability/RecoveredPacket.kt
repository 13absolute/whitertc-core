package com.whitertc.core.reliability

import com.whitertc.core.buffer.BufferView

/**
 * Container for a data packet recovered via XOR FEC.
 */
data class RecoveredPacket(
    val seq: Long,
    val bufferView: BufferView
)
