package com.whitertc.core.protocol

/**
 * High-level decrypted SRTP chunk container extracted from WebRTC media stream.
 */
data class DecryptedSrtpChunk(
    val senderSsrc: Int,
    val rtpSeq: Int,
    val rtpTimestamp: Long,
    val twccSeq: Int,
    val marker: Boolean,
    val chunkIndex: Int,
    val totalChunks: Int,
    val slicePayload: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DecryptedSrtpChunk) return false
        return senderSsrc == other.senderSsrc &&
                rtpSeq == other.rtpSeq &&
                rtpTimestamp == other.rtpTimestamp &&
                twccSeq == other.twccSeq &&
                marker == other.marker &&
                chunkIndex == other.chunkIndex &&
                totalChunks == other.totalChunks &&
                slicePayload.contentEquals(other.slicePayload)
    }

    override fun hashCode(): Int {
        var result = senderSsrc
        result = 31 * result + rtpSeq
        result = 31 * result + rtpTimestamp.hashCode()
        result = 31 * result + twccSeq
        result = 31 * result + marker.hashCode()
        result = 31 * result + chunkIndex
        result = 31 * result + totalChunks
        result = 31 * result + slicePayload.contentHashCode()
        return result
    }
}
