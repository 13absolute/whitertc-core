package com.whitertc.core.buffer

/**
 * High-performance zero-copy buffer abstraction for Pure Kotlin Multiplatform.
 * Supports direct indexed reading and writing of big-endian primitives.
 */
expect class BufferView {
    fun capacity(): Int
    fun get(index: Int): Byte
    fun put(index: Int, b: Byte): BufferView
    fun getShort(index: Int): Short
    fun putShort(index: Int, value: Short): BufferView
    fun getInt(index: Int): Int
    fun putInt(index: Int, value: Int): BufferView
    fun getLong(index: Int): Long
    fun putLong(index: Int, value: Long): BufferView
    fun getBytes(index: Int, dst: ByteArray, offset: Int = 0, length: Int = dst.size)
    fun putBytes(index: Int, src: ByteArray, offset: Int = 0, length: Int = src.size): BufferView
    fun copyTo(target: BufferView, targetOffset: Int = 0, sourceOffset: Int = 0, length: Int = capacity())
    fun toByteArray(): ByteArray
    fun slice(offset: Int, length: Int): BufferView

    companion object {
        fun allocate(capacity: Int): BufferView
        fun allocateDirect(capacity: Int): BufferView
        fun wrap(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size): BufferView
    }
}
