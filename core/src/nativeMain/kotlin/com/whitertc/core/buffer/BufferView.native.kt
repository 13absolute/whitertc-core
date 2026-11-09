package com.whitertc.core.buffer

actual class BufferView(
    val array: ByteArray,
    val offset: Int,
    val length: Int
) {
    actual fun capacity(): Int = length

    actual fun get(index: Int): Byte {
        return array[offset + index]
    }

    actual fun put(index: Int, b: Byte): BufferView {
        array[offset + index] = b
        return this
    }

    actual fun getShort(index: Int): Short {
        val base = offset + index
        return (((array[base].toInt() and 0xFF) shl 8) or
                (array[base + 1].toInt() and 0xFF)).toShort()
    }

    actual fun putShort(index: Int, value: Short): BufferView {
        val base = offset + index
        val v = value.toInt()
        array[base] = ((v ushr 8) and 0xFF).toByte()
        array[base + 1] = (v and 0xFF).toByte()
        return this
    }

    actual fun getInt(index: Int): Int {
        val base = offset + index
        return ((array[base].toInt() and 0xFF) shl 24) or
               ((array[base + 1].toInt() and 0xFF) shl 16) or
               ((array[base + 2].toInt() and 0xFF) shl 8) or
               (array[base + 3].toInt() and 0xFF)
    }

    actual fun putInt(index: Int, value: Int): BufferView {
        val base = offset + index
        array[base] = ((value ushr 24) and 0xFF).toByte()
        array[base + 1] = ((value ushr 16) and 0xFF).toByte()
        array[base + 2] = ((value ushr 8) and 0xFF).toByte()
        array[base + 3] = (value and 0xFF).toByte()
        return this
    }

    actual fun getLong(index: Int): Long {
        val base = offset + index
        return ((array[base].toLong() and 0xFFL) shl 56) or
               ((array[base + 1].toLong() and 0xFFL) shl 48) or
               ((array[base + 2].toLong() and 0xFFL) shl 40) or
               ((array[base + 3].toLong() and 0xFFL) shl 32) or
               ((array[base + 4].toLong() and 0xFFL) shl 24) or
               ((array[base + 5].toLong() and 0xFFL) shl 16) or
               ((array[base + 6].toLong() and 0xFFL) shl 8) or
               (array[base + 7].toLong() and 0xFFL)
    }

    actual fun putLong(index: Int, value: Long): BufferView {
        val base = offset + index
        array[base] = ((value ushr 56) and 0xFFL).toByte()
        array[base + 1] = ((value ushr 48) and 0xFFL).toByte()
        array[base + 2] = ((value ushr 40) and 0xFFL).toByte()
        array[base + 3] = ((value ushr 32) and 0xFFL).toByte()
        array[base + 4] = ((value ushr 24) and 0xFFL).toByte()
        array[base + 5] = ((value ushr 16) and 0xFFL).toByte()
        array[base + 6] = ((value ushr 8) and 0xFFL).toByte()
        array[base + 7] = (value and 0xFFL).toByte()
        return this
    }

    actual fun getBytes(index: Int, dst: ByteArray, offset: Int, length: Int) {
        array.copyInto(dst, destinationOffset = offset, startIndex = this.offset + index, endIndex = this.offset + index + length)
    }

    actual fun putBytes(index: Int, src: ByteArray, offset: Int, length: Int): BufferView {
        src.copyInto(array, destinationOffset = this.offset + index, startIndex = offset, endIndex = offset + length)
        return this
    }

    actual fun copyTo(target: BufferView, targetOffset: Int, sourceOffset: Int, length: Int) {
        if (length <= 0) return
        array.copyInto(
            target.array,
            destinationOffset = target.offset + targetOffset,
            startIndex = this.offset + sourceOffset,
            endIndex = this.offset + sourceOffset + length
        )
    }

    actual fun toByteArray(): ByteArray {
        return array.copyOfRange(offset, offset + length)
    }

    actual fun slice(offset: Int, length: Int): BufferView {
        return BufferView(array, this.offset + offset, length)
    }

    actual companion object {
        actual fun allocate(capacity: Int): BufferView = BufferView(ByteArray(capacity), 0, capacity)
        actual fun allocateDirect(capacity: Int): BufferView = BufferView(ByteArray(capacity), 0, capacity)
        actual fun wrap(bytes: ByteArray, offset: Int, length: Int): BufferView = BufferView(bytes, offset, length)
    }
}

fun ByteArray.asBufferView(offset: Int = 0, length: Int = size - offset): BufferView =
    BufferView.wrap(this, offset, length)
