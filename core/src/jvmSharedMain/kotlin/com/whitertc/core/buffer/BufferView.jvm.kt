package com.whitertc.core.buffer

import java.nio.ByteBuffer

actual class BufferView(val nioBuffer: ByteBuffer) {
    actual fun capacity(): Int = nioBuffer.capacity()
    actual fun get(index: Int): Byte = nioBuffer.get(index)
    actual fun put(index: Int, b: Byte): BufferView {
        nioBuffer.put(index, b)
        return this
    }
    actual fun getShort(index: Int): Short = nioBuffer.getShort(index)
    actual fun putShort(index: Int, value: Short): BufferView {
        nioBuffer.putShort(index, value)
        return this
    }
    actual fun getInt(index: Int): Int = nioBuffer.getInt(index)
    actual fun putInt(index: Int, value: Int): BufferView {
        nioBuffer.putInt(index, value)
        return this
    }
    actual fun getLong(index: Int): Long = nioBuffer.getLong(index)
    actual fun putLong(index: Int, value: Long): BufferView {
        nioBuffer.putLong(index, value)
        return this
    }
    actual fun getBytes(index: Int, dst: ByteArray, offset: Int, length: Int) {
        val dup = nioBuffer.duplicate()
        dup.limit(dup.capacity())
        dup.position(index)
        dup.get(dst, offset, length)
    }
    actual fun putBytes(index: Int, src: ByteArray, offset: Int, length: Int): BufferView {
        val dup = nioBuffer.duplicate()
        dup.limit(dup.capacity())
        dup.position(index)
        dup.put(src, offset, length)
        return this
    }
    actual fun copyTo(target: BufferView, targetOffset: Int, sourceOffset: Int, length: Int) {
        if (length <= 0) return
        val srcDup = nioBuffer.duplicate()
        srcDup.position(sourceOffset)
        srcDup.limit(sourceOffset + length)
        val dstDup = target.nioBuffer.duplicate()
        dstDup.position(targetOffset)
        dstDup.put(srcDup)
    }
    actual fun toByteArray(): ByteArray {
        val bytes = ByteArray(capacity())
        getBytes(0, bytes, 0, bytes.size)
        return bytes
    }
    actual fun slice(offset: Int, length: Int): BufferView {
        val dup = nioBuffer.duplicate()
        dup.position(offset)
        dup.limit(offset + length)
        return BufferView(dup.slice())
    }

    actual companion object {
        actual fun allocate(capacity: Int): BufferView = BufferView(ByteBuffer.allocate(capacity))
        actual fun allocateDirect(capacity: Int): BufferView = BufferView(ByteBuffer.allocateDirect(capacity))
        actual fun wrap(bytes: ByteArray, offset: Int, length: Int): BufferView =
            BufferView(ByteBuffer.wrap(bytes, offset, length))
    }
}

fun ByteBuffer.asBufferView(): BufferView = BufferView(this)

fun BufferView.remaining(): Int = capacity()
val BufferView.remaining: Int get() = capacity()
