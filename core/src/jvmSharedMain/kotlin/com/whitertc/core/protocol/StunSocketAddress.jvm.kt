package com.whitertc.core.protocol

import java.net.InetAddress
import java.net.InetSocketAddress

/**
 * JVM extensions for [StunCodec.StunAttribute.XorSocketAddress] to integrate with [InetSocketAddress].
 */
operator fun StunCodec.StunAttribute.XorSocketAddress.Companion.invoke(
    attrType: Short,
    address: InetSocketAddress
): StunCodec.StunAttribute.XorSocketAddress =
    StunCodec.StunAttribute.XorSocketAddress(
        attrType = attrType,
        host = address.hostString,
        port = address.port,
        rawIp = address.address?.address ?: ByteArray(0)
    )

val StunCodec.StunAttribute.XorSocketAddress.address: InetSocketAddress
    get() = if (rawIp.isNotEmpty()) {
        try {
            InetSocketAddress(InetAddress.getByAddress(rawIp), port)
        } catch (_: Exception) {
            InetSocketAddress(host, port)
        }
    } else {
        InetSocketAddress(host, port)
    }

fun StunCodec.createIceBindingSuccess(
    transactionId: ByteArray,
    clientAddress: InetSocketAddress,
    serverIcePwd: ByteArray,
    targetBuffer: com.whitertc.core.buffer.BufferView,
    offset: Int = 0
): Int = createIceBindingSuccess(
    transactionId = transactionId,
    clientAddress = StunCodec.StunAttribute.XorSocketAddress(StunCodec.ATTR_XOR_MAPPED_ADDRESS, clientAddress),
    serverIcePwd = serverIcePwd,
    targetBuffer = targetBuffer,
    offset = offset
)

fun StunCodec.createIceBindingSuccess(
    transactionId: ByteArray,
    clientAddress: InetSocketAddress,
    serverIcePwd: ByteArray
): ByteArray = createIceBindingSuccess(
    transactionId = transactionId,
    clientAddress = StunCodec.StunAttribute.XorSocketAddress(StunCodec.ATTR_XOR_MAPPED_ADDRESS, clientAddress),
    serverIcePwd = serverIcePwd
)

fun StunCodec.createBindingSuccess(
    transactionId: ByteArray,
    clientAddress: InetSocketAddress,
    targetBuffer: com.whitertc.core.buffer.BufferView,
    offset: Int = 0,
    includeFingerprint: Boolean = false
): Int = createBindingSuccess(
    transactionId = transactionId,
    clientAddress = StunCodec.StunAttribute.XorSocketAddress(StunCodec.ATTR_XOR_MAPPED_ADDRESS, clientAddress),
    targetBuffer = targetBuffer,
    offset = offset,
    includeFingerprint = includeFingerprint
)

fun StunCodec.createDataIndication(
    peerAddress: InetSocketAddress,
    data: ByteArray,
    transactionId: ByteArray = ByteArray(12).apply { com.whitertc.core.crypto.CryptoProvider.secureRandomBytes(this) },
    targetBuffer: com.whitertc.core.buffer.BufferView
): Int {
    val attrs = listOf(
        StunCodec.StunAttribute.XorSocketAddress(StunCodec.ATTR_XOR_PEER_ADDRESS, peerAddress),
        StunCodec.StunAttribute.Data(data)
    )
    return encodeMessage(
        messageType = StunCodec.DATA_INDICATION,
        transactionId = transactionId,
        attributes = attrs,
        targetBuffer = targetBuffer
    )
}

fun StunCodec.createSendIndication(
    peerAddress: InetSocketAddress,
    data: ByteArray,
    transactionId: ByteArray = ByteArray(12).apply { com.whitertc.core.crypto.CryptoProvider.secureRandomBytes(this) },
    targetBuffer: com.whitertc.core.buffer.BufferView
): Int {
    val attrs = listOf(
        StunCodec.StunAttribute.XorSocketAddress(StunCodec.ATTR_XOR_PEER_ADDRESS, peerAddress),
        StunCodec.StunAttribute.Data(data)
    )
    return encodeMessage(
        messageType = StunCodec.SEND_INDICATION,
        transactionId = transactionId,
        attributes = attrs,
        targetBuffer = targetBuffer
    )
}
