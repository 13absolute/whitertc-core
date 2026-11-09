package com.whitertc.server.webrtc.testing.harness

import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentLinkedQueue
import kotlinx.coroutines.flow.Flow

enum class Direction {
    CLIENT_TO_SERVER,
    SERVER_TO_CLIENT
}

/**
 * Записанный сырой UDP-пакет (ровно те байты, которые видит инспектор ТСПУ после заголовка UDP).
 */
data class CapturedDatagram(
    val timestampNanos: Long,
    val direction: Direction,
    val source: InetSocketAddress,
    val destination: InetSocketAddress,
    val bytes: ByteArray
) {
    val size: Int get() = bytes.size
    val firstByteUnsigned: Int get() = if (bytes.isNotEmpty()) bytes[0].toInt() and 0xFF else -1

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false
        other as CapturedDatagram
        if (timestampNanos != other.timestampNanos) return false
        if (direction != other.direction) return false
        if (source != other.source) return false
        if (destination != other.destination) return false
        if (!bytes.contentEquals(other.bytes)) return false
        return true
    }

    override fun hashCode(): Int {
        var result = timestampNanos.hashCode()
        result = 31 * result + direction.hashCode()
        result = 31 * result + source.hashCode()
        result = 31 * result + destination.hashCode()
        result = 31 * result + bytes.contentHashCode()
        return result
    }
}

/**
 * Потокобезопасный перехватчик трафика для инспекции тестами DPI/ТСПУ.
 */
class PacketCaptureTap {
    private val _packets = ConcurrentLinkedQueue<CapturedDatagram>()
    val packets: List<CapturedDatagram> get() = _packets.toList()

    fun record(
        direction: Direction,
        source: InetSocketAddress,
        destination: InetSocketAddress,
        payload: ByteArray,
        timestampNanos: Long = System.nanoTime()
    ) {
        _packets.add(
            CapturedDatagram(
                timestampNanos = timestampNanos,
                direction = direction,
                source = source,
                destination = destination,
                bytes = payload.copyOf()
            )
        )
    }

    fun clear() = _packets.clear()

    fun clientToServer(): List<CapturedDatagram> =
        _packets.filter { it.direction == Direction.CLIENT_TO_SERVER }

    fun serverToClient(): List<CapturedDatagram> =
        _packets.filter { it.direction == Direction.SERVER_TO_CLIENT }
}

/**
 * Конфигурация сессии для тестирования различных профилей мимикрии и параметров ICE/DTLS.
 */
data class SessionConfig(
    val clientAddress: InetSocketAddress = InetSocketAddress("192.168.1.42", 51820),
    val serverAddress: InetSocketAddress = InetSocketAddress("198.51.100.10", 34780),
    val iceUfragClient: String = "aBcD",
    val icePwdClient: String = "VOkJxbRl1RmTxUk/WvJxBt",
    val iceUfragServer: String = "xYzW",
    val icePwdServer: String = "75C96DDDFC38D194FEDF75986CF962A2",
    val expectedServerCertSha256: ByteArray? = null,
    val expectedClientCertSha256: ByteArray? = null,
    val mtu: Int = 1200,
    val browserProfile: String = "CHROME_129_RANDOMIZED"
)

/**
 * Единый интерфейс-адаптер, который мы реализуем поверх своего протокола.
 */
interface WebRtcMimicProtocolAdapter : AutoCloseable {
    val captureTap: PacketCaptureTap

    /**
     * Запускает полный цикл установки соединения: ICE/STUN -> DTLS Handshake -> переход в SRTP.
     */
    suspend fun establishSession(config: SessionConfig = SessionConfig()): Boolean

    /**
     * Отправляет полезную нагрузку туннеля от клиента к серверу.
     */
    suspend fun sendTunnelDataClientToServer(plaintextData: ByteArray)

    /**
     * Отправляет полезную нагрузку туннеля от сервера к клиенту.
     */
    suspend fun sendTunnelDataServerToClient(plaintextData: ByteArray)

    /**
     * Поток расшифрованных данных, полученных на стороне сервера.
     */
    fun serverReceivedPlaintext(): Flow<ByteArray>

    /**
     * Поток расшифрованных данных, полученных на стороне клиента.
     */
    fun clientReceivedPlaintext(): Flow<ByteArray>

    /**
     * Инжектирует сырую внешнюю UDP-датаграмму напрямую в сокет сервера (для тестов Active Probing, Replay и гонок).
     * Возвращает список ответных UDP-датаграмм сервера (или пустой список при silent drop).
     */
    suspend fun injectRawUdpToServer(
        source: InetSocketAddress,
        rawUdpPayload: ByteArray
    ): List<ByteArray>

    /**
     * Инжектирует сырую внешнюю UDP-датаграмму напрямую в сокет клиента.
     */
    suspend fun injectRawUdpToClient(
        source: InetSocketAddress,
        rawUdpPayload: ByteArray
    ): List<ByteArray>

    /**
     * Инициирует процедуру ICE Restart / смену клиентского порта при блокировке текущего 5-tuple.
     */
    suspend fun triggerIceRestart(newClientAddress: InetSocketAddress): Boolean
}
