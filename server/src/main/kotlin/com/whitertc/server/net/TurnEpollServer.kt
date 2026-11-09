package com.whitertc.server.net

import io.netty.bootstrap.Bootstrap
import io.netty.buffer.PooledByteBufAllocator
import io.netty.channel.Channel
import io.netty.channel.ChannelHandlerContext
import io.netty.channel.ChannelInitializer
import io.netty.channel.ChannelOption
import io.netty.channel.EventLoopGroup
import io.netty.channel.SimpleChannelInboundHandler
import io.netty.channel.epoll.Epoll
import io.netty.channel.epoll.EpollChannelOption
import io.netty.channel.epoll.EpollDatagramChannel
import io.netty.channel.epoll.EpollEventLoopGroup
import io.netty.channel.nio.NioEventLoopGroup
import io.netty.channel.socket.DatagramChannel
import io.netty.channel.socket.DatagramPacket
import io.netty.channel.socket.nio.NioDatagramChannel
import io.netty.channel.unix.UnixChannelOption
import org.slf4j.LoggerFactory
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit

/**
 * High-performance multi-port UDP server using Netty Epoll (recvmmsg / sendmmsg vector batching)
 * on Linux, with transparent fallback to Java NIO for cross-platform development.
 */
class TurnEpollServer(
    val listenPorts: List<Int> = listOf(56000),
    private val workerThreads: Int = Runtime.getRuntime().availableProcessors()
) : AutoCloseable {

    constructor(
        listenPort: Int,
        workerThreads: Int = Runtime.getRuntime().availableProcessors()
    ) : this(listOf(listenPort), workerThreads)

    private val logger = LoggerFactory.getLogger(TurnEpollServer::class.java)
    private val useEpoll: Boolean = Epoll.isAvailable()
    private val group: EventLoopGroup = if (useEpoll) {
        EpollEventLoopGroup(workerThreads)
    } else {
        NioEventLoopGroup(workerThreads)
    }
    private val channels = CopyOnWriteArrayList<Channel>()

    val actualPort: Int
        get() = (channels.firstOrNull()?.localAddress() as? InetSocketAddress)?.port
            ?: listenPorts.first()

    fun start(packetProcessor: (ChannelHandlerContext, DatagramPacket) -> Unit) {
        val channelClass: Class<out DatagramChannel> = if (useEpoll) {
            EpollDatagramChannel::class.java
        } else {
            NioDatagramChannel::class.java
        }

        logger.info("Starting TurnEpollServer on ports $listenPorts using ${if (useEpoll) "Linux Epoll (recvmmsg)" else "NIO"}")

        val bootstrap = Bootstrap()
            .group(group)
            .channel(channelClass)
            .option(ChannelOption.ALLOCATOR, PooledByteBufAllocator.DEFAULT)
            .option(ChannelOption.SO_RCVBUF, 8 * 1024 * 1024)
            .option(ChannelOption.SO_SNDBUF, 8 * 1024 * 1024)

        if (useEpoll) {
            bootstrap.option(UnixChannelOption.SO_REUSEPORT, true)
            // Activates recvmmsg / sendmmsg batching in Netty Epoll:
            bootstrap.option(EpollChannelOption.MAX_DATAGRAM_PAYLOAD_SIZE, 1420)
            bootstrap.option(ChannelOption.MAX_MESSAGES_PER_READ, 64)
        }

        bootstrap.handler(object : ChannelInitializer<DatagramChannel>() {
            override fun initChannel(ch: DatagramChannel) {
                ch.pipeline().addLast(object : SimpleChannelInboundHandler<DatagramPacket>(false) {
                    override fun channelRead0(ctx: ChannelHandlerContext, msg: DatagramPacket) {
                        try {
                            packetProcessor(ctx, msg)
                        } finally {
                            msg.release()
                        }
                    }
                })
            }
        })

        for (port in listenPorts) {
            val primaryCh = bootstrap.bind(InetSocketAddress(port)).sync().channel()
            channels.add(primaryCh)
            val boundPort = (primaryCh.localAddress() as? InetSocketAddress)?.port ?: port

            if (useEpoll && workerThreads > 1) {
                // Bind multiple sockets to the same port across CPU cores (SO_REUSEPORT)
                repeat(workerThreads - 1) {
                    val ch = bootstrap.bind(InetSocketAddress(boundPort)).sync().channel()
                    channels.add(ch)
                }
            }
            logger.info("TurnEpollServer is listening on UDP port $boundPort (SO_REUSEPORT=$useEpoll)")
        }
    }

    override fun close() {
        for (ch in channels) {
            try {
                ch.close().sync()
            } catch (_: Exception) {}
        }
        channels.clear()
        group.shutdownGracefully(0, 50, TimeUnit.MILLISECONDS)
    }
}
