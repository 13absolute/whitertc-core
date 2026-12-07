package com.whitertc.server.net

import io.netty.bootstrap.Bootstrap
import io.netty.bootstrap.ServerBootstrap
import io.netty.buffer.ByteBuf
import io.netty.buffer.PooledByteBufAllocator
import io.netty.buffer.Unpooled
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
import io.netty.channel.epoll.EpollServerSocketChannel
import io.netty.channel.nio.NioEventLoopGroup
import io.netty.channel.socket.DatagramChannel
import io.netty.channel.socket.DatagramPacket
import io.netty.channel.socket.SocketChannel
import io.netty.channel.socket.nio.NioDatagramChannel
import io.netty.channel.socket.nio.NioServerSocketChannel
import io.netty.channel.unix.UnixChannelOption
import io.netty.handler.codec.LengthFieldBasedFrameDecoder
import io.netty.handler.codec.LengthFieldPrepender
import org.slf4j.LoggerFactory
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit

/**
 * Authoritative DNS listener supporting high-throughput UDP (SO_REUSEPORT + Epoll batching)
 * and optional RFC 7766 length-prefixed TCP on the configured DNS port (default 53).
 */
class DnsServer(
    val listenPort: Int = 53,
    private val enableTcp: Boolean = true,
    private val workerThreads: Int = Runtime.getRuntime().availableProcessors()
) : AutoCloseable {

    private val logger = LoggerFactory.getLogger(DnsServer::class.java)
    private val useEpoll: Boolean = Epoll.isAvailable()
    private val group: EventLoopGroup = if (useEpoll) {
        EpollEventLoopGroup(workerThreads)
    } else {
        NioEventLoopGroup(workerThreads)
    }
    private val channels = CopyOnWriteArrayList<Channel>()

    val actualUdpPort: Int
        get() = (channels.firstOrNull { it is DatagramChannel }?.localAddress() as? InetSocketAddress)?.port
            ?: listenPort

    fun start(queryHandler: (ByteArray) -> ByteArray?) {
        val udpChannelClass: Class<out DatagramChannel> = if (useEpoll) {
            EpollDatagramChannel::class.java
        } else {
            NioDatagramChannel::class.java
        }

        val udpBootstrap = Bootstrap()
            .group(group)
            .channel(udpChannelClass)
            .option(ChannelOption.ALLOCATOR, PooledByteBufAllocator.DEFAULT)
            .option(ChannelOption.SO_RCVBUF, 4 * 1024 * 1024)
            .option(ChannelOption.SO_SNDBUF, 4 * 1024 * 1024)

        if (useEpoll) {
            udpBootstrap.option(UnixChannelOption.SO_REUSEPORT, true)
            udpBootstrap.option(EpollChannelOption.MAX_DATAGRAM_PAYLOAD_SIZE, 2048)
            udpBootstrap.option(ChannelOption.MAX_MESSAGES_PER_READ, 64)
        }

        udpBootstrap.handler(object : ChannelInitializer<DatagramChannel>() {
            override fun initChannel(ch: DatagramChannel) {
                ch.pipeline().addLast(object : SimpleChannelInboundHandler<DatagramPacket>(false) {
                    override fun acceptInboundMessage(msg: Any?): Boolean = msg is DatagramPacket

                    override fun channelRead0(ctx: ChannelHandlerContext, msg: DatagramPacket) {
                        try {
                            val buf = msg.content()
                            val readable = buf.readableBytes()
                            if (readable <= 0) return
                            val queryBytes = ByteArray(readable)
                            buf.readBytes(queryBytes)
                            val replyBytes = queryHandler(queryBytes) ?: return
                            ctx.writeAndFlush(DatagramPacket(Unpooled.wrappedBuffer(replyBytes), msg.sender()))
                        } finally {
                            msg.release()
                        }
                    }
                })
            }
        })

        val primaryUdp = udpBootstrap.bind(InetSocketAddress(listenPort)).sync().channel()
        channels.add(primaryUdp)
        val boundPort = (primaryUdp.localAddress() as? InetSocketAddress)?.port ?: listenPort

        if (useEpoll && workerThreads > 1) {
            repeat(workerThreads - 1) {
                channels.add(udpBootstrap.bind(InetSocketAddress(boundPort)).sync().channel())
            }
        }
        logger.info("DnsServer listening on UDP port {} (epoll={}, threads={})", boundPort, useEpoll, workerThreads)

        if (enableTcp) {
            val tcpChannelClass = if (useEpoll) EpollServerSocketChannel::class.java else NioServerSocketChannel::class.java
            val tcpBootstrap = ServerBootstrap()
                .group(group)
                .channel(tcpChannelClass)
                .option(ChannelOption.SO_BACKLOG, 1024)
                .childOption(ChannelOption.TCP_NODELAY, true)
                .childHandler(object : ChannelInitializer<SocketChannel>() {
                    override fun initChannel(ch: SocketChannel) {
                        ch.pipeline()
                            .addLast(LengthFieldBasedFrameDecoder(65_535, 0, 2, 0, 2))
                            .addLast(LengthFieldPrepender(2))
                            .addLast(object : SimpleChannelInboundHandler<ByteBuf>() {
                                override fun acceptInboundMessage(msg: Any?): Boolean = msg is ByteBuf

                                override fun channelRead0(ctx: ChannelHandlerContext, msg: ByteBuf) {
                                    val readable = msg.readableBytes()
                                    if (readable <= 0) return
                                    val queryBytes = ByteArray(readable)
                                    msg.readBytes(queryBytes)
                                    val replyBytes = queryHandler(queryBytes) ?: return
                                    ctx.writeAndFlush(Unpooled.wrappedBuffer(replyBytes))
                                }
                            })
                    }
                })
            val tcpChannel = tcpBootstrap.bind(InetSocketAddress(boundPort)).sync().channel()
            channels.add(tcpChannel)
            logger.info("DnsServer listening on TCP port {} (RFC 7766)", boundPort)
        }
    }

    override fun close() {
        for (ch in channels) {
            runCatching { ch.close().sync() }
        }
        channels.clear()
        group.shutdownGracefully(0, 50, TimeUnit.MILLISECONDS)
    }
}
