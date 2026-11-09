package com.whitertc.server.tun

import java.io.File
import org.slf4j.LoggerFactory

object LinuxNetworkSetup {

    private val logger = LoggerFactory.getLogger(LinuxNetworkSetup::class.java)

    fun configureTunAndNat(
        interfaceName: String = "tun0",
        serverIpWithCidr: String = "10.8.0.1/24",
        clientSubnet: String = "10.8.0.0/24",
        mtu: Int = 1360
    ): Boolean {
        if (!System.getProperty("os.name").lowercase().contains("linux")) {
            logger.info("Not running on Linux, skipping OS network configuration.")
            return false
        }

        return try {
            runCommand("ip", "addr", "add", serverIpWithCidr, "dev", interfaceName)
            runCommand("ip", "link", "set", "dev", interfaceName, "mtu", mtu.toString(), "up")
            // Set txqueuelen to 4000 (matching client LinuxTunDevice) to prevent BDP tail-drops on 40+ Mbps bursts
            runCommand("ip", "link", "set", "dev", interfaceName, "txqueuelen", "4000")

            // Enable IPv4 forwarding in kernel
            val ipForwardFile = File("/proc/sys/net/ipv4/ip_forward")
            if (ipForwardFile.exists() && ipForwardFile.canWrite()) {
                ipForwardFile.writeText("1")
            } else {
                runCommand("sysctl", "-w", "net.ipv4.ip_forward=1")
            }

            // Loose reverse path filtering on TUN interface
            val rpFilterFile = File("/proc/sys/net/ipv4/conf/$interfaceName/rp_filter")
            if (rpFilterFile.exists() && rpFilterFile.canWrite()) {
                rpFilterFile.writeText("2")
            }

            // Multipath TCP reordering tolerance (RFC 3517, prevents spurious fast retransmits)
            runCommand("sysctl", "-w", "net.ipv4.tcp_reordering=15")

            // Idempotent NAT MASQUERADE and FORWARD rules (check -C before -A to prevent duplicate rules)
            ensureIptablesRule("nat", "POSTROUTING", "-s", clientSubnet, "-j", "MASQUERADE")
            ensureIptablesRule(null, "FORWARD", "-s", clientSubnet, "-j", "ACCEPT")
            ensureIptablesRule(null, "FORWARD", "-d", clientSubnet, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT")

            logger.info("Linux network configuration applied successfully for $interfaceName ($serverIpWithCidr, mtu $mtu, txqueuelen 4000)")
            true
        } catch (e: Exception) {
            logger.warn("Failed to apply Linux network setup (requires root / sudo / CAP_NET_ADMIN): ${e.message}")
            false
        }
    }

    private fun ensureIptablesRule(table: String?, chain: String, vararg ruleArgs: String) {
        val checkArgs = mutableListOf("iptables")
        if (table != null) checkArgs.addAll(listOf("-t", table))
        checkArgs.addAll(listOf("-C", chain))
        checkArgs.addAll(ruleArgs)

        if (runCommand(*checkArgs.toTypedArray()) != 0) {
            val addArgs = mutableListOf("iptables")
            if (table != null) addArgs.addAll(listOf("-t", table))
            addArgs.addAll(listOf("-A", chain))
            addArgs.addAll(ruleArgs)
            runCommand(*addArgs.toTypedArray())
        }
    }

    private fun runCommand(vararg args: String): Int {
        val process = ProcessBuilder(*args)
            .redirectErrorStream(true)
            .start()
        val exitCode = process.waitFor()
        if (exitCode != 0) {
            val output = process.inputStream.bufferedReader().readText().trim()
            logger.debug("Command '${args.joinToString(" ")}' exited with $exitCode: $output")
        }
        return exitCode
    }
}
