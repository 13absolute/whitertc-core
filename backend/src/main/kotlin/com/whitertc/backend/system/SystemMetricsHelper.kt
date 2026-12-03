package com.whitertc.backend.system

import com.sun.management.OperatingSystemMXBean as SunOperatingSystemMXBean
import java.io.File
import java.lang.management.ManagementFactory

data class SystemMetrics(
    val cpuUsagePercent: Double,
    val ramUsedBytes: Long,
    val ramTotalBytes: Long,
    val diskUsedBytes: Long,
    val diskTotalBytes: Long,
    val uptimeSeconds: Long
)

object SystemMetricsHelper {

    fun getMetrics(): SystemMetrics {
        val osBean = ManagementFactory.getOperatingSystemMXBean()
        val sunOsBean = osBean as? SunOperatingSystemMXBean

        val rawCpu = sunOsBean?.cpuLoad ?: -1.0
        val cpuPercent = if (rawCpu >= 0.0) {
            rawCpu * 100.0
        } else {
            val sysLoad = osBean.systemLoadAverage
            if (sysLoad >= 0.0) {
                (sysLoad / osBean.availableProcessors.coerceAtLeast(1)) * 100.0
            } else {
                0.0
            }
        }

        var totalRam = sunOsBean?.totalMemorySize ?: 0L
        var freeRam = sunOsBean?.freeMemorySize ?: 0L
        if (totalRam <= 0L) {
            val procMem = readLinuxProcMeminfo()
            if (procMem != null) {
                totalRam = procMem.first
                freeRam = procMem.second
            } else {
                totalRam = Runtime.getRuntime().totalMemory()
                freeRam = Runtime.getRuntime().freeMemory()
            }
        }
        val usedRam = (totalRam - freeRam).coerceAtLeast(0L)

        val root = File("/")
        val totalDisk = root.totalSpace
        val freeDisk = root.usableSpace
        val usedDisk = (totalDisk - freeDisk).coerceAtLeast(0L)

        val uptimeSeconds = ManagementFactory.getRuntimeMXBean().uptime / 1000L

        return SystemMetrics(
            cpuUsagePercent = (cpuPercent * 10.0).toLong() / 10.0,
            ramUsedBytes = usedRam,
            ramTotalBytes = totalRam,
            diskUsedBytes = usedDisk,
            diskTotalBytes = totalDisk,
            uptimeSeconds = uptimeSeconds
        )
    }

    private fun readLinuxProcMeminfo(): Pair<Long, Long>? {
        val meminfo = File("/proc/meminfo")
        if (!meminfo.isFile) return null
        return runCatching {
            var totalKb = -1L
            var availableKb = -1L
            var freeKb = -1L
            meminfo.forEachLine { line ->
                when {
                    line.startsWith("MemTotal:") -> totalKb = parseMeminfoKb(line)
                    line.startsWith("MemAvailable:") -> availableKb = parseMeminfoKb(line)
                    line.startsWith("MemFree:") -> freeKb = parseMeminfoKb(line)
                }
            }
            if (totalKb > 0L) {
                val effectiveFreeKb = if (availableKb >= 0L) availableKb else freeKb.coerceAtLeast(0L)
                (totalKb * 1024L) to (effectiveFreeKb * 1024L)
            } else {
                null
            }
        }.getOrNull()
    }

    private fun parseMeminfoKb(line: String): Long {
        val parts = line.trim().split(Regex("\\s+"))
        return parts.getOrNull(1)?.toLongOrNull() ?: -1L
    }

    fun formatUptime(seconds: Long): String {
        val days = seconds / 86400
        val hours = (seconds % 86400) / 3600
        val minutes = (seconds % 3600) / 60
        return when {
            days > 0 -> "${days}d ${hours}h ${minutes}m"
            hours > 0 -> "${hours}h ${minutes}m"
            else -> "${minutes}m"
        }
    }
}
