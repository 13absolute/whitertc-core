package com.whitertc.backend.system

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

        val cpuPercent = try {
            val method = osBean.javaClass.getMethod("getCpuLoad")
            val v = (method.invoke(osBean) as? Number)?.toDouble() ?: -1.0
            if (v >= 0.0) {
                v * 100.0
            } else {
                val sysLoad = osBean.systemLoadAverage
                if (sysLoad >= 0.0) {
                    (sysLoad / osBean.availableProcessors.coerceAtLeast(1)) * 100.0
                } else {
                    0.0
                }
            }
        } catch (_: Exception) {
            val sysLoad = osBean.systemLoadAverage
            if (sysLoad >= 0.0) {
                (sysLoad / osBean.availableProcessors.coerceAtLeast(1)) * 100.0
            } else {
                0.0
            }
        }

        var totalRam = 0L
        var freeRam = 0L
        try {
            val totalMethod = osBean.javaClass.getMethod("getTotalMemorySize")
            val freeMethod = osBean.javaClass.getMethod("getFreeMemorySize")
            totalRam = (totalMethod.invoke(osBean) as? Number)?.toLong() ?: 0L
            freeRam = (freeMethod.invoke(osBean) as? Number)?.toLong() ?: 0L
        } catch (_: Exception) {
            totalRam = Runtime.getRuntime().totalMemory()
            freeRam = Runtime.getRuntime().freeMemory()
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
