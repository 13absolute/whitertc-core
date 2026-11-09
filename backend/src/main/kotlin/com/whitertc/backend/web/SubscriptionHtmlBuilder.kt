package com.whitertc.backend.web

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Base64
import com.whitertc.backend.qr.QrCodeGenerator
import com.whitertc.backend.rpc.UserDeviceDto
import com.whitertc.backend.rpc.UserDto

object SubscriptionHtmlBuilder {

    private val dateFormatter = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm")
        .withZone(ZoneId.systemDefault())

    fun build(user: UserDto, devices: List<UserDeviceDto>, primaryLink: String): String {
        val qrBase64 = runCatching {
            val png = QrCodeGenerator.generatePng(primaryLink, 320)
            Base64.getEncoder().encodeToString(png)
        }.getOrNull()

        val usedMb = String.format(java.util.Locale.US, "%.1f MB", user.usedBytes / (1024.0 * 1024.0))
        val quotaStr = if (user.quotaBytes != null && user.quotaBytes > 0L) {
            String.format(java.util.Locale.US, "%.1f GB", user.quotaBytes / (1024.0 * 1024.0 * 1024.0))
        } else {
            "Unlimited"
        }

        val expiresDate = dateFormatter.format(Instant.ofEpochMilli(user.expiresAtMs))
        val nowMs = System.currentTimeMillis()
        val daysLeft = ((user.expiresAtMs - nowMs) / (1000L * 60 * 60 * 24)).coerceAtLeast(0L)

        val isActive = user.status.name == "ACTIVE"
        val statusColor = if (isActive) "#00FF66" else "#FF334B"
        val statusBg = if (isActive) "rgba(0, 255, 102, 0.12)" else "rgba(255, 51, 75, 0.12)"
        val statusBorder = if (isActive) "rgba(0, 255, 102, 0.3)" else "rgba(255, 51, 75, 0.3)"

        val devicesRows = if (devices.isEmpty()) {
            """<tr><td colspan="4" style="text-align:center;color:#6B6E76;padding:20px;font-size:12px;">// NO CONNECTED DEVICES</td></tr>"""
        } else {
            devices.joinToString("") { dev ->
                val devUsedMb = String.format(java.util.Locale.US, "%.1f MB", dev.usedBytes / (1024.0 * 1024.0))
                val name = dev.deviceName ?: dev.deviceId ?: "Primary Device"
                val isDevActive = dev.status.name == "ACTIVE"
                val devStatusColor = if (isDevActive) "#00FF66" else "#FF334B"
                """
                <tr>
                    <td style="padding:12px 14px;border-bottom:1px solid rgba(255,255,255,0.06);color:#EDEDED;font-weight:600;">$name</td>
                    <td style="padding:12px 14px;border-bottom:1px solid rgba(255,255,255,0.06);color:#9C9C9D;">${dev.tunnelIp}</td>
                    <td style="padding:12px 14px;border-bottom:1px solid rgba(255,255,255,0.06);color:#EDEDED;">$devUsedMb</td>
                    <td style="padding:12px 14px;border-bottom:1px solid rgba(255,255,255,0.06);"><span style="color:$devStatusColor;font-size:11px;font-weight:700;letter-spacing:0.5px;">● ${dev.status}</span></td>
                </tr>
                """.trimIndent()
            }
        }

        val qrImgTag = if (qrBase64 != null) {
            """<img src="data:image/png;base64,$qrBase64" alt="QR Code" style="width:220px;height:220px;border-radius:6px;background:#FFFFFF;padding:8px;box-shadow:0 0 20px rgba(0,0,0,0.8);" />"""
        } else {
            """<div style="color:#6B6E76;font-size:12px;">// QR CODE UNAVAILABLE</div>"""
        }

        return """
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>WhiteRTC // Subscription: ${user.name}</title>
            <link rel="preconnect" href="https://fonts.googleapis.com">
            <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
            <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&display=swap" rel="stylesheet">
            <style>
                * { box-sizing: border-box; margin: 0; padding: 0; }
                body {
                    background-color: #000000;
                    color: #EDEDED;
                    font-family: 'JetBrains Mono', 'SF Mono', 'Roboto Mono', Menlo, Consolas, monospace;
                    padding: 32px 16px;
                    display: flex;
                    justify-content: center;
                    -webkit-font-smoothing: antialiased;
                }
                .container {
                    max-width: 580px;
                    width: 100%;
                    background: #000000;
                    border: 1px solid rgba(255, 255, 255, 0.12);
                    border-radius: 12px;
                    padding: 24px;
                    box-shadow: 0 16px 40px rgba(0,0,0,0.9);
                }
                .header {
                    display: flex;
                    justify-content: space-between;
                    align-items: center;
                    border-bottom: 1px solid rgba(255, 255, 255, 0.10);
                    padding-bottom: 18px;
                    margin-bottom: 20px;
                }
                .title {
                    font-size: 16px;
                    font-weight: 700;
                    letter-spacing: 1.5px;
                    color: #EDEDED;
                }
                .subtitle {
                    font-size: 11px;
                    color: #6B6E76;
                    margin-top: 4px;
                    letter-spacing: 0.5px;
                }
                .subtitle span {
                    color: #E898A8;
                    font-weight: 600;
                }
                .status-badge {
                    font-size: 11px;
                    font-weight: 700;
                    letter-spacing: 1px;
                    padding: 5px 12px;
                    border-radius: 20px;
                    background: $statusBg;
                    color: $statusColor;
                    border: 1px solid $statusBorder;
                }
                .grid {
                    display: grid;
                    grid-template-columns: 1fr 1fr;
                    gap: 12px;
                    margin-bottom: 20px;
                }
                .card {
                    background: #0C0D0F;
                    border: 1px solid rgba(255, 255, 255, 0.12);
                    border-radius: 8px;
                    padding: 16px;
                }
                .card-label {
                    font-size: 10px;
                    text-transform: uppercase;
                    color: #6B6E76;
                    margin-bottom: 6px;
                    letter-spacing: 1px;
                    font-weight: 600;
                }
                .card-val {
                    font-size: 18px;
                    font-weight: 700;
                    color: #EDEDED;
                    letter-spacing: 0.5px;
                }
                .card-sub {
                    font-size: 11px;
                    color: #9C9C9D;
                    margin-top: 4px;
                }
                .qr-section {
                    display: flex;
                    flex-direction: column;
                    align-items: center;
                    background: #0C0D0F;
                    border: 1px solid rgba(255, 255, 255, 0.12);
                    border-radius: 8px;
                    padding: 24px 20px 20px 20px;
                    margin-bottom: 24px;
                }
                .link-box {
                    width: 100%;
                    margin-top: 18px;
                    display: flex;
                    gap: 8px;
                }
                .link-input {
                    flex: 1;
                    background: #000000;
                    border: 1px solid rgba(255, 255, 255, 0.15);
                    border-radius: 8px;
                    padding: 10px 14px;
                    color: #9C9C9D;
                    font-family: inherit;
                    font-size: 11px;
                    outline: none;
                    transition: border-color 0.2s;
                }
                .link-input:focus {
                    border-color: #E898A8;
                    color: #EDEDED;
                }
                .copy-btn {
                    background: #E898A8;
                    color: #000000;
                    border: none;
                    border-radius: 8px;
                    padding: 10px 18px;
                    font-family: inherit;
                    font-size: 11px;
                    font-weight: 700;
                    letter-spacing: 1px;
                    text-transform: uppercase;
                    cursor: pointer;
                    transition: all 0.2s;
                }
                .copy-btn:hover {
                    background: #f0a8b8;
                    box-shadow: 0 0 12px rgba(232, 152, 168, 0.4);
                }
                .hint-text {
                    font-size: 10px;
                    color: #6B6E76;
                    margin-top: 10px;
                    letter-spacing: 0.5px;
                    text-align: center;
                }
                .table-title {
                    margin-bottom: 10px;
                    font-size: 11px;
                    font-weight: 600;
                    color: #6B6E76;
                    letter-spacing: 1px;
                }
                .table-container {
                    background: #0C0D0F;
                    border: 1px solid rgba(255, 255, 255, 0.12);
                    border-radius: 8px;
                    overflow: hidden;
                }
                table {
                    width: 100%;
                    border-collapse: collapse;
                    text-align: left;
                    font-size: 12px;
                }
                th {
                    padding: 10px 14px;
                    color: #6B6E76;
                    font-size: 10px;
                    text-transform: uppercase;
                    letter-spacing: 1px;
                    border-bottom: 1px solid rgba(255, 255, 255, 0.08);
                    font-weight: 600;
                }
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <div>
                        <div class="title">WHITE PROXY</div>
                        <div class="subtitle">// CLIENT: <span>${user.name}</span></div>
                    </div>
                    <div class="status-badge">● ${user.status}</div>
                </div>

                <div class="grid">
                    <div class="card">
                        <div class="card-label">// TRAFFIC &amp; LIMIT</div>
                        <div class="card-val">$usedMb</div>
                        <div class="card-sub">Quota: $quotaStr</div>
                    </div>
                    <div class="card">
                        <div class="card-label">// EXPIRES</div>
                        <div class="card-val">$daysLeft DAYS</div>
                        <div class="card-sub">until $expiresDate</div>
                    </div>
                </div>

                <div class="qr-section">
                    $qrImgTag
                    <div class="link-box">
                        <input id="subLink" class="link-input" type="text" readonly value="$primaryLink" />
                        <button class="copy-btn" onclick="navigator.clipboard.writeText(document.getElementById('subLink').value); this.innerText='COPIED!'; setTimeout(()=>this.innerText='COPY', 2000);">COPY</button>
                    </div>
                    <div class="hint-text">// SCAN QR CODE IN WHITE PROXY APP OR COPY LINK</div>
                </div>

                <div class="table-title">// ACTIVE DEVICES (${devices.size} / 5)</div>
                <div class="table-container">
                    <table>
                        <thead>
                            <tr>
                                <th>Device</th>
                                <th>IP</th>
                                <th>Traffic</th>
                                <th>Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            $devicesRows
                        </tbody>
                    </table>
                </div>
            </div>
        </body>
        </html>
        """.trimIndent()
    }
}
