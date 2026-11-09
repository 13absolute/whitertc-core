package com.whitertc.server.webrtc.testing.impl

import com.whitertc.server.webrtc.testing.harness.WebRtcMimicProtocolAdapter
import com.whitertc.server.webrtc.testing.suites.ActiveProbingAndSecurityTest
import com.whitertc.server.webrtc.testing.suites.ChaosAndRobustnessTest
import com.whitertc.server.webrtc.testing.suites.DpiWireCleanlinessTest
import com.whitertc.server.webrtc.testing.suites.PerformanceAndStressBenchmarkTest
import com.whitertc.server.webrtc.testing.suites.TrafficAnalysisResistanceTest

class WhiteRtcDpiCleanlinessTest : DpiWireCleanlinessTest() {
    override fun createProtocolAdapter(): WebRtcMimicProtocolAdapter = WhiteRtcWebRtcAdapter()
}

class WhiteRtcTrafficAnalysisTest : TrafficAnalysisResistanceTest() {
    override fun createProtocolAdapter(): WebRtcMimicProtocolAdapter = WhiteRtcWebRtcAdapter()
}

class WhiteRtcSecurityProbingTest : ActiveProbingAndSecurityTest() {
    override fun createProtocolAdapter(): WebRtcMimicProtocolAdapter = WhiteRtcWebRtcAdapter()
}

class WhiteRtcChaosRobustnessTest : ChaosAndRobustnessTest() {
    override fun createProtocolAdapter(): WebRtcMimicProtocolAdapter = WhiteRtcWebRtcAdapter()
}

class WhiteRtcPerformanceBenchmarkTest : PerformanceAndStressBenchmarkTest() {
    override fun createProtocolAdapter(): WebRtcMimicProtocolAdapter = WhiteRtcWebRtcAdapter()
}
