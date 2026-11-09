package com.whitertc.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import com.whitertc.core.buffer.BufferView
import com.whitertc.core.reliability.*

class TarotFecTest {

    @Test
    fun testTarotModeSelection() {
        assertEquals(TarotFecMode.DISABLED, TarotFecMode.selectForLoss(0.00))
        assertEquals(TarotFecMode.DISABLED, TarotFecMode.selectForLoss(0.019))
        assertEquals(TarotFecMode.SLIDING_1D, TarotFecMode.selectForLoss(0.02))
        assertEquals(TarotFecMode.SLIDING_1D, TarotFecMode.selectForLoss(0.069))
        assertEquals(TarotFecMode.STAGGERED_2D_STANDARD, TarotFecMode.selectForLoss(0.07))
        assertEquals(TarotFecMode.STAGGERED_2D_STANDARD, TarotFecMode.selectForLoss(0.179))
        assertEquals(TarotFecMode.STAGGERED_2D_AGGRESSIVE, TarotFecMode.selectForLoss(0.18))
        assertEquals(TarotFecMode.STAGGERED_2D_AGGRESSIVE, TarotFecMode.selectForLoss(0.40))
    }

    @Test
    fun testParityPacketWireEncodingDecoding() {
        val payloadBytes = byteArrayOf(10, 20, 30, 40, 50, 60, 70, 80)
        val originalParity = SlidingWindowFec.ParityPacket(
            isDiagonal = true,
            baseSeq = 100500L,
            packetCount = 7,
            payloadView = BufferView.wrap(payloadBytes)
        )

        val wireBuffer = BufferView.allocate(64)
        val written = SlidingWindowFec.ParityPacket.encode(originalParity, wireBuffer)
        assertEquals(SlidingWindowFec.ParityPacket.HEADER_SIZE + payloadBytes.size, written)

        val decoded = SlidingWindowFec.ParityPacket.decode(wireBuffer, 0, written)
        assertNotNull(decoded)
        assertEquals(originalParity.isDiagonal, decoded.isDiagonal)
        assertEquals(originalParity.baseSeq, decoded.baseSeq)
        assertEquals(originalParity.packetCount, decoded.packetCount)
        assertEquals(payloadBytes.size, decoded.payloadView.capacity())

        val decodedBytes = ByteArray(decoded.payloadView.capacity())
        for (i in 0 until decoded.payloadView.capacity()) {
            decodedBytes[i] = decoded.payloadView.get(i)
        }
        assertTrue(payloadBytes.contentEquals(decodedBytes))
    }

    @Test
    fun testAdaptiveZeroOverheadWhenLossIsLow() {
        val controller = TarotFecController(initialMode = TarotFecMode.DISABLED)
        val packet = BufferView.wrap(byteArrayOf(0, 4, 1, 2, 3, 4))

        // In DISABLED mode, 0 parity packets are generated
        for (seq in 1L..20L) {
            val parities = controller.onOutgoingDataPacket(seq, packet)
            assertTrue(parities.isEmpty(), "No parity packets should be generated when loss is low")
        }
        assertEquals(TarotFecMode.DISABLED, controller.activeMode)
        assertEquals(0, controller.getTelemetry().overheadPercent)
    }

    @Test
    fun testAdaptiveEscalationAndRecoveryOnLossSpike() {
        val senderController = TarotFecController(initialMode = TarotFecMode.DISABLED)
        val receiverController = TarotFecController(initialMode = TarotFecMode.DISABLED)

        // Inject 10% loss spike -> escalates to STAGGERED_2D_STANDARD (H=5, D=7)
        senderController.onLossMeasurement(0.10)
        assertEquals(TarotFecMode.STAGGERED_2D_STANDARD, senderController.activeMode)
        assertEquals(34, senderController.getTelemetry().overheadPercent)

        // Prepare test data packets (RFC 8681 length-prefixed: 2 bytes length + data)
        fun makePacket(seq: Long): BufferView {
            val data = byteArrayOf(0, 6, seq.toByte(), 10, 20, 30)
            return BufferView.wrap(data)
        }

        val collectedParities = mutableListOf<BufferView>()

        // Send packets 1..5
        for (seq in 1L..5L) {
            val p = makePacket(seq)
            val parities = senderController.onOutgoingDataPacket(seq, p)
            collectedParities.addAll(parities)

            if (seq != 4L) {
                // Packet 4 is DROPPED in the network! Only 1, 2, 3, 5 arrive at receiver
                receiverController.onIncomingDataPacket(seq, p)
            }
        }

        // At step 5, horizontal parity (H=5) is generated
        assertTrue(collectedParities.isNotEmpty(), "Horizontal parity should be generated after 5 packets")

        // Deliver parity to receiver
        var recoveredPacket: RecoveredPacket? = null
        for (parityBuf in collectedParities) {
            val recovered = receiverController.onIncomingParityPacket(parityBuf)
            if (recovered.isNotEmpty()) {
                recoveredPacket = recovered.first()
            }
        }

        assertNotNull(recoveredPacket, "Missing packet #4 must be recovered via 2D Staggered FEC")
        assertEquals(4L, recoveredPacket.seq)

        val recBytes = ByteArray(recoveredPacket.bufferView.capacity())
        for (i in 0 until recoveredPacket.bufferView.capacity()) {
            recBytes[i] = recoveredPacket.bufferView.get(i)
        }

        val expectedBytes = byteArrayOf(0, 6, 4, 10, 20, 30)
        assertTrue(expectedBytes.contentEquals(recBytes), "Recovered payload must match original packet #4")
        assertEquals(1L, receiverController.getTelemetry().totalRecovered)
    }

    @Test
    fun testHysteresisSlowDeescalation() {
        val controller = TarotFecController(initialMode = TarotFecMode.DISABLED)

        // Loss spike to 25% -> Fast escalate to AGGRESSIVE
        controller.onLossMeasurement(0.25)
        assertEquals(TarotFecMode.STAGGERED_2D_AGGRESSIVE, controller.activeMode)

        // First low loss interval (0%) -> must NOT immediately drop due to hysteresis grace period
        controller.onLossMeasurement(0.00)
        assertEquals(TarotFecMode.STAGGERED_2D_AGGRESSIVE, controller.activeMode)

        // Second low loss interval -> now de-escalates smoothly
        controller.onLossMeasurement(0.00)
        assertTrue(controller.activeMode.ordinal < TarotFecMode.STAGGERED_2D_AGGRESSIVE.ordinal)
    }

    @Test
    fun testAutoLengthPrefixVariableSizeRecovery() {
        val sender = TarotFecController(initialMode = TarotFecMode.STAGGERED_2D_STANDARD, autoLengthPrefix = true)
        val receiver = TarotFecController(initialMode = TarotFecMode.STAGGERED_2D_STANDARD, autoLengthPrefix = true)

        // Generate 5 packets with variable sizes: 50, 120, 20, 80, 200 bytes
        val sizes = listOf(50, 120, 20, 80, 200)
        val originalPackets = sizes.mapIndexed { idx, size ->
            val bytes = ByteArray(size) { (it + idx).toByte() }
            BufferView.wrap(bytes)
        }

        val parities = mutableListOf<BufferView>()
        val droppedSeq = 2L // Drop packet #2 (120 bytes)

        for (i in 0 until 5) {
            val seq = (i + 1).toLong()
            val p = originalPackets[i]
            val generated = sender.onOutgoingDataPacket(seq, p, bufferHeadroom = 64)
            parities.addAll(generated)

            if (seq != droppedSeq) {
                receiver.onIncomingDataPacket(seq, p)
            }
        }

        assertTrue(parities.isNotEmpty(), "Horizontal parity should be generated for 5 packets")

        // Deliver parity to receiver
        var recovered: RecoveredPacket? = null
        for (par in parities) {
            val recList = receiver.onIncomingParityPacket(par, offset = 64, length = par.capacity() - 64)
            if (recList.isNotEmpty()) {
                recovered = recList.first()
            }
        }

        assertNotNull(recovered, "Missing variable-length packet #2 must be recovered")
        assertEquals(droppedSeq, recovered.seq)

        val recBytes = ByteArray(recovered.bufferView.capacity())
        for (i in 0 until recovered.bufferView.capacity()) {
            recBytes[i] = recovered.bufferView.get(i)
        }

        val expectedBytes = ByteArray(120) { (it + 1).toByte() }
        assertEquals(120, recBytes.size, "Recovered packet must have exact original length without zero padding")
        assertTrue(expectedBytes.contentEquals(recBytes), "Recovered content must match byte-for-byte")
    }
}
