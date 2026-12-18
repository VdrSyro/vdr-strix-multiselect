package org.csploit.strix.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PacketCaptureRunnerTest {

    @Test
    fun groupUsesOneCombinedFilterInNumericTargetOrder() {
        val targets = listOf("192.168.1.5", "10.0.0.10", "10.0.0.2")

        assertEquals(
            "(host 10.0.0.2 or host 10.0.0.10 or host 192.168.1.5)",
            PacketCaptureRunner.groupTargetFilter(targets),
        )
    }

    @Test
    fun groupKeyIsStableAndDeduplicated() {
        val first = PacketCaptureRunner.groupSessionKey(
            listOf("192.168.1.5", "10.0.0.10", "10.0.0.2", "10.0.0.10"),
        )
        val second = PacketCaptureRunner.groupSessionKey(
            listOf("10.0.0.2", "192.168.1.5", "10.0.0.10"),
        )

        assertEquals(first, second)
        assertTrue(first.startsWith("pcap-group:"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun groupFilterRejectsNonIpv4Target() {
        PacketCaptureRunner.groupTargetFilter(listOf("192.168.1.1;id"))
    }
}
