package org.csploit.strix.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

class PcapCaptureCommandTest {

    @Test
    fun commandUsesFullSnapshotPacketBufferedOutputAndQuotedPath() {
        val command = buildPcapCommand(
            toolsPath = "/data/app/tools/",
            iface = "wlan0",
            outputPath = "/storage/emulated/0/Android/data/org.csploit.strix/files/Download/strix.pcap",
        )

        assertEquals(
            "/data/app/tools/bin/tcpdump -i 'wlan0' -s 0 -U " +
                "-w '/storage/emulated/0/Android/data/org.csploit.strix/files/Download/strix.pcap'",
            command,
        )
        assertTrue(command.contains(" -s 0 -U "))
    }

    @Test
    fun interfaceAndPathCannotBreakOutOfTheShell() {
        val command = buildPcapCommand(
            toolsPath = "/tools/",
            iface = "wlan0; id",
            outputPath = "/tmp/a' ; id ; '",
        )

        assertTrue(command.contains("-i 'wlan0; id'"))
        assertTrue(command.contains("-w '/tmp/a'\\'' ; id ; '\\'''"))
    }

    @Test
    fun truncatedPcapHeaderIsNotShareable() {
        val file = File.createTempFile("strix-pcap", ".pcap")
        try {
            file.writeBytes(byteArrayOf(0xd4.toByte(), 0xc3.toByte(), 0xb2.toByte(), 0xa1.toByte()))
            assertFalse(isPcapCaptureComplete(file))

            file.writeBytes(validPcapHeader())
            assertTrue(isPcapCaptureComplete(file))

            val invalidVersion = validPcapHeader().also { header ->
                header[4] = 3
                header[5] = 0
            }
            file.writeBytes(invalidVersion)
            assertFalse(isPcapCaptureComplete(file))
        } finally {
            file.delete()
        }
    }

    private fun validPcapHeader(): ByteArray = ByteBuffer.allocate(24)
        .order(ByteOrder.LITTLE_ENDIAN)
        .putInt(0xa1b2c3d4.toInt())
        .putShort(2)
        .putShort(4)
        .putInt(0)
        .putInt(0)
        .putInt(262144)
        .putInt(1)
        .array()
}
