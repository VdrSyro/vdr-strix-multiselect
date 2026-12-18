package org.csploit.strix.data

import android.content.Context
import android.net.Uri
import android.os.Environment
import androidx.core.content.FileProvider
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.Flow
import org.csploit.strix.core.ProcessEvent
import org.csploit.strix.core.ProcessManager
import org.csploit.strix.core.ProcessTermination
import org.csploit.strix.core.shellQuote
import java.io.DataInputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import javax.inject.Inject
import javax.inject.Singleton

private const val PCAP_GLOBAL_HEADER_BYTES = 24
private val PCAP_MAGIC_LE = listOf(0xd4.toByte(), 0xc3.toByte(), 0xb2.toByte(), 0xa1.toByte())
private val PCAP_MAGIC_BE = listOf(0xa1.toByte(), 0xb2.toByte(), 0xc3.toByte(), 0xd4.toByte())
private val PCAP_NANO_MAGIC_LE = listOf(0x4d.toByte(), 0x3c.toByte(), 0xb2.toByte(), 0xa1.toByte())
private val PCAP_NANO_MAGIC_BE = listOf(0xa1.toByte(), 0xb2.toByte(), 0x3c.toByte(), 0x4d.toByte())

/** Build the exact tcpdump invocation used for a packet-buffered PCAP. */
internal fun buildPcapCommand(toolsPath: String, iface: String, outputPath: String): String = buildString {
    append(toolsPath).append("bin/tcpdump")
    append(" -i ").append(shellQuote(iface))
    append(" -s 0 -U")
    append(" -w ").append(shellQuote(outputPath))
}

/** True when [file] contains a complete and structurally valid PCAP global header. */
internal fun isPcapCaptureComplete(file: File): Boolean {
    if (!file.isFile || file.length() < PCAP_GLOBAL_HEADER_BYTES) return false
    return runCatching {
        val header = DataInputStream(file.inputStream()).use { input ->
            ByteArray(PCAP_GLOBAL_HEADER_BYTES).also { input.readFully(it) }
        }
        val magic = header.take(4)
        val order = when (magic) {
            PCAP_MAGIC_LE, PCAP_NANO_MAGIC_LE -> ByteOrder.LITTLE_ENDIAN
            PCAP_MAGIC_BE, PCAP_NANO_MAGIC_BE -> ByteOrder.BIG_ENDIAN
            else -> return false
        }
        val buffer = ByteBuffer.wrap(header).order(order)
        val major = buffer.getShort(4).toInt() and 0xffff
        val minor = buffer.getShort(6).toInt() and 0xffff
        val snaplen = buffer.getInt(16).toLong() and 0xffffffffL
        val network = buffer.getInt(20).toLong() and 0xffffffffL
        major == 2 && minor == 4 && snaplen > 0L && network in 0L..0xffffffffL
    }.getOrDefault(false)
}

/**
 * Creates and runs the binary PCAP side-car of the credential sniffer.
 *
 * The credential tcpdump keeps writing ASCII to stdout. This manager runs a
 * second tcpdump with `-w`, so adding a PCAP never changes the credential
 * parser or its output.
 */
@Singleton
class PcapCaptureManager @Inject constructor(
    @ApplicationContext private val context: Context,
    private val processManager: ProcessManager,
    private val toolManager: ToolManager,
    private val networkManager: NetworkManager,
) {

    /**
     * Create an app-owned file under the app's external Downloads directory.
     * Pre-creating it preserves the app UID/ownership, so FileProvider can
     * read it even though tcpdump itself runs as root.
     */
    fun createCaptureFile(now: LocalDateTime = LocalDateTime.now()): File {
        val stamp = now.format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss"))
        val directory = captureDirectory()
        directory.mkdirs()
        var file = File(directory, "strix_$stamp.pcap")
        if (file.exists()) {
            file = File(directory, "strix_${stamp}_${now.nano}.pcap")
        }
        check(file.createNewFile()) { "Could not create PCAP file: ${file.absolutePath}" }
        // The app owns the file and receives a temporary content:// grant for
        // sharing. Do not make a credential-bearing capture world-readable.
        file.setReadable(true, true)
        file.setWritable(true, true)
        return file
    }

    /** Start a packet-buffered binary dump and wait until it exits/cancels. */
    fun startCapture(file: File): Flow<ProcessEvent> {
        val net = networkManager.detectNetwork()
            ?: error("No WiFi network detected")
        val command = buildPcapCommand(
            toolsPath = toolManager.toolsPath,
            iface = net.interfaceName,
            outputPath = file.absolutePath,
        )
        return processManager.execute(
            command = command,
            termination = ProcessTermination.INTERRUPT,
            waitForTermination = true,
        )
    }

    fun isComplete(file: File): Boolean = isPcapCaptureComplete(file)

    fun shareUri(file: File): Uri =
        FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)

    fun fileAt(path: String): File = File(path)

    private fun captureDirectory(): File {
        val external = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
        return if (external != null) external else File(context.filesDir, "captures")
    }

    companion object {
        const val MIME_TYPE = "application/vnd.tcpdump.pcap"
    }
}
