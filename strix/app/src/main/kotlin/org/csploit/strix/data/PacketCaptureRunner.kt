package org.csploit.strix.data

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.csploit.strix.core.Logger
import org.csploit.strix.core.ProcessEvent
import org.csploit.strix.core.ProcessManager
import org.csploit.strix.core.ProcessTermination
import org.csploit.strix.core.shellQuote
import javax.inject.Inject
import javax.inject.Singleton

data class PacketCaptureSession(
    val key: String,
    val filter: String,
    val verbose: Boolean,
    val iface: String,
    val targets: List<String> = emptyList(),
    val isRunning: Boolean = false,
    val packetCount: Int = 0,
    val logLines: List<String> = emptyList(),
    val runToken: Long = 0,
)

@Singleton
class PacketCaptureRunner @Inject constructor(
    private val processManager: ProcessManager,
    private val toolManager: ToolManager,
    private val networkManager: NetworkManager,
) {
    companion object {
        private const val LOG_LIMIT = 500

        /** Stable task/session id for one multi-target capture. */
        internal fun groupSessionKey(targets: List<String>): String {
            val normalized = normalizeTargets(targets)
            require(normalized.isNotEmpty()) { "No packet capture targets" }
            return "pcap-group:${normalized.joinToString(",")}"
        }

        /** Default BPF expression for a single validated IPv4 target. */
        internal fun singleTargetFilter(target: String): String =
            "host ${NetworkTarget.requireIpv4(target)}"

        /** Default BPF expression that captures every target in one tcpdump. */
        internal fun groupTargetFilter(targets: List<String>): String {
            val normalized = normalizeTargets(targets)
            require(normalized.isNotEmpty()) { "No packet capture targets" }
            return normalized.joinToString(
                separator = " or ",
                prefix = "(",
                postfix = ")",
            ) { "host $it" }
        }

        private fun normalizeTargets(targets: List<String>): List<String> =
            NetworkTarget.normalize(targets)
    }

    private val _sessions = MutableStateFlow<Map<String, PacketCaptureSession>>(emptyMap())
    val sessions: StateFlow<Map<String, PacketCaptureSession>> = _sessions.asStateFlow()

    fun sessionOf(key: String): PacketCaptureSession? = _sessions.value[key]

    fun clear(key: String) {
        _sessions.update { it - key }
    }

    /** Capture tcpdump output; publishes log lines and packet count into [sessions]. */
    suspend fun capture(
        key: String,
        filter: String = "",
        verbose: Boolean = false,
        targets: List<String> = emptyList(),
    ) {
        val runToken = System.nanoTime()
        updateSession(key) {
            PacketCaptureSession(
                key = key,
                filter = filter,
                verbose = verbose,
                iface = "",
                isRunning = true,
                runToken = runToken,
            )
        }
        try {
            val normalizedTargets = normalizeTargets(targets)
            require(normalizedTargets.none { networkManager.isLocalIp(it) }) {
                "This device cannot be a packet-capture target"
            }
            val net = networkManager.detectNetwork()
                ?: error("No WiFi network detected")

            val command = buildCommand(net.interfaceName, filter, verbose)
            Logger.info("PacketCaptureRunner: $command")
            updateSessionForRun(key, runToken) {
                it.copy(iface = net.interfaceName, targets = normalizedTargets)
            }

            processManager.execute(
                command = command,
                toolsDir = toolManager.toolsPath,
                workDir = toolManager.corePath,
                termination = ProcessTermination.INTERRUPT,
                waitForTermination = true,
            ).collect { event ->
                when (event) {
                    is ProcessEvent.StdoutLine -> {
                        appendLogForRun(key, runToken, event.line)
                        if (event.line.isNotBlank() && !event.line.startsWith("tcpdump:")) {
                            updateSessionForRun(key, runToken) {
                                it.copy(packetCount = it.packetCount + 1)
                            }
                        }
                    }
                    is ProcessEvent.StderrLine -> appendLogForRun(key, runToken, event.line)
                    is ProcessEvent.Exited -> {
                        appendLogForRun(key, runToken, "[exited: ${event.code}]")
                        if (event.code != 0) {
                            throw IllegalStateException("tcpdump exited with code ${event.code}")
                        }
                    }
                    is ProcessEvent.Killed ->
                        appendLogForRun(key, runToken, "[killed: signal ${event.signal}]")
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            appendLogForRun(key, runToken, "[error: ${e.message ?: e.javaClass.simpleName}]")
            throw e
        } finally {
            updateSessionForRun(key, runToken) { it.copy(isRunning = false) }
        }
    }

    fun appendLog(key: String, line: String) {
        updateSession(key) { session ->
            val next = session.logLines + line
            session.copy(logLines = if (next.size > LOG_LIMIT) next.takeLast(LOG_LIMIT) else next)
        }
    }

    private fun appendLogForRun(key: String, runToken: Long, line: String) {
        updateSessionForRun(key, runToken) { session ->
            val next = session.logLines + line
            session.copy(logLines = if (next.size > LOG_LIMIT) next.takeLast(LOG_LIMIT) else next)
        }
    }

    private fun buildCommand(iface: String, filter: String, verbose: Boolean): String = buildString {
        append("tcpdump -i ").append(shellQuote(iface))
        append(" -n -l")
        if (verbose) append(" -v")
        if (filter.isNotBlank()) {
            // The whole BPF expression is one word: tcpdump parses it itself, the
            // shell must not see its ( ) > & etc.
            append(" ").append(shellQuote(filter.trim()))
        }
    }

    private inline fun updateSession(key: String, transform: (PacketCaptureSession) -> PacketCaptureSession) {
        _sessions.update { current ->
            val existing = current[key] ?: PacketCaptureSession(
                key = key, filter = "", verbose = false, iface = "",
            )
            current + (key to transform(existing))
        }
    }

    /** Ignore stale output from a capture that has already been replaced. */
    private inline fun updateSessionForRun(
        key: String,
        runToken: Long,
        transform: (PacketCaptureSession) -> PacketCaptureSession,
    ) {
        _sessions.update { current ->
            val existing = current[key] ?: return@update current
            if (existing.runToken != runToken) current
            else current + (key to transform(existing))
        }
    }
}
