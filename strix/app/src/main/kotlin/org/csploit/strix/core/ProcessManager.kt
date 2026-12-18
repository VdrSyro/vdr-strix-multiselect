package org.csploit.strix.core

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.atomic.AtomicBoolean
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class ProcessManager @Inject constructor() {

    companion object {
        private val PID_LINE = Regex("""^${PID_MARKER}(\d+)$""")
    }

    // Default kill sequences outlive the cancelled flow (TERM, grace, KILL).
    private val killScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /**
     * Execute a command via su and emit output as a Flow.
     * The process tree is killed when the Flow collector is cancelled. Every
     * occurrence of [secrets] in logged command lines is replaced with "***".
     *
     * When [waitForTermination] is true, flow completion waits until the
     * complete process tree has exited. The wait is asynchronous and never
     * blocks the collector's thread.
     */
    fun execute(
        command: String,
        env: Map<String, String> = emptyMap(),
        toolsDir: String? = null,
        workDir: String? = null,
        asSu: Boolean = true,
        secrets: Collection<String> = emptyList(),
        termination: ProcessTermination = ProcessTermination.TERM,
        waitForTermination: Boolean = false,
    ): Flow<ProcessEvent> = flow {
        var process: Process? = null
        val shellPid = CompletableDeferred<Int>()
        val exited = AtomicBoolean(false)
        val terminationStarted = AtomicBoolean(false)
        val terminationDone = CompletableDeferred<Unit>()

        /**
         * Start the tree termination exactly once. This is called from
         * [awaitClose] while the flow is being cancelled: starting it only in
         * the outer finally block would wait for the blocking stream readers,
         * which in turn could wait forever for the process that should have
         * been killed.
         */
        fun startTermination() {
            val runningProcess = process
            if (runningProcess == null || exited.get()) {
                terminationDone.complete(Unit)
                return
            }
            if (!terminationStarted.compareAndSet(false, true)) return

            killScope.launch {
                try {
                    killTree(runningProcess, shellPid, asSu, termination)
                } finally {
                    terminationDone.complete(Unit)
                }
            }
        }

        try {
            emitAll(callbackFlow {
                val shellCmd = buildShellCommand(command, env, toolsDir, workDir)
                val logCmd = redactSecrets(command, secrets)

                val pb = if (asSu) {
                    ProcessBuilder("su", "-c", shellCmd)
                } else {
                    ProcessBuilder("sh", "-c", shellCmd)
                }
                pb.redirectErrorStream(false)

                // Starting is non-cancellable so a process created at the same
                // time as cancellation is always visible to the outer cleanup.
                val startedProcess = withContext(NonCancellable + Dispatchers.IO) {
                    pb.start().also { process = it }
                }
                val startedAt = System.currentTimeMillis()

                // The PID marker is written by the wrapper shell before the
                // requested command. Read it outside the collector's cancelled
                // scope so cancellation during process startup can still kill
                // the complete root process tree instead of only the wrapper.
                val stdoutReader = BufferedReader(InputStreamReader(startedProcess.inputStream))
                val pidMarker = withContext(NonCancellable + Dispatchers.IO) {
                    runCatching { stdoutReader.readLine() }.getOrNull()
                }
                PID_LINE.find(pidMarker.orEmpty())?.groupValues?.get(1)?.toIntOrNull()?.let {
                    shellPid.complete(it)
                }

                Logger.debug("ProcessManager: started cmd=$logCmd")

                val stdoutJob = launch(Dispatchers.IO) {
                    try {
                        var line = stdoutReader.readLine()
                        while (line != null) {
                            val pid = if (!shellPid.isCompleted) {
                                PID_LINE.find(line)?.groupValues?.get(1)?.toIntOrNull()
                            } else {
                                null
                            }
                            if (pid != null) {
                                shellPid.complete(pid)
                            } else {
                                send(ProcessEvent.StdoutLine(line))
                            }
                            line = stdoutReader.readLine()
                        }
                    } catch (_: java.io.IOException) {
                        // Stream closed or interrupted during cancellation
                    }
                }

                val stderrJob = launch(Dispatchers.IO) {
                    try {
                        BufferedReader(InputStreamReader(startedProcess.errorStream)).use { reader ->
                            var line = reader.readLine()
                            while (line != null) {
                                send(ProcessEvent.StderrLine(line))
                                line = reader.readLine()
                            }
                        }
                    } catch (_: java.io.IOException) {
                        // Stream closed or interrupted during cancellation
                    }
                }

                launch(Dispatchers.IO) {
                    stdoutJob.join()
                    stderrJob.join()
                    val exitValue = startedProcess.waitFor()
                    exited.set(true)
                    val elapsedMs = System.currentTimeMillis() - startedAt
                    Logger.info("ProcessManager: exited cmd=$logCmd code=$exitValue after ${elapsedMs}ms")
                    send(exitEventFor(exitValue))
                    close()
                }

                awaitClose {
                    // Closing the callback flow is the cancellation signal.
                    // Kick off the kill immediately so the process streams close
                    // and the producer can finish instead of waiting for the
                    // tool's natural exit.
                    startTermination()
                }
            })
        } finally {
            val runningProcess = process
            if (runningProcess != null && !exited.get()) {
                Logger.debug("ProcessManager: killing process tree for cmd=${redactSecrets(command, secrets)}")
                // Fallback for cancellation before the callback flow reached
                // awaitClose (for example while the process was starting).
                startTermination()
            } else {
                terminationDone.complete(Unit)
            }

            if (waitForTermination) {
                // Ordered callers wait asynchronously for the process tree to
                // disappear before continuing with network restoration.
                withContext(NonCancellable + Dispatchers.IO) {
                    terminationDone.await()
                }
            }
        }
    }
}
