package org.csploit.strix.core

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.TimeUnit

private const val PID_WAIT_MS = 2_000L
private const val TERM_GRACE_SECONDS = 1

/**
 * Destroying [process] alone only kills the su/sh wrapper (and with su the
 * root shell is not even its child), leaving the real tool running as root.
 * Instead snapshot the wrapper shell's descendants and signal them through the
 * same su/sh. TERM escalates to KILL; INTERRUPT first gives tools such as
 * tcpdump time to exit cleanly and flush their output.
 */
internal suspend fun killTree(
    process: Process,
    shellPid: CompletableDeferred<Int>,
    asSu: Boolean,
    termination: ProcessTermination = ProcessTermination.TERM,
) {
    val pid = withTimeoutOrNull(PID_WAIT_MS) { shellPid.await() }
    if (pid != null) {
        // The list is collected once: after the first signal the survivors are
        // reparented to init and no longer reachable via pgrep -P.
        val aliveCommand =
            "alive(){ for q in \$p; do " +
                "s=\$(cat /proc/\$q/stat 2>/dev/null); [ -n \"\$s\" ] || continue; " +
                "s=\${s##*) }; s=\${s%% *}; " +
                "case \"\$s\" in Z|X) ;; *) return 0;; esac; done; return 1; }; "
        val stopCommand = when (termination) {
            ProcessTermination.TERM ->
                "kill -TERM \$p 2>/dev/null; " +
                    "sleep $TERM_GRACE_SECONDS; kill -KILL \$p 2>/dev/null; " +
                    "i=0; while [ \$i -lt 10 ] && alive; do sleep 1; i=\$((i+1)); done"
            ProcessTermination.INTERRUPT ->
                // Give tcpdump/arpspoof time to handle SIGINT cleanly and flush
                // their output. A zombie has already exited and must not delay
                // escalation; escalate only if a live process remains.
                aliveCommand +
                "kill -INT \$p 2>/dev/null; " +
                "i=0; while [ \$i -lt 5 ] && alive; do sleep 1; i=\$((i+1)); done; " +
                "if alive; then kill -TERM \$p 2>/dev/null; " +
                "sleep $TERM_GRACE_SECONDS; kill -KILL \$p 2>/dev/null; " +
                "i=0; while [ \$i -lt 10 ] && alive; do sleep 1; i=\$((i+1)); done; fi"
        }
        val script = "t(){ echo \$1; for c in \$(pgrep -P \$1); do t \$c; done; }; " +
            "p=\$(t $pid); $stopCommand; exit 0"
        try {
            val killer = (if (asSu) ProcessBuilder("su", "-c", script) else ProcessBuilder("sh", "-c", script))
                .redirectErrorStream(true)
                .start()
            killer.inputStream.use { it.readBytes() }
            killer.waitFor()
        } catch (e: Exception) {
            Logger.warning("ProcessManager: tree kill of pid=$pid failed: ${e.message}")
        }
    } else {
        Logger.warning("ProcessManager: wrapper pid unknown, destroying wrapper only")
    }
    process.destroyForcibly()
    // Reap the Java-side wrapper after the tree has exited. This is a bounded
    // wait and runs on Dispatchers.IO for ordered callers.
    runCatching { process.waitFor(2, TimeUnit.SECONDS) }
}
