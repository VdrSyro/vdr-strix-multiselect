package org.csploit.strix.core

/** Graceful termination signal used when a long-running tool is cancelled. */
enum class ProcessTermination(val signalName: String) {
    /** Default behavior: terminate the process tree, then force-kill survivors. */
    TERM("TERM"),

    /** Ask tools such as tcpdump to stop cleanly and flush their output first. */
    INTERRUPT("INT"),
}
