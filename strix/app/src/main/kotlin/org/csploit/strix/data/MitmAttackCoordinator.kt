package org.csploit.strix.data

import android.net.Uri
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.csploit.strix.core.Logger
import org.csploit.strix.core.ProcessEvent
import org.csploit.strix.core.ScanRegistry
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import javax.inject.Inject
import javax.inject.Singleton

/** Immutable request for one multi-target MITM group. */
data class MitmAttackRequest(
    val groupId: String,
    val targets: List<String>,
    val mode: MitmMode,
    val dnsEntries: List<DnsEntry> = emptyList(),
    val savePcap: Boolean = false,
    val deepLink: Uri? = null,
    val runToken: Long = System.nanoTime(),
)

/** Observable state for a multi-target MITM group. */
data class MitmAttackState(
    val groupId: String,
    val targets: List<String>,
    val mode: MitmMode,
    val isRunning: Boolean = false,
    val isStopping: Boolean = false,
    val pcapPath: String? = null,
    val error: String? = null,
    val runToken: Long,
)

/**
 * Owns one shared MITM setup and every child process belonging to a target
 * group. A group has one global network snapshot, one cleanup and one
 * foreground-service task, regardless of how many victims are selected.
 */
@Singleton
class MitmAttackCoordinator @Inject constructor(
    private val mitmRunner: MitmRunner,
    private val pcapCaptureManager: PcapCaptureManager,
    private val networkManager: NetworkManager,
    private val dnsSpoofServer: DnsSpoofServer,
    private val scanRegistry: ScanRegistry,
    private val store: MitmSessionStore,
) {

    private val _states = MutableStateFlow<Map<String, MitmAttackState>>(emptyMap())
    val states: StateFlow<Map<String, MitmAttackState>> = _states.asStateFlow()

    private val runtimes = ConcurrentHashMap<String, Job>()

    fun start(request: MitmAttackRequest): Job {
        val targets = NetworkTarget.normalize(request.targets)
        require(targets.isNotEmpty()) { "No MITM targets" }
        require(targets.none { networkManager.isLocalIp(it) }) {
            "This device cannot be a MITM target"
        }

        val effective = request.copy(targets = targets)
        val previous = runtimes[effective.groupId]
        previous?.cancel()

        val job = scanRegistry.launch(
            id = taskId(effective.groupId),
            label = "MITM ${targets.size} target${if (targets.size == 1) "" else "s"}",
            deepLink = effective.deepLink,
        ) {
            // A replacement must not set up networking while the previous run
            // is still restoring it.
            previous?.join()
            runGroup(effective)
        }
        runtimes[effective.groupId] = job
        return job
    }

    fun stop(groupId: String) {
        val job = runtimes[groupId] ?: return
        if (!job.isActive) return
        store.appendLog(sessionKey(groupId), "[stopped by user]")
        updateState(groupId) { it.copy(isStopping = true) }
        job.cancel()
    }

    private suspend fun runGroup(request: MitmAttackRequest) {
        val key = sessionKey(request.groupId)
        var setupAttempted = false
        var dnsStarted = false
        val childJobs = mutableListOf<Job>()

        try {
            store.resetForNewRun(key, request.mode)
            updateState(request) {
                it.copy(
                    isRunning = true,
                    isStopping = false,
                    pcapPath = null,
                    error = null,
                )
            }

            setupAttempted = true
            mitmRunner.setup(key, request.mode) { store.appendLog(key, it) }
            store.appendLog(key, "[+] Setup complete — starting MITM for ${request.targets.size} target(s)")
            store.setRunning(key, request.mode, true)
            updateState(request) { it.copy(isRunning = true, isStopping = false) }

            if (request.mode == MitmMode.DNS_SPOOF) {
                val upstream = networkManager.detectNetwork()?.gatewayIp ?: "8.8.8.8"
                dnsSpoofServer.start(request.dnsEntries, upstream) { store.appendLog(key, it) }
                store.setDnsOwner(key, key)
                dnsStarted = true
            }

            if (request.mode == MitmMode.KILL) {
                for (target in request.targets) {
                    mitmRunner.applyKillRules(key, target) { store.appendLog(key, it) }
                }
                store.setKillActive(key, true)
                store.appendLog(key, "[!] connections killed for ${request.targets.size} target(s)")
            }

            coroutineScope {
                // Register every long-running child with ScanRegistry so the
                // foreground-service lifecycle and process accounting include
                // every ARP direction, sniffer and PCAP side-car.
                for (target in request.targets) {
                    for (reverse in arpDirections(request.targets.size)) {
                        val direction = if (reverse) "gateway→victim" else "victim→gateway"
                        val child = launch(start = CoroutineStart.LAZY) {
                            collectArpSpoof(request, target, reverse)
                        }
                        childJobs += child
                        scanRegistry.track(
                            id = childTaskId(request.groupId, target, "arp-$direction"),
                            label = "ARP spoof $target ($direction)",
                            deepLink = request.deepLink,
                            job = child,
                        )
                        child.start()
                    }
                    if (request.mode == MitmMode.SNIFFER) {
                        val child = launch(start = CoroutineStart.LAZY) {
                            collectCredentialSniffer(request, target)
                        }
                        childJobs += child
                        scanRegistry.track(
                            id = childTaskId(request.groupId, target, "sniffer"),
                            label = "Credential sniffer $target",
                            deepLink = request.deepLink,
                            job = child,
                        )
                        child.start()
                    }
                }

                if (request.mode == MitmMode.SNIFFER && request.savePcap) {
                    val file = runCatching { pcapCaptureManager.createCaptureFile() }
                        .getOrElse { error ->
                            val message = error.message ?: error.javaClass.simpleName
                            store.appendLog(key, "[!] Could not create PCAP: $message")
                            store.setError(key, "PCAP capture failed: $message")
                            null
                        }
                    if (file != null) {
                        updateState(request) { it.copy(pcapPath = file.absolutePath) }
                        store.setPcapPath(key, file.absolutePath)
                        store.appendLog(key, "[+] Saving PCAP: ${file.absolutePath}")
                        val child = launch(start = CoroutineStart.LAZY) {
                            try {
                                collectPcap(request, file)
                            } catch (cancelled: CancellationException) {
                                throw cancelled
                            } catch (error: Exception) {
                                // The binary side-car is optional; a tcpdump failure
                                // must not tear down ARP poisoning or credential parsing.
                                val message = error.message ?: error.javaClass.simpleName
                                store.appendLog(key, "[!] PCAP capture failed: $message")
                                store.setError(key, "PCAP capture failed: $message")
                            }
                        }
                        childJobs += child
                        scanRegistry.track(
                            id = childTaskId(request.groupId, "global", "pcap"),
                            label = "PCAP dump",
                            deepLink = request.deepLink,
                            job = child,
                        )
                        child.start()
                    }
                }

                // The group owns all registered children. Cancelling the group
                // must stop and join every process before shared networking is
                // restored in the outer finally block.
                awaitCancellation()
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            val message = error.message ?: error.javaClass.simpleName
            store.appendLog(key, "[!] MITM failed: $message")
            store.setError(key, message)
            updateState(request) { it.copy(error = message) }
        } finally {
            withContext(NonCancellable) {
                // Join every child after cancellation so its SIGINT cleanup
                // finishes before shared network state is restored.
                // The children are structured children of the cancelled scope,
                // so they have already started their SIGINT cleanup. Joining
                // them here guarantees it finishes before network restoration.
                childJobs.forEach { job ->
                    runCatching { job.join() }
                }
                if (dnsStarted && store.dnsOwnerOf(key) == key) {
                    dnsSpoofServer.stop()
                    store.setDnsOwner(key, null)
                }
                if (request.mode == MitmMode.KILL) {
                    for (target in request.targets) {
                        runCatching { mitmRunner.removeKillRules(key, target) }
                    }
                }
                if (setupAttempted) {
                    runCatching { mitmRunner.cleanup(key, request.mode) }
                        .onFailure { Logger.error("MITM cleanup failed: ${it.message}") }
                }
                store.setRunning(key, request.mode, false)
                store.setKillActive(key, false)
                updateState(request) {
                    it.copy(isRunning = false, isStopping = false)
                }
            }
        }
    }

    private suspend fun collectArpSpoof(
        request: MitmAttackRequest,
        target: String,
        reverse: Boolean,
    ) {
        val key = sessionKey(request.groupId)
        val direction = if (reverse) "gateway→victim" else "victim→gateway"
        store.appendLog(key, "[+] ARP poisoning active ($direction): $target")
        mitmRunner.startArpSpoof(target, reverse).collect { event ->
            when (event) {
                is ProcessEvent.StdoutLine -> Unit
                is ProcessEvent.StderrLine -> {
                    if (event.line.contains("couldn't") || event.line.contains("error")) {
                        store.appendLog(key, "[arpspoof] ${event.line}")
                    }
                }
                is ProcessEvent.Exited -> {
                    throw IllegalStateException("arpspoof exited with code ${event.code}")
                }
                is ProcessEvent.Killed -> {
                    throw IllegalStateException("arpspoof killed by signal ${event.signal}")
                }
            }
        }
    }

    private suspend fun collectCredentialSniffer(request: MitmAttackRequest, target: String) {
        val key = sessionKey(request.groupId)
        val parser = MitmTrafficParser(
            ip = target,
            log = { store.appendLog(key, it) },
            onCredential = { protocol, endpoint, user, pass ->
                val added = store.addCredential(
                    key,
                    MitmCapturedCredential(
                        protocol = protocol,
                        endpoint = endpoint,
                        user = user,
                        pass = pass,
                        targetIp = target,
                    ),
                )
                if (added) {
                    scanRegistry.notifications.notifyCredentialCaptured(
                        host = "$protocol $target $endpoint",
                        credential = "$user:$pass",
                        deepLink = request.deepLink,
                    )
                }
            },
        )
        store.appendLog(key, "[+] Starting credential sniffer for $target")
        mitmRunner.startCredentialSniffer(target).collect { event ->
            when (event) {
                is ProcessEvent.StdoutLine -> {
                    parser.parse(event.line)
                    val trimmed = event.line.trim()
                    if (trimmed.isNotEmpty() && !trimmed.startsWith("E.")) {
                        store.appendLog(key, "[tcp] ${trimmed.take(100)}")
                    }
                }
                is ProcessEvent.StderrLine -> {
                    if (event.line.contains("listening on") || event.line.contains("packets")) {
                        store.appendLog(key, "[sniffer] ${event.line}")
                    }
                }
                is ProcessEvent.Exited -> {
                    throw IllegalStateException("credential sniffer exited with code ${event.code}")
                }
                is ProcessEvent.Killed -> {
                    throw IllegalStateException("credential sniffer killed by signal ${event.signal}")
                }
            }
        }
    }

    private suspend fun collectPcap(request: MitmAttackRequest, file: File) {
        val key = sessionKey(request.groupId)
        pcapCaptureManager.startCapture(file).collect { event ->
            when (event) {
                is ProcessEvent.StdoutLine -> Unit
                is ProcessEvent.StderrLine -> {
                    if (event.line.contains("listening on") || event.line.contains("packets")) {
                        store.appendLog(key, "[pcap] ${event.line}")
                    }
                }
                is ProcessEvent.Exited -> {
                    throw IllegalStateException("PCAP dump exited with code ${event.code}")
                }
                is ProcessEvent.Killed -> {
                    throw IllegalStateException("PCAP dump killed by signal ${event.signal}")
                }
            }
        }
    }

    private fun updateState(groupId: String, transform: (MitmAttackState) -> MitmAttackState) {
        _states.update { current ->
            val existing = current[groupId] ?: return@update current
            current + (groupId to transform(existing))
        }
    }

    private fun updateState(request: MitmAttackRequest, transform: (MitmAttackState) -> MitmAttackState) {
        _states.update { current ->
            val existing = current[request.groupId]
            if (existing != null && existing.runToken > request.runToken) {
                // A newer replacement already owns this group id.
                current
            } else {
                val base = existing?.takeIf { it.runToken == request.runToken }
                    ?: MitmAttackState(
                        groupId = request.groupId,
                        targets = request.targets,
                        mode = request.mode,
                        runToken = request.runToken,
                    )
                current + (request.groupId to transform(base))
            }
        }
    }

    companion object {
        fun groupId(targets: List<String>): String = NetworkTarget.normalize(targets).joinToString(",")
        fun sessionKey(groupId: String): String = "group:$groupId"
        fun taskId(groupId: String): String = "mitm-group:$groupId"

        internal fun childTaskId(groupId: String, target: String, kind: String): String =
            "${taskId(groupId)}:$target:$kind"

        /** One direction for a single target; both directions for a group. */
        fun arpDirections(targetCount: Int): List<Boolean> =
            if (targetCount > 1) listOf(false, true) else listOf(false)
    }
}
