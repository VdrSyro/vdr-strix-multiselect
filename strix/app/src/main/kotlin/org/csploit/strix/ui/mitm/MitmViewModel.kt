package org.csploit.strix.ui.mitm

import android.net.Uri
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import org.csploit.strix.core.ProcessEvent
import org.csploit.strix.core.ScanRegistry
import org.csploit.strix.data.DnsEntry
import org.csploit.strix.data.DnsSpoofServer
import org.csploit.strix.data.MitmAttackCoordinator
import org.csploit.strix.data.MitmAttackRequest
import org.csploit.strix.data.MitmCapturedCredential
import org.csploit.strix.data.MitmMode
import org.csploit.strix.data.MitmRunner
import org.csploit.strix.data.MitmSessionStore
import org.csploit.strix.data.MitmTrafficParser
import org.csploit.strix.data.NetworkManager
import org.csploit.strix.data.NetworkTarget
import org.csploit.strix.data.PcapCaptureManager
import org.csploit.strix.ui.navigation.Routes
import javax.inject.Inject

internal sealed interface MitmEvent {
    data class SharePcap(val uri: Uri) : MitmEvent
    data class Message(val text: String) : MitmEvent
}

@HiltViewModel
class MitmViewModel @Inject constructor(
    savedStateHandle: SavedStateHandle,
    private val mitmRunner: MitmRunner,
    private val networkManager: NetworkManager,
    private val dnsSpoofServer: DnsSpoofServer,
    private val scanRegistry: ScanRegistry,
    private val store: MitmSessionStore,
    private val pcapCaptureManager: PcapCaptureManager,
    private val attackCoordinator: MitmAttackCoordinator,
) : ViewModel() {

    private val targetArgument = savedStateHandle.get<String>("targets")?.trim().orEmpty()
    private val isGroupSession = savedStateHandle.contains("targets")
    private val parsedTargets = runCatching { NetworkTarget.parseList(targetArgument) }.getOrDefault(emptyList())

    val ip: String = savedStateHandle["ip"] ?: parsedTargets.firstOrNull().orEmpty()
    val mac: String? = savedStateHandle.get<String>("mac")?.takeIf { it.isNotEmpty() }
    val targets: List<String> = if (isGroupSession) {
        parsedTargets
    } else {
        listOfNotNull(ip.takeIf { NetworkTarget.isValidIpv4(it) })
    }
    private val targetParseError = when {
        isGroupSession && parsedTargets.isEmpty() -> "Invalid target list"
        !isGroupSession && ip.isNotEmpty() && targets.isEmpty() -> "Invalid IPv4 target"
        else -> null
    }
    val isMultiTarget: Boolean = isGroupSession

    private val initialMode: MitmMode =
        runCatching { MitmMode.valueOf(savedStateHandle.get<String>("mode") ?: "") }
            .getOrDefault(MitmMode.SNIFFER)

    // Parsed group targets are already validated and numerically normalized.
    // Do not call the throwing group-id builder while constructing the VM for
    // an invalid deep link.
    private val groupId = if (isGroupSession) parsedTargets.joinToString(",") else ip
    private val sessionKey = if (isGroupSession) {
        MitmAttackCoordinator.sessionKey(groupId)
    } else {
        ip
    }

    private val _local: MutableStateFlow<LocalState>
    private val trafficParser = if (!isGroupSession) {
        MitmTrafficParser(
            ip = ip,
            log = { store.appendLog(ip, it) },
            onCredential = ::addCredential,
        )
    } else {
        null
    }

    // All MITM coroutines run in ScanRegistry.appScope so setup, teardown and
    // cleanup outlive the ViewModel (Stop then immediate back must not cut
    // iptables/ip_forward restoration). The arpspoof/sniffer tasks are owned by
    // ScanRegistry (cancelled by id); setup/kill jobs are tracked here.
    private var setupJob: Job? = null
    private var killJob: Job? = null
    private var pcapJob: Job? = null
    private val sessionOwner = "host:$ip"
    private var dnsSpoofActive = false

    // Set while a teardown is in flight so the process collectors don't mistake
    // our own cancellation for an unexpected exit and trigger a second teardown.
    @Volatile
    private var tearingDown = false

    init {
        val net = networkManager.detectNetwork()
        _local = MutableStateFlow(
            LocalState(
                mode = initialMode,
                gateway = net?.gatewayIp ?: "",
                iface = net?.interfaceName ?: "",
                dnsEntries = listOf(DnsEntry("", "")),
                targets = targets,
                localError = targetParseError,
            ),
        )

        // MITM modes are mutually exclusive per host — one session, one shared
        // arpspoof job. Opening this screen for a mode different from whatever
        // is stored for [ip] must tear down the previous mode (and drop its
        // stale session) so its notification/state doesn't leak into this one.
        if (!isGroupSession) {
            val existing = store.sessionOf(ip)
            if (existing != null && existing.mode != initialMode) {
                if (existing.isRunning) {
                    teardownMode(existing.mode, existing.killActive)
                }
                store.clear(ip)
            }
        }
    }

    private val _events = Channel<MitmEvent>(Channel.BUFFERED)
    internal val events = _events.receiveAsFlow()

    val uiState: StateFlow<MitmUiState> = combine(
        store.sessions.map { it[sessionKey] },
        _local,
        attackCoordinator.states.map { if (isGroupSession) it[groupId] else null },
    ) { session, local, group ->
        val base = session.toUiState(local)
        base.copy(
            isRunning = group?.let { it.isRunning || it.isStopping }
                ?: (base.isRunning || local.isStopping),
            isStopping = group?.isStopping ?: local.isStopping,
            pcapPath = group?.pcapPath ?: base.pcapPath,
            error = group?.error ?: base.error,
            targets = local.targets,
        )
    }.stateIn(
        viewModelScope,
        SharingStarted.Eagerly,
        null.toUiState(_local.value),
    )

    fun updateDnsEntry(index: Int, entry: DnsEntry) {
        val entries = _local.value.dnsEntries.toMutableList()
        if (index in entries.indices) {
            entries[index] = entry
            _local.value = _local.value.copy(dnsEntries = entries)
        }
    }

    fun addDnsEntry() {
        _local.value = _local.value.copy(dnsEntries = _local.value.dnsEntries + DnsEntry("", ""))
    }

    fun removeDnsEntry(index: Int) {
        val entries = _local.value.dnsEntries.toMutableList()
        if (index in entries.indices && entries.size > 1) {
            entries.removeAt(index)
            _local.value = _local.value.copy(dnsEntries = entries)
        }
    }

    fun setSavePcap(enabled: Boolean) {
        if (!uiState.value.isRunning) {
            _local.value = _local.value.copy(savePcap = enabled)
        }
    }

    fun start() {
        val local = _local.value
        if (local.gateway.isEmpty()) {
            _local.value = local.copy(localError = "No gateway detected")
            return
        }
        if (targets.isEmpty()) {
            _local.value = local.copy(localError = targetParseError ?: "No target selected")
            return
        }
        if (targets.any { networkManager.isLocalIp(it) }) {
            _local.value = local.copy(localError = "This device cannot be a MITM target")
            return
        }

        val validDns = local.dnsEntries.filter {
            it.hostname.isNotBlank() && it.address.isNotBlank()
        }
        if (local.mode == MitmMode.DNS_SPOOF && validDns.isEmpty()) {
            _local.value = local.copy(localError = "Add at least one DNS entry")
            return
        }

        if (isGroupSession) {
            startGroup(local, validDns)
            return
        }

        stopAll()
        store.resetForNewRun(ip, local.mode)
        _local.value = local.copy(localError = null, pcapPath = null, isStopping = false)
        tearingDown = false
        val mode = local.mode
        // Stop-then-immediately-Start: the previous run's cleanup must finish
        // before our setup, or it would revert the rules we are about to apply.
        val pendingTeardown = store.teardownOf(ip)

        // Setup runs in appScope and is tracked as setupJob so Stop can cancel
        // it mid-sequence — before this fix the ~8 su setup commands (and then
        // arpspoof/tcpdump) kept running after Stop. On cancel/failure we revert
        // whatever setup already applied.
        setupJob = scanRegistry.appScope.launch {
            try {
                pendingTeardown?.join()
                mitmRunner.setup(sessionOwner, mode) { store.appendLog(ip, it) }
                store.appendLog(ip, "[+] Setup complete — starting MITM")
                startMitmProcesses(mode, validDns, local.savePcap)
            } catch (ce: CancellationException) {
                // Stop landed during setup: teardownMode() will run cleanup.
                throw ce
            } catch (e: Exception) {
                store.appendLog(ip, "[!] Setup error: ${e.message}")
                store.setRunning(ip, mode, false)
                teardownMode(mode, wasKilled = false)
            }
        }
    }

    private fun startGroup(local: LocalState, validDns: List<DnsEntry>) {
        _local.value = local.copy(localError = null, pcapPath = null, isStopping = false)
        attackCoordinator.start(
            MitmAttackRequest(
                groupId = groupId,
                targets = targets,
                mode = local.mode,
                dnsEntries = validDns,
                savePcap = local.savePcap && local.mode == MitmMode.SNIFFER,
                deepLink = Routes.deepLinkMitmGroup(targets, local.mode.name),
            ),
        )
    }

    private fun startMitmProcesses(mode: MitmMode, validDns: List<DnsEntry>, savePcap: Boolean) {
        // arpspoof for both modes: ettercap's own ARP poisoner (-M arp) is
        // broken on Android, so we always rely on the external arpspoof to
        // route the victim's traffic through us.
        scanRegistry.launch(
            id = "mitm-arp:$ip",
            label = "ARP spoof $ip",
            deepLink = Routes.deepLinkMitm(ip, mac ?: "", mode.name),
        ) {
            try {
                store.appendLog(ip, "[+] ARP poisoning active")
                mitmRunner.startArpSpoof(ip).collect { event ->
                    handleArpSpoofEvent(event, { store.appendLog(ip, it) }) {
                        onProcessDied(mode, "arpspoof")
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {}
        }

        when (mode) {
            MitmMode.SNIFFER -> {
                scanRegistry.launch(
                    id = "mitm-sniff:$ip",
                    label = "Credential sniffer $ip",
                    deepLink = Routes.deepLinkMitm(ip, mac ?: "", mode.name),
                ) {
                    try {
                        store.appendLog(ip, "[+] Starting credential sniffer (tcpdump)...")
                        mitmRunner.startCredentialSniffer(ip).collect { event ->
                            handleSnifferEvent(
                                event,
                                log = { store.appendLog(ip, it) },
                                onTraffic = { line -> trafficParser?.parse(line) },
                            ) { onProcessDied(mode, "sniffer") }
                        }
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (e: Exception) {
                        store.appendLog(ip, "[sniffer error: ${e.message}]")
                    }
                }

                if (savePcap) {
                    val file = runCatching { pcapCaptureManager.createCaptureFile() }
                        .getOrElse { error ->
                            val message = error.message ?: error.javaClass.simpleName
                            store.appendLog(ip, "[!] Could not create PCAP: $message")
                            store.setError(ip, "PCAP capture failed: $message")
                            null
                        }
                    if (file != null) {
                        _local.value = _local.value.copy(pcapPath = file.absolutePath)
                        store.setPcapPath(ip, file.absolutePath)
                        store.appendLog(ip, "[+] Saving PCAP: ${file.absolutePath}")
                        pcapJob = scanRegistry.launch(
                            id = "mitm-pcap:$ip",
                            label = "PCAP dump $ip",
                            deepLink = Routes.deepLinkMitm(ip, mac ?: "", mode.name),
                        ) {
                            try {
                                pcapCaptureManager.startCapture(file).collect { event ->
                                    handlePcapEvent(event, { store.appendLog(ip, it) }) {
                                        // The optional PCAP side-car must not stop
                                        // ARP poisoning or credential parsing.
                                        store.appendLog(ip, "[!] PCAP dump stopped — MITM continues")
                                    }
                                }
                            } catch (ce: CancellationException) {
                                throw ce
                            } catch (e: Exception) {
                                store.appendLog(ip, "[pcap error: ${e.message}]")
                            }
                        }
                    }
                }
            }
            MitmMode.DNS_SPOOF -> {
                val upstream = networkManager.detectNetwork()?.gatewayIp ?: "8.8.8.8"
                dnsSpoofServer.start(validDns, upstream) { line -> store.appendLog(ip, line) }
                store.setDnsOwner(ip, sessionOwner)
                dnsSpoofActive = true
            }
            MitmMode.KILL -> {
                // arpspoof routes victim's traffic through us; the kill rules
                // drop/RST every forwarded packet so the victim loses
                // connectivity until we stop. Tracked as killJob and run in
                // appScope so Stop can cancel it — and so teardown can wait for
                // it before removing the rules.
                killJob = scanRegistry.appScope.launch {
                    mitmRunner.applyKillRules(sessionOwner, ip) { store.appendLog(ip, it) }
                    store.setKillActive(ip, true)
                    store.appendLog(ip, "[!] connection killed")
                }
            }
        }
    }

    /**
     * A MITM subprocess terminated on its own (not via our Stop). Reflect the
     * real state and tear the rest down + clean up, unless a teardown is
     * already running (in which case this death is our own doing).
     */
    private fun onProcessDied(mode: MitmMode, which: String) {
        if (tearingDown) return
        if (store.sessionOf(ip)?.isRunning != true) return
        store.appendLog(ip, "[!] $which stopped — ending MITM")
        val wasKilled = store.sessionOf(ip)?.killActive ?: false
        store.setRunning(ip, mode, false)
        store.setKillActive(ip, false)
        teardownMode(mode, wasKilled)
    }

    fun stop() {
        if (isGroupSession) {
            attackCoordinator.stop(groupId)
            return
        }
        val session = store.sessionOf(ip)
        val mode = session?.mode ?: _local.value.mode
        val wasKilled = session?.killActive ?: false
        store.appendLog(ip, "[stopped by user]")
        store.setRunning(ip, mode, false)
        store.setKillActive(ip, false)
        teardownMode(mode, wasKilled)
    }

    /**
     * Cancel every process for [mode] and undo its system-level changes (kill
     * rules, iptables cleanup). Shared by [stop] and the mode-switch
     * reconciliation in `init`.
     */
    private fun teardownMode(mode: MitmMode, wasKilled: Boolean) {
        tearingDown = true
        _local.value = _local.value.copy(isStopping = true)
        val pending = stopAll()
        // Cleanup runs in appScope (not viewModelScope) so Stop-then-back can't
        // cancel it half-way; MitmRunner.cleanup/removeKillRules are themselves
        // NonCancellable. We join the cancelled setup/kill jobs first so their
        // partial su commands have stopped before we revert them.
        val previousTeardown = store.teardownOf(ip)
        val job = scanRegistry.appScope.launch {
            try {
                // Every long-running child must have handled SIGINT and exited
                // before shared network state is restored.
                pending.forEach { runCatching { it.join() } }
                // A setup cancelled at the same instant may have registered a
                // process just after the first pass; catch that race as well.
                stopAll().forEach { runCatching { it.join() } }
                previousTeardown?.join()
                if (wasKilled) mitmRunner.removeKillRules(sessionOwner, ip)
                mitmRunner.cleanup(sessionOwner, mode)
            } finally {
                tearingDown = false
                _local.value = _local.value.copy(isStopping = false)
            }
        }
        store.setTeardown(ip, job)
    }

    /** Cancel every running MITM coroutine. Returns all jobs to join. */
    private fun stopAll(): List<Job> {
        // Cancel setup first so it cannot register a new process after the
        // process pass below.
        setupJob?.cancel()
        killJob?.cancel()

        val registryJobs = listOfNotNull(
            scanRegistry.cancel("mitm-arp:$ip"),
            scanRegistry.cancel("mitm-sniff:$ip"),
            scanRegistry.cancel("mitm-pcap:$ip"),
        )
        if (dnsSpoofActive || store.dnsOwnerOf(ip) == sessionOwner) {
            dnsSpoofServer.stop()
            store.setDnsOwner(ip, null)
            dnsSpoofActive = false
        }

        val localJobs = listOfNotNull(setupJob, killJob, pcapJob)
        setupJob = null
        killJob = null
        pcapJob = null
        return (registryJobs + localJobs).distinct()
    }

    fun clearError() {
        _local.value = _local.value.copy(localError = null)
        store.setError(sessionKey, null)
    }

    fun sharePcap() {
        val path = if (isGroupSession) {
            attackCoordinator.states.value[groupId]?.pcapPath
                ?: store.sessionOf(sessionKey)?.pcapPath
        } else {
            store.sessionOf(ip)?.pcapPath ?: _local.value.pcapPath
        }
        if (path.isNullOrBlank()) {
            viewModelScope.launch { _events.send(MitmEvent.Message("No PCAP file available")) }
            return
        }
        val file = pcapCaptureManager.fileAt(path)
        if (!pcapCaptureManager.isComplete(file)) {
            viewModelScope.launch { _events.send(MitmEvent.Message("PCAP file is not complete")) }
            return
        }
        viewModelScope.launch {
            runCatching { pcapCaptureManager.shareUri(file) }
                .onSuccess { _events.send(MitmEvent.SharePcap(it)) }
                .onFailure { _events.send(MitmEvent.Message("Could not share PCAP: ${it.message}")) }
        }
    }

    private fun addCredential(protocol: String, endpoint: String, user: String, pass: String) {
        val added = store.addCredential(
            ip,
            MitmCapturedCredential(
                protocol = protocol,
                endpoint = endpoint,
                user = user,
                pass = pass,
            ),
        )
        if (added) {
            scanRegistry.notifications.notifyCredentialCaptured(
                host = "$protocol $endpoint",
                credential = "$user:$pass",
                deepLink = Routes.deepLinkMitm(ip, mac ?: "", _local.value.mode.name),
            )
        }
    }

    override fun onCleared() {
        super.onCleared()
        // The arpspoof/sniffer tasks live in ScanRegistry.appScope and survive VM destruction
        // so the attack continues while the user navigates around. DnsSpoofServer already
        // uses its own singleton scope. Call stop() explicitly from the UI to end.
    }
}
