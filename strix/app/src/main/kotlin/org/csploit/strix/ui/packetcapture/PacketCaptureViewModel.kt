package org.csploit.strix.ui.packetcapture

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import org.csploit.strix.core.ScanRegistry
import org.csploit.strix.data.NetworkManager
import org.csploit.strix.data.NetworkTarget
import org.csploit.strix.data.PacketCaptureRunner
import org.csploit.strix.ui.navigation.Routes
import javax.inject.Inject

@HiltViewModel
class PacketCaptureViewModel @Inject constructor(
    savedStateHandle: SavedStateHandle,
    private val captureRunner: PacketCaptureRunner,
    private val scanRegistry: ScanRegistry,
    private val networkManager: NetworkManager,
) : ViewModel() {

    private val targetArgument = savedStateHandle.get<String>("targets")?.trim().orEmpty()
    private val isGroupSession = savedStateHandle.contains("targets")
    private val parsedTargets = runCatching {
        NetworkTarget.parseList(targetArgument)
    }.getOrDefault(emptyList())

    val ip: String = savedStateHandle.get<String>("ip")?.trim().orEmpty()
    private val singleTarget = ip.takeIf(NetworkTarget::isValidIpv4)
    val targets: List<String> = if (isGroupSession) parsedTargets else listOfNotNull(singleTarget)

    private val targetParseError = when {
        isGroupSession && parsedTargets.isEmpty() -> "Invalid target list"
        !isGroupSession && ip.isNotEmpty() && singleTarget == null -> "Invalid IPv4 target"
        else -> null
    }

    private val tag: String = when {
        isGroupSession && parsedTargets.isNotEmpty() ->
            PacketCaptureRunner.groupSessionKey(parsedTargets)
        isGroupSession -> "pcap-group:invalid"
        ip.isNotEmpty() -> "pcap:$ip"
        else -> "pcap"
    }
    private val defaultFilter = when {
        isGroupSession && parsedTargets.isNotEmpty() ->
            PacketCaptureRunner.groupTargetFilter(parsedTargets)
        singleTarget != null -> PacketCaptureRunner.singleTargetFilter(singleTarget)
        else -> ""
    }
    private val defaultIface = networkManager.detectNetwork()?.interfaceName ?: "wlan0"

    private val _local = MutableStateFlow(
        LocalState(
            filter = defaultFilter,
            verbose = false,
            targets = targets,
            error = targetParseError,
        ),
    )

    val uiState: StateFlow<PacketCaptureUiState> = combine(
        captureRunner.sessions.map { it[tag] },
        _local,
    ) { session, local ->
        session.toUiState(local, defaultIface)
    }.stateIn(viewModelScope, SharingStarted.Eagerly, PacketCaptureUiState(
        filter = _local.value.filter,
        iface = defaultIface,
        targets = targets,
        error = targetParseError,
    ))

    private var captureJob: Job? = null

    fun setFilter(filter: String) {
        _local.value = _local.value.copy(filter = filter)
    }

    fun setVerbose(verbose: Boolean) {
        _local.value = _local.value.copy(verbose = verbose)
    }

    fun start() {
        val local = _local.value
        if (local.error != null) return
        if (targets.any { networkManager.isLocalIp(it) }) {
            _local.value = local.copy(error = "This device cannot be a packet-capture target")
            return
        }

        // Always cancel the job currently registered for this tag. A local
        // reference can be stale when another ViewModel instance replaced it;
        // joining only that stale job would overlap two tcpdump processes.
        val previous = scanRegistry.cancel(tag) ?: captureJob
        previous?.cancel()
        captureRunner.clear(tag)
        val label = when {
            isGroupSession -> "Packet capture ${targets.size} target${if (targets.size == 1) "" else "s"}"
            ip.isNotEmpty() -> "Packet capture $ip"
            else -> "Packet capture"
        }
        val deepLink = when {
            isGroupSession && targets.isNotEmpty() -> Routes.deepLinkPacketCaptureGroup(targets)
            !isGroupSession && ip.isNotEmpty() -> Routes.deepLinkPacketCapture(ip)
            else -> null
        }
        captureJob = scanRegistry.launch(
            id = tag,
            label = label,
            deepLink = deepLink,
        ) {
            // Do not overlap two tcpdump processes for the same session.
            previous?.join()
            captureRunner.capture(
                tag,
                filter = local.filter,
                verbose = local.verbose,
                targets = targets,
            )
            // Normal exit (tcpdump exited on its own — rare; usually stopped by user/cancel)
            val packets = captureRunner.sessionOf(tag)?.packetCount ?: 0
            scanRegistry.notifications.notifyScanComplete(
                title = "Packet capture stopped",
                message = "$label — $packets packets",
                deepLink = deepLink,
            )
        }
    }

    fun stop() {
        scanRegistry.cancel(tag)
        captureRunner.appendLog(tag, "[stopped by user]")
        captureJob = null
    }

    override fun onCleared() {
        super.onCleared()
        // captureJob lives in ScanRegistry.appScope and intentionally survives VM destruction.
    }
}
