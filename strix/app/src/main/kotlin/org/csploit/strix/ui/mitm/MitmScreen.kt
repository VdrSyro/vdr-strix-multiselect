package org.csploit.strix.ui.mitm

import android.content.ClipData
import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.csploit.strix.data.MitmMode
import org.csploit.strix.data.PcapCaptureManager

@Composable
fun MitmScreen(
    onBack: () -> Unit,
    viewModel: MitmViewModel = hiltViewModel(),
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val listState = rememberLazyListState()
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(uiState.logLines.size) {
        if (uiState.logLines.isNotEmpty()) {
            listState.animateScrollToItem(uiState.logLines.size - 1)
        }
    }

    LaunchedEffect(Unit) {
        viewModel.events.collect { event ->
            when (event) {
                is MitmEvent.SharePcap -> {
                    val send = Intent(Intent.ACTION_SEND).apply {
                        type = PcapCaptureManager.MIME_TYPE
                        putExtra(Intent.EXTRA_STREAM, event.uri)
                        putExtra(Intent.EXTRA_SUBJECT, "Strix PCAP capture")
                        clipData = ClipData.newRawUri("", event.uri)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }
                    context.startActivity(Intent.createChooser(send, "Share PCAP"))
                }
                is MitmEvent.Message -> snackbarHostState.showSnackbar(event.text)
            }
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            MitmTopBar(
                uiState = uiState,
                targets = uiState.targets,
                onBack = onBack,
                onStart = { viewModel.start() },
                onStop = { viewModel.stop() },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier.fillMaxSize().padding(padding),
        ) {
            // Network info
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp),
                horizontalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text(
                    "Interface: ${uiState.iface}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            if (uiState.targets.size > 1) {
                val status = when {
                    uiState.isStopping -> "Stopping targets"
                    uiState.isRunning -> "Active targets"
                    else -> "Targets"
                }
                Text(
                    "$status (${uiState.targets.size}): ${uiState.targets.joinToString(", ")}",
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.primary,
                )
            }

            // DNS entries editor (only in DNS_SPOOF mode)
            if (uiState.mode == MitmMode.DNS_SPOOF) {
                DnsEntriesEditor(
                    entries = uiState.dnsEntries,
                    enabled = !uiState.isRunning,
                    onUpdate = { i, e -> viewModel.updateDnsEntry(i, e) },
                    onAdd = { viewModel.addDnsEntry() },
                    onRemove = { viewModel.removeDnsEntry(it) },
                )
            }

            // Kill status banner
            if (uiState.mode == MitmMode.KILL && uiState.isRunning) {
                KillStatusBanner(uiState.killActive)
            }

            // Error banner
            uiState.error?.let { error ->
                MitmErrorBanner(error)
            }

            // Optional binary capture side-car. The credential tcpdump keeps
            // streaming to stdout independently.
            if (uiState.mode == MitmMode.SNIFFER) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Save .pcap", style = MaterialTheme.typography.labelLarge)
                        Text(
                            "Runs a second tcpdump in parallel",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = uiState.savePcap,
                        onCheckedChange = viewModel::setSavePcap,
                        enabled = !uiState.isRunning,
                    )
                }

                uiState.pcapPath?.let { path ->
                    Text(
                        path,
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (!uiState.isRunning) {
                        Button(
                            onClick = viewModel::sharePcap,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                        ) {
                            Text("Share PCAP")
                        }
                    }
                }
            }

            // Captured credentials
            if (uiState.credentials.isNotEmpty()) {
                Text(
                    "Captured Credentials (${uiState.credentials.size})",
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.error,
                )
                for (cred in uiState.credentials) {
                    CredentialCard(cred)
                }
                Spacer(Modifier.height(4.dp))
            }

            // Live log
            MitmLogList(uiState.logLines, listState)
        }
    }
}
