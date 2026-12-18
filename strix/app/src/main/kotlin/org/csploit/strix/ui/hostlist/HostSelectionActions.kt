package org.csploit.strix.ui.hostlist

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.AltRoute
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp

/** Actions available for one or more selected hosts. */
enum class HostSelectionAction {
    PORT_SCANNER,
    TRACEROUTE,
    PACKET_FORGER,
    SNIFFER,
    DNS_SPOOF,
    KILL,
    PACKET_CAPTURE,
}

private val multiHostActions = setOf(
    HostSelectionAction.SNIFFER,
    HostSelectionAction.DNS_SPOOF,
    HostSelectionAction.KILL,
    HostSelectionAction.PACKET_CAPTURE,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun HostSelectionActionSheet(
    selectedCount: Int,
    onActionSelected: (HostSelectionAction) -> Unit,
    onDismissRequest: () -> Unit,
) {
    ModalBottomSheet(onDismissRequest = onDismissRequest) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(bottom = 24.dp),
        ) {
            Text(
                text = "Select action",
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp),
            )
            Text(
                text = "$selectedCount ${if (selectedCount == 1) "host" else "hosts"} selected",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 4.dp),
            )

            HostSelectionAction.entries.forEach { action ->
                val enabled = selectedCount == 1 ||
                    (selectedCount >= 2 && action in multiHostActions)
                val contentColor = if (enabled) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f)
                }

                ListItem(
                    headlineContent = {
                        Text(
                            text = action.label,
                            color = contentColor,
                        )
                    },
                    supportingContent = {
                        if (!enabled) {
                            Text(
                                text = "Only 1 host",
                                color = contentColor,
                            )
                        }
                    },
                    leadingContent = {
                        Icon(
                            imageVector = action.icon,
                            contentDescription = null,
                            tint = contentColor,
                        )
                    },
                    modifier = Modifier.clickable(
                        enabled = enabled,
                        role = Role.Button,
                        onClick = { onActionSelected(action) },
                    ),
                )
            }
        }
    }
}

private val HostSelectionAction.label: String
    get() = when (this) {
        HostSelectionAction.PORT_SCANNER -> "Port Scanner"
        HostSelectionAction.TRACEROUTE -> "Traceroute"
        HostSelectionAction.PACKET_FORGER -> "Packet Forger"
        HostSelectionAction.SNIFFER -> "Sniffer"
        HostSelectionAction.DNS_SPOOF -> "DNS Spoof"
        HostSelectionAction.KILL -> "Kill"
        HostSelectionAction.PACKET_CAPTURE -> "Packet Capture"
    }

private val HostSelectionAction.icon: ImageVector
    get() = when (this) {
        HostSelectionAction.PORT_SCANNER -> Icons.Default.Radar
        HostSelectionAction.TRACEROUTE -> Icons.AutoMirrored.Filled.AltRoute
        HostSelectionAction.PACKET_FORGER -> Icons.AutoMirrored.Filled.Send
        HostSelectionAction.SNIFFER -> Icons.Default.Security
        HostSelectionAction.DNS_SPOOF -> Icons.Default.Dns
        HostSelectionAction.KILL -> Icons.Default.Block
        HostSelectionAction.PACKET_CAPTURE -> Icons.Default.NetworkCheck
    }
