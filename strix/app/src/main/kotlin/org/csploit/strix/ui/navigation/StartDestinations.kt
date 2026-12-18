package org.csploit.strix.ui.navigation

import android.content.Intent
import androidx.navigation.NavGraphBuilder
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.composable
import androidx.navigation.navArgument
import androidx.navigation.navDeepLink
import androidx.navigation.navOptions
import kotlinx.coroutines.flow.StateFlow
import org.csploit.strix.domain.model.Host
import org.csploit.strix.ui.hostdetail.HostDetailScreen
import org.csploit.strix.ui.hostlist.HostListScreen
import org.csploit.strix.ui.hostlist.HostSelectionAction
import org.csploit.strix.ui.splash.SplashScreen

/** Splash, host list and host detail: the entry flow of the app. */
internal fun NavGraphBuilder.startDestinations(
    navController: NavHostController,
    intentFlow: StateFlow<Intent?>?,
) {
    composable(Routes.SPLASH) {
        SplashScreen(
            onStartupComplete = {
                val pendingDeepLink = intentFlow?.value?.data
                // navigate(Uri, NavOptions) explicitly: a trailing-lambda
                // call would resolve to the type-safe navigate<T>(route: T)
                // overload and try to serialize the Uri. A stale
                // notification may carry a URI from an older route shape:
                // navigate(Uri) throws if nothing matches, so fall back to
                // the host list instead of crashing.
                val handled = pendingDeepLink != null && runCatching {
                    navController.navigate(
                        pendingDeepLink,
                        navOptions { popUpTo(Routes.SPLASH) { inclusive = true } },
                    )
                }.isSuccess
                if (!handled) {
                    navController.navigate(Routes.HOST_LIST) {
                        popUpTo(Routes.SPLASH) { inclusive = true }
                    }
                }
            },
        )
    }
    composable(
        Routes.HOST_LIST,
        deepLinks = listOf(navDeepLink { uriPattern = Routes.deepLinkPattern(Routes.HOST_LIST) }),
    ) {
        HostListScreen(
            onHostClick = { host, _ ->
                // A manual host nobody discovered yet has no MAC, only the placeholder.
                navController.navigate(Routes.hostDetail(host.ip, host.mac.takeIf { it != Host.MANUAL_MAC }, host.name))
            },
            onSelectionAction = { action, selectedHosts ->
                val targetIps = selectedHosts.map { it.ip }
                if (targetIps.size == 1) {
                    val host = selectedHosts.first()
                    val mac = host.mac.takeIf { it != Host.MANUAL_MAC }.orEmpty()
                    when (action) {
                        HostSelectionAction.PORT_SCANNER ->
                            navController.navigate(Routes.portScanner(host.ip))
                        HostSelectionAction.TRACEROUTE ->
                            navController.navigate(Routes.traceroute(host.ip))
                        HostSelectionAction.PACKET_FORGER ->
                            navController.navigate(Routes.packetForger(host.ip, mac))
                        HostSelectionAction.SNIFFER ->
                            navController.navigate(Routes.mitm(host.ip, mac, "SNIFFER"))
                        HostSelectionAction.DNS_SPOOF ->
                            navController.navigate(Routes.mitm(host.ip, mac, "DNS_SPOOF"))
                        HostSelectionAction.KILL ->
                            navController.navigate(Routes.mitm(host.ip, mac, "KILL"))
                        HostSelectionAction.PACKET_CAPTURE ->
                            navController.navigate(Routes.packetCapture(host.ip))
                    }
                } else if (targetIps.size >= 2) {
                    when (action) {
                        HostSelectionAction.SNIFFER ->
                            navController.navigate(Routes.mitmGroup(targetIps, "SNIFFER"))
                        HostSelectionAction.DNS_SPOOF ->
                            navController.navigate(Routes.mitmGroup(targetIps, "DNS_SPOOF"))
                        HostSelectionAction.KILL ->
                            navController.navigate(Routes.mitmGroup(targetIps, "KILL"))
                        HostSelectionAction.PACKET_CAPTURE ->
                            navController.navigate(Routes.packetCaptureGroup(targetIps))
                        HostSelectionAction.PORT_SCANNER,
                        HostSelectionAction.TRACEROUTE,
                        HostSelectionAction.PACKET_FORGER -> Unit
                    }
                }
            },
            onWifiKeygen = {
                navController.navigate(Routes.WIFI_KEYGEN)
            },
            onMsf = {
                navController.navigate(Routes.MSF)
            },
            onSettings = {
                navController.navigate(Routes.SETTINGS)
            },
            onLogs = {
                navController.navigate(Routes.LOGS)
            },
        )
    }
    composable(
        Routes.HOST_DETAIL,
        arguments = listOf(
            navArgument("ip") { type = NavType.StringType },
            navArgument("mac") { type = NavType.StringType; defaultValue = "" },
            navArgument("name") { type = NavType.StringType; defaultValue = "" },
        ),
    ) {
        val mac = it.arguments?.getString("mac") ?: ""
        HostDetailScreen(
            onBack = { navController.popBackStack() },
            onPortScanner = { ip ->
                navController.navigate(Routes.portScanner(ip))
            },
            onTraceroute = { ip ->
                navController.navigate(Routes.traceroute(ip))
            },
            onPacketForger = { ip ->
                navController.navigate(Routes.packetForger(ip, mac))
            },
            onMitmSniffer = { ip ->
                navController.navigate(Routes.mitm(ip, mac, "SNIFFER"))
            },
            onMitmDnsSpoof = { ip ->
                navController.navigate(Routes.mitm(ip, mac, "DNS_SPOOF"))
            },
            onMitmKill = { ip ->
                navController.navigate(Routes.mitm(ip, mac, "KILL"))
            },
            onPacketCapture = { ip ->
                navController.navigate(Routes.packetCapture(ip))
            },
        )
    }
}
