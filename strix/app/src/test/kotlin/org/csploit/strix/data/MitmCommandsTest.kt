package org.csploit.strix.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MitmCommandsTest {

    @Test
    fun globalSetupContainsForwardingNatRouteAndPolicyRule() {
        val commands = MitmCommands.setupCommands("wlan0", "192.168.1.1", MitmMode.SNIFFER)

        assertEquals(8, commands.size)
        assertTrue(commands.any { it == "ndc ipfwd enable strix" })
        assertTrue(commands.any { it.contains("echo 1 > '/proc/sys/net/ipv4/ip_forward'") })
        assertTrue(commands.any { it == "iptables -F tetherctrl_FORWARD" })
        assertTrue(commands.any { it == "iptables -P FORWARD ACCEPT" })
        assertTrue(commands.any { it.contains("MASQUERADE") })
        assertTrue(commands.any { it.contains("ip route add default via '192.168.1.1' dev 'wlan0'") })
        assertTrue(commands.any { it.contains("ip rule add iif 'wlan0' lookup 'wlan0' pref 31500") })
    }

    @Test
    fun dnsSetupAddsOneRedirectRule() {
        val commands = MitmCommands.setupCommands("wlan0", "192.168.1.1", MitmMode.DNS_SPOOF)

        assertEquals(9, commands.size)
        assertEquals(1, commands.count { it.contains("REDIRECT --to-ports ${DnsSpoofServer.DEFAULT_PORT}") })
    }

    @Test
    fun killRulesAreProducedOncePerTarget() {
        val first = MitmCommands.killCommands("192.168.1.10", enable = true)
        val second = MitmCommands.killCommands("192.168.1.20", enable = true)

        assertEquals(4, first.size)
        assertEquals(4, second.size)
        assertTrue(first.all { it.contains("'192.168.1.10'") })
        assertTrue(second.all { it.contains("'192.168.1.20'") })
        assertFalse(first.any { it.contains("192.168.1.20") })
    }

    @Test(expected = IllegalArgumentException::class)
    fun killRulesRejectNonIpv4Target() {
        MitmCommands.killCommands("192.168.1.1;id", enable = true)
    }
}
