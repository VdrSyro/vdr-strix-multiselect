package org.csploit.strix.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkTargetTest {

    @Test
    fun acceptsOnlyLiteralIpv4Addresses() {
        assertTrue(NetworkTarget.isValidIpv4("192.168.1.10"))
        assertTrue(NetworkTarget.isValidIpv4("0.0.0.0"))
        assertTrue(NetworkTarget.isValidIpv4("255.255.255.255"))

        assertFalse(NetworkTarget.isValidIpv4("192.168.1.256"))
        assertFalse(NetworkTarget.isValidIpv4("192.168.1"))
        assertFalse(NetworkTarget.isValidIpv4("host;id"))
        assertFalse(NetworkTarget.isValidIpv4("192.168.1.10'"))
        assertFalse(NetworkTarget.isValidIpv4(""))
        assertTrue(NetworkTarget.isValidIpv4("192.168.1.008"))
    }

    @Test
    fun parseListValidatesDeduplicatesAndSorts() {
        assertEquals(
            listOf("10.0.0.2", "10.0.0.10", "192.168.1.5"),
            NetworkTarget.parseList("192.168.1.5, 10.0.0.10,10.0.0.2,10.0.0.10"),
        )
        assertEquals(emptyList<String>(), NetworkTarget.parseList(null))
        assertEquals(emptyList<String>(), NetworkTarget.parseList(""))
        assertEquals(
            listOf("192.168.1.8"),
            NetworkTarget.parseList("192.168.1.008,192.168.1.8"),
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun parseListRejectsMaliciousTarget() {
        NetworkTarget.parseList("192.168.1.1;id")
    }
}
