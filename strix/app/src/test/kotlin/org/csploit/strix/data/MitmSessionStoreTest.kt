package org.csploit.strix.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MitmSessionStoreTest {

    @Test
    fun identicalCredentialsFromDifferentTargetsRemainDistinct() {
        val store = MitmSessionStore()
        val first = MitmCapturedCredential(
            protocol = "HTTP",
            endpoint = "POST",
            user = "admin",
            pass = "admin",
            targetIp = "192.168.1.10",
        )
        val second = first.copy(targetIp = "192.168.1.20")

        assertTrue(store.addCredential("group", first))
        assertTrue(store.addCredential("group", second))
        assertFalse(store.addCredential("group", first.copy()))

        assertEquals(2, store.sessionOf("group")?.credentials?.size)
    }
}
