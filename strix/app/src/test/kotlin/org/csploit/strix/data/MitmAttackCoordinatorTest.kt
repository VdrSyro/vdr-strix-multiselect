package org.csploit.strix.data

import org.junit.Assert.assertEquals
import org.junit.Test

class MitmAttackCoordinatorTest {

    @Test
    fun multiTargetGroupUsesBothArpDirections() {
        assertEquals(listOf(false, true), MitmAttackCoordinator.arpDirections(2))
        assertEquals(listOf(false, true), MitmAttackCoordinator.arpDirections(10))
    }

    @Test
    fun singleTargetKeepsPublishedSingleDirectionBehavior() {
        assertEquals(listOf(false), MitmAttackCoordinator.arpDirections(1))
    }

    @Test
    fun groupIdIsDeterministicAndIndependentOfInputOrder() {
        assertEquals(
            "10.0.0.2,10.0.0.10,192.168.1.5",
            MitmAttackCoordinator.groupId(
                listOf("192.168.1.5", "10.0.0.10", "10.0.0.2", "10.0.0.10"),
            ),
        )
    }
}
