package com.iamplatform.tenant

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.whenever
import java.time.Instant
import java.util.UUID

class IpOnlyGroupGuardTest {
    private val groupClient = mock<GroupClient>()
    private val guard = IpOnlyGroupGuard(groupClient)
    private val tenantId = UUID.randomUUID()
    private val finance = RemoteGroup(UUID.randomUUID(), tenantId, "Finance", Instant.now(), "STANDARD")
    private val chennai = RemoteGroup(UUID.randomUUID(), tenantId, "Chennai", Instant.now(), "IP_ONLY")

    @Test
    fun `ordinary groups can be given app access`() {
        whenever(groupClient.listGroups(tenantId)).thenReturn(listOf(finance, chennai))
        guard.requireNoneIpOnly(tenantId, listOf(finance.id))
    }

    @Test
    fun `an IP-only group cannot be given app access, and is named in the refusal`() {
        whenever(groupClient.listGroups(tenantId)).thenReturn(listOf(finance, chennai))
        val ex = assertThrows<IpGroupConflictException> { guard.requireNoneIpOnly(tenantId, listOf(finance.id, chennai.id)) }
        kotlin.test.assertTrue(ex.message!!.contains("'Chennai'"))
    }

    @Test
    fun `an empty selection asks nothing of the identity service`() {
        guard.requireNoneIpOnly(tenantId, emptyList())
        verify(groupClient, never()).listGroups(any())
    }
}
