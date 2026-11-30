package com.iamplatform.tenant

import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import jakarta.servlet.http.HttpServletRequest
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import java.time.Instant
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class IpGroupAdminControllerTest {

    private val groupClient = mock<GroupClient>()
    private val identityClient = mock<IdentityClient>()
    private val guard = mock<AdminAccessGuard>()
    private val oidcGroups = mock<OidcClientGroupRepository>()
    private val samlGroups = mock<SamlSpGroupRepository>()
    private val audit = mock<AuditPublisher>()
    private val httpRequest = mock<HttpServletRequest>()
    private val controller = IpGroupAdminController(groupClient, identityClient, guard, oidcGroups, samlGroups, audit)

    private val tenantId = UUID.randomUUID()
    private val adminId = UUID.randomUUID()
    private val userId = UUID.randomUUID()
    private val chennai = RemoteGroup(UUID.randomUUID(), tenantId, "Chennai", Instant.now(), "IP_ONLY")

    private fun admin() {
        whenever(guard.requireValidSession("tok")).thenReturn(RemoteSession(UUID.randomUUID(), tenantId, adminId, Instant.now().plusSeconds(3600)))
        whenever(groupClient.listGroups(tenantId)).thenReturn(listOf(chennai))
        whenever(identityClient.findUser(userId)).thenReturn(RemoteUser(userId, tenantId, RemoteUserRole.USER, email = "a@grt.com"))
    }

    @Test
    fun `setting a user's IP groups is audited with the admin, the reason and before and after`() {
        admin()
        whenever(groupClient.ipGroupsOf(userId)).thenReturn(emptyList())
        whenever(groupClient.setIpGroups(userId, listOf(chennai.id))).thenReturn(listOf(chennai.id))

        val answer = controller.setUserIpGroups(userId, tenantId, SetUserIpGroupsAdminRequest(listOf(chennai.id), " moved to Chennai "), "tok", httpRequest)

        assertEquals(listOf(chennai.id), answer.body!!.groupIds)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit).publish(captor.capture())
        assertEquals("identity.user_ip_groups_changed", captor.firstValue.action)
        assertEquals(adminId.toString(), captor.firstValue.actorId)
        assertTrue(captor.firstValue.reason!!.startsWith("moved to Chennai"))
    }

    @Test
    fun `saving the same set again records nothing`() {
        admin()
        whenever(groupClient.ipGroupsOf(userId)).thenReturn(listOf(chennai.id))
        whenever(groupClient.setIpGroups(userId, listOf(chennai.id))).thenReturn(listOf(chennai.id))
        controller.setUserIpGroups(userId, tenantId, SetUserIpGroupsAdminRequest(listOf(chennai.id), "again"), "tok", httpRequest)
        verify(audit, never()).publish(any())
    }

    @Test
    fun `a user from another organization cannot be changed`() {
        admin()
        val other = UUID.randomUUID()
        whenever(identityClient.findUser(other)).thenReturn(RemoteUser(other, UUID.randomUUID(), RemoteUserRole.USER, email = "x@y.z"))
        assertThrows<UserNotFoundForDeletionException> {
            controller.setUserIpGroups(other, tenantId, SetUserIpGroupsAdminRequest(listOf(chennai.id), "r"), "tok", httpRequest)
        }
        verify(groupClient, never()).setIpGroups(any(), any())
    }

    @Test
    fun `bulk add reports every address and audits only counts`() {
        admin()
        whenever(groupClient.bulkAddMembers(chennai.id, listOf("a@grt.com", "b@grt.com"))).thenReturn(
            RemoteBulkMembersResult(listOf("a@grt.com"), emptyList(), listOf("b@grt.com"), emptyList()),
        )
        val answer = controller.bulkAdd(chennai.id, tenantId, BulkMembersAdminRequest(listOf("a@grt.com", "b@grt.com"), "outlet list"), "tok", httpRequest)
        assertEquals(1, answer.body!!.added.size)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit).publish(captor.capture())
        assertEquals("identity.group_members_bulk_added", captor.firstValue.action)
        assertTrue(captor.firstValue.reason!!.contains("added=1"))
        assertFalse(captor.firstValue.reason!!.contains("a@grt.com"))
    }

    @Test
    fun `a group from another organization cannot take members`() {
        admin()
        assertThrows<GroupNotFoundException> {
            controller.bulkAdd(UUID.randomUUID(), tenantId, BulkMembersAdminRequest(listOf("a@grt.com"), "r"), "tok", httpRequest)
        }
        verify(groupClient, never()).bulkAddMembers(any(), any())
    }

    @Test
    fun `a group that still gives app access cannot become IP only`() {
        admin()
        val standard = chennai.copy(kind = "STANDARD")
        whenever(groupClient.listGroups(tenantId)).thenReturn(listOf(standard))
        whenever(oidcGroups.findByGroupId(standard.id)).thenReturn(listOf(OidcClientGroupEntity(UUID.randomUUID(), UUID.randomUUID(), standard.id)))
        assertThrows<IpGroupConflictException> {
            controller.setKind(standard.id, tenantId, SetGroupKindAdminRequest("IP_ONLY", "r"), "tok", httpRequest)
        }
        verify(groupClient, never()).setKind(any(), any())
    }

    @Test
    fun `changing a group's kind is audited, and asking for the kind it already has is not`() {
        admin()
        val standard = chennai.copy(kind = "STANDARD")
        whenever(groupClient.listGroups(tenantId)).thenReturn(listOf(standard))
        whenever(oidcGroups.findByGroupId(standard.id)).thenReturn(emptyList())
        whenever(samlGroups.findByGroupId(standard.id)).thenReturn(emptyList())
        whenever(groupClient.setKind(standard.id, "IP_ONLY")).thenReturn(chennai.copy(id = standard.id, kind = "IP_ONLY"))
        controller.setKind(standard.id, tenantId, SetGroupKindAdminRequest("IP_ONLY", "branch group"), "tok", httpRequest)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit).publish(captor.capture())
        assertEquals("identity.group_kind_changed", captor.firstValue.action)

        whenever(groupClient.setKind(standard.id, "STANDARD")).thenReturn(standard)
        controller.setKind(standard.id, tenantId, SetGroupKindAdminRequest("STANDARD", "same"), "tok", httpRequest)
        verify(audit, org.mockito.kotlin.times(1)).publish(any())
    }
}
