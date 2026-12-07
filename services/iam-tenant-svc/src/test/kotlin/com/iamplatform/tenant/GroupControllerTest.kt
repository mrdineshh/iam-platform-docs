package com.iamplatform.tenant

import jakarta.servlet.http.HttpServletRequest
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.kotlin.any
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import java.time.Instant
import java.util.UUID

class GroupControllerTest {

    private val groupClient = mock<GroupClient>()
    private val adminAccessGuard = mock<AdminAccessGuard>()
    private val oidcClientGroupRepository = mock<OidcClientGroupRepository>()
    private val samlSpGroupRepository = mock<SamlSpGroupRepository>()
    private val groupPushService = mock<GoogleWorkspaceGroupPushService>()
    private val identityClient = mock<IdentityClient>()
    private val controller = GroupController(groupClient, adminAccessGuard, oidcClientGroupRepository, samlSpGroupRepository, groupPushService, identityClient)

    private val tenantId = UUID.randomUUID()
    private val userId = UUID.randomUUID()
    private val groupId = UUID.randomUUID()

    init {
        whenever(identityClient.findUser(userId)).thenReturn(RemoteUser(userId, tenantId, RemoteUserRole.USER, email = "ada@demo.econz.net"))
        whenever(groupClient.listGroups(tenantId)).thenReturn(listOf(RemoteGroup(groupId, tenantId, "Head office", Instant.now())))
    }

    @Test
    fun `assigning a user to a group also fires the best-effort Google push hook`() {
        whenever(groupClient.assignGroup(userId, groupId)).thenReturn(RemoteUser(userId, tenantId, RemoteUserRole.USER, groupId = groupId, email = "ada@demo.econz.net"))

        controller.assignGroup(userId, tenantId, AssignGroupAdminRequest(groupId), "tok")

        verify(groupPushService).onMemberAssigned(tenantId, groupId, "ada@demo.econz.net")
    }

    @Test
    fun `a user can no longer be left without an OU (one OU per user)`() {
        assertThrows<InvalidUserRequestException> { controller.assignGroup(userId, tenantId, AssignGroupAdminRequest(null), "tok") }

        verify(groupClient, never()).assignGroup(any(), any())
        verify(groupPushService, never()).onMemberAssigned(any(), any(), any())
    }

    @Test
    fun `a user of another organization cannot be moved`() {
        val stranger = UUID.randomUUID()
        whenever(identityClient.findUser(stranger)).thenReturn(RemoteUser(stranger, UUID.randomUUID(), RemoteUserRole.USER))

        assertThrows<AdminAccessDeniedException> { controller.assignGroup(stranger, tenantId, AssignGroupAdminRequest(groupId), "tok") }

        verify(groupClient, never()).assignGroup(any(), any())
    }

    @Test
    fun `a user cannot be put into another organization's OU`() {
        val foreignOu = UUID.randomUUID()

        assertThrows<InvalidUserRequestException> { controller.assignGroup(userId, tenantId, AssignGroupAdminRequest(foreignOu), "tok") }

        verify(groupClient, never()).assignGroup(any(), any())
    }

    @Test
    fun `deleting a group's org unit is a separate action from deleting the IAM group`() {
        val adminId = UUID.randomUUID()
        whenever(adminAccessGuard.requireValidSession("tok"))
            .thenReturn(RemoteSession(UUID.randomUUID(), tenantId, adminId, Instant.now().plusSeconds(3600)))
        val httpRequest = mock<HttpServletRequest>()
        whenever(httpRequest.remoteAddr).thenReturn("1.2.3.4")

        controller.deleteGroupOrgUnit(groupId, tenantId, "tok", httpRequest)

        verify(groupPushService).deleteOrgUnitForGroup(any(), any(), any(), any())
        verify(groupClient, never()).deleteGroup(any())
    }
}
