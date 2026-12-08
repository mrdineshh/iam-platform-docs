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
import kotlin.test.assertTrue

/** docs/specs/super-admin-SPEC.md: the super admin role, the super-only checks, and the "always one super admin" rule. */
class SuperAdminTest {

    private val sessionClient = mock<SessionClient>()
    private val identityClient = mock<IdentityClient>()
    private val guard = AdminAccessGuard(sessionClient, identityClient)

    private val tenantId = UUID.randomUUID()
    private val superId = UUID.randomUUID()
    private val adminId = UUID.randomUUID()
    private val userId = UUID.randomUUID()

    private fun signedIn(token: String, who: UUID, role: RemoteUserRole) {
        whenever(sessionClient.find(token)).thenReturn(RemoteSession(UUID.randomUUID(), tenantId, who, Instant.now().plusSeconds(3600)))
        whenever(identityClient.findUser(who)).thenReturn(RemoteUser(who, tenantId, role, email = "$who@x.com"))
    }

    private fun entry(id: UUID, role: RemoteUserRole, status: RemoteUserStatus = RemoteUserStatus.ACTIVE) =
        RemoteUserListEntry(id, tenantId, "$id@x.com", "n", status, role)

    // ---- guard

    @Test
    fun `a super admin passes every admin check`() {
        signedIn("s", superId, RemoteUserRole.SUPER_ADMIN)
        guard.requireTenantAdmin("s", tenantId)
        guard.requireSuperAdmin("s", tenantId, "do it")
    }

    @Test
    fun `a normal admin passes the admin check but not the super-only one, and is told why`() {
        signedIn("a", adminId, RemoteUserRole.ADMIN)
        guard.requireTenantAdmin("a", tenantId)
        val ex = assertThrows<AdminAccessDeniedException> { guard.requireSuperAdmin("a", tenantId, "change the organization-wide access policy") }
        assertEquals("Only a super admin can change the organization-wide access policy.", ex.message)
    }

    @Test
    fun `a normal admin may act on users but not on admins or super admins`() {
        signedIn("a", adminId, RemoteUserRole.ADMIN)
        guard.requireCanManage("a", tenantId, RemoteUserRole.USER)
        assertThrows<AdminAccessDeniedException> { guard.requireCanManage("a", tenantId, RemoteUserRole.ADMIN) }
        assertThrows<AdminAccessDeniedException> { guard.requireCanManage("a", tenantId, RemoteUserRole.SUPER_ADMIN) }
    }

    @Test
    fun `a super admin may act on admins`() {
        signedIn("s", superId, RemoteUserRole.SUPER_ADMIN)
        guard.requireCanManage("s", tenantId, RemoteUserRole.ADMIN)
        guard.requireCanManage("s", tenantId, RemoteUserRole.SUPER_ADMIN)
    }

    @Test
    fun `the last active super admin cannot be removed, another one or a suspended one does not count`() {
        val target = RemoteUser(superId, tenantId, RemoteUserRole.SUPER_ADMIN)
        whenever(identityClient.listUsers(tenantId)).thenReturn(
            listOf(entry(superId, RemoteUserRole.SUPER_ADMIN), entry(adminId, RemoteUserRole.ADMIN), entry(UUID.randomUUID(), RemoteUserRole.SUPER_ADMIN, RemoteUserStatus.SUSPENDED)),
        )
        assertThrows<InvalidUserRequestException> { guard.requireNotLastSuperAdmin(tenantId, target) }

        whenever(identityClient.listUsers(tenantId)).thenReturn(listOf(entry(superId, RemoteUserRole.SUPER_ADMIN), entry(UUID.randomUUID(), RemoteUserRole.SUPER_ADMIN)))
        guard.requireNotLastSuperAdmin(tenantId, target)
    }

    @Test
    fun `the rule only concerns super admins`() {
        guard.requireNotLastSuperAdmin(tenantId, RemoteUser(adminId, tenantId, RemoteUserRole.ADMIN))
        verify(identityClient, never()).listUsers(any())
    }

    // ---- role changes

    private val audit = mock<AuditPublisher>()
    private val controller = UserProfileController(guard, identityClient, mock(), mock(), mock(), audit)
    private val http = mock<HttpServletRequest>().also { whenever(it.remoteAddr).thenReturn("1.2.3.4") }

    @Test
    fun `a super admin makes a user an admin, and it is audited with the reason`() {
        signedIn("s", superId, RemoteUserRole.SUPER_ADMIN)
        whenever(identityClient.findUser(userId)).thenReturn(RemoteUser(userId, tenantId, RemoteUserRole.USER, email = "u@x.com"))
        whenever(identityClient.updateRole(userId, RemoteUserRole.ADMIN)).thenReturn(RemoteUser(userId, tenantId, RemoteUserRole.ADMIN))

        controller.updateRole(userId, tenantId, UpdateUserRoleRequest(RemoteUserRole.ADMIN, "runs the Chennai outlets"), "s", http)

        verify(identityClient).updateRole(userId, RemoteUserRole.ADMIN)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit).publish(captor.capture())
        assertEquals("tenant.user.role_changed", captor.firstValue.action)
        assertTrue(captor.firstValue.reason!!.contains("USER -> ADMIN"))
    }

    @Test
    fun `a normal admin cannot change roles`() {
        signedIn("a", adminId, RemoteUserRole.ADMIN)
        assertThrows<AdminAccessDeniedException> { controller.updateRole(userId, tenantId, UpdateUserRoleRequest(RemoteUserRole.ADMIN, "x"), "a", http) }
        verify(identityClient, never()).updateRole(any(), any())
    }

    @Test
    fun `a super admin cannot change their own role`() {
        signedIn("s", superId, RemoteUserRole.SUPER_ADMIN)
        assertThrows<InvalidUserRequestException> { controller.updateRole(superId, tenantId, UpdateUserRoleRequest(RemoteUserRole.ADMIN, "x"), "s", http) }
        verify(identityClient, never()).updateRole(any(), any())
    }

    @Test
    fun `the last super admin cannot be demoted by another (now suspended) colleague's leftover session`() {
        val other = UUID.randomUUID()
        signedIn("s", superId, RemoteUserRole.SUPER_ADMIN)
        whenever(identityClient.findUser(other)).thenReturn(RemoteUser(other, tenantId, RemoteUserRole.SUPER_ADMIN))
        // the caller is the only other super admin but is suspended in the directory: the target is then the last active one
        whenever(identityClient.listUsers(tenantId)).thenReturn(listOf(entry(other, RemoteUserRole.SUPER_ADMIN), entry(superId, RemoteUserRole.SUPER_ADMIN, RemoteUserStatus.SUSPENDED)))

        assertThrows<InvalidUserRequestException> { controller.updateRole(other, tenantId, UpdateUserRoleRequest(RemoteUserRole.USER, "x"), "s", http) }
        verify(identityClient, never()).updateRole(any(), any())
    }

    @Test
    fun `a role in another organization cannot be changed`() {
        val stranger = UUID.randomUUID()
        signedIn("s", superId, RemoteUserRole.SUPER_ADMIN)
        whenever(identityClient.findUser(stranger)).thenReturn(RemoteUser(stranger, UUID.randomUUID(), RemoteUserRole.USER))
        assertThrows<AdminAccessDeniedException> { controller.updateRole(stranger, tenantId, UpdateUserRoleRequest(RemoteUserRole.ADMIN, "x"), "s", http) }
    }

    @Test
    fun `an administrator of any kind sees every app and the laptop rule exempts both`() {
        assertTrue(RemoteUserRole.SUPER_ADMIN.isAdmin)
        assertTrue(RemoteUserRole.ADMIN.isAdmin)
        kotlin.test.assertFalse(RemoteUserRole.USER.isAdmin)
    }
}
