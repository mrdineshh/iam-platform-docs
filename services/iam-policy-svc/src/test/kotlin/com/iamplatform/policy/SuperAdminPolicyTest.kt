package com.iamplatform.policy

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever
import java.time.Instant
import java.util.UUID
import kotlin.test.assertEquals

/** docs/specs/super-admin-SPEC.md: the organization-wide policy is super-only; OU and user rules stay with every admin. */
class SuperAdminPolicyTest {

    private val sessionClient = mock<SessionClient>()
    private val identityClient = mock<IdentityClient>()
    private val guard = AdminAccessGuard(sessionClient, identityClient)
    private val tenantId = UUID.randomUUID()

    private fun signedIn(token: String, role: RemoteUserRole): UUID {
        val id = UUID.randomUUID()
        whenever(sessionClient.find(token)).thenReturn(RemoteSession(UUID.randomUUID(), tenantId, id, Instant.now().plusSeconds(3600)))
        whenever(identityClient.findUser(id)).thenReturn(RemoteUser(id, tenantId, role))
        return id
    }

    @Test
    fun `a super admin is an admin and may change the organization-wide policy`() {
        val id = signedIn("s", RemoteUserRole.SUPER_ADMIN)
        assertEquals(id, guard.requireTenantAdmin("s", tenantId))
        assertEquals(id, guard.requireSuperAdmin("s", tenantId, "x"))
    }

    @Test
    fun `a normal admin may not, and is told why`() {
        signedIn("a", RemoteUserRole.ADMIN)
        val ex = assertThrows<AdminAccessDeniedException> { guard.requireSuperAdmin("a", tenantId, "change the organization-wide access policy") }
        assertEquals("Only a super admin can change the organization-wide access policy.", ex.message)
    }

    @Test
    fun `a user is not an admin at all`() {
        signedIn("u", RemoteUserRole.USER)
        assertThrows<AdminAccessDeniedException> { guard.requireTenantAdmin("u", tenantId) }
    }
}
