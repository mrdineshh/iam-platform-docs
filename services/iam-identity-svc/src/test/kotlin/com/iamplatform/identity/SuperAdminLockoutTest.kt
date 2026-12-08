package com.iamplatform.identity

import com.iamplatform.servicekit.audit.AuditPublisher
import org.junit.jupiter.api.Test
import org.mockito.kotlin.any
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import java.time.Instant
import java.util.UUID
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** docs/specs/super-admin-SPEC.md: a super admin is an admin everywhere, including "never locked out by failed attempts". */
class SuperAdminLockoutTest {

    private val repository = mock<UserRepository>()
    private val policyClient = mock<PolicyClient>()
    private val passwordService = mock<PasswordService>()
    private val service = UserService(repository, mock<TenantClient>(), mock<AuditPublisher>(), passwordService, policyClient)
    private val tenantId = UUID.randomUUID()

    @Test
    fun `a super admin is never locked by wrong passwords, and an old lock does not stop them`() {
        val u = UserEntity(
            id = UUID.randomUUID(), tenantId = tenantId, email = "s@x.com", displayName = "S", passwordHash = "h",
            role = UserRole.SUPER_ADMIN, permanentlyLocked = true, lockedUntil = Instant.now().plusSeconds(600),
        )
        whenever(repository.findByTenantIdAndEmail(tenantId, "s@x.com")).thenReturn(u)
        whenever(passwordService.matches("wrong", "h")).thenReturn(false)
        whenever(passwordService.matches("right", "h")).thenReturn(true)
        whenever(policyClient.securitySettings(any())).thenReturn(SecuritySettings(8, false, false, false, false, 3, 15, true))

        repeat(5) { assertFalse(service.verifyPassword(VerifyPasswordRequest(tenantId, "s@x.com", "wrong")).locked) }
        verify(repository, never()).incrementFailedAttempts(any())

        val ok = service.verifyPassword(VerifyPasswordRequest(tenantId, "s@x.com", "right"))
        assertTrue(ok.valid)
        assertFalse(ok.locked)
    }

    @Test
    fun `both admin roles count as admin`() {
        assertTrue(UserRole.SUPER_ADMIN.isAdmin)
        assertTrue(UserRole.ADMIN.isAdmin)
        assertFalse(UserRole.USER.isAdmin)
    }
}
