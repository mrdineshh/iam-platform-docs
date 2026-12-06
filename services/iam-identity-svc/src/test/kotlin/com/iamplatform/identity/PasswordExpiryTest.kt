package com.iamplatform.identity

import com.iamplatform.servicekit.audit.AuditPublisher
import org.junit.jupiter.api.Test
import org.mockito.kotlin.any
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.Optional
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** docs/specs/password-expiry-SPEC.md (FR-3.3): a password older than the tenant's N days must be replaced before signing in. */
class PasswordExpiryTest {

    private val repository = mock<UserRepository>()
    private val tenantClient = mock<TenantClient>()
    private val auditPublisher = mock<AuditPublisher>()
    private val passwordService = mock<PasswordService>()
    private val policyClient = mock<PolicyClient>()
    private val now = Instant.parse("2026-12-06T10:00:00Z")
    private val clock = Clock.fixed(now, ZoneOffset.UTC)
    private val service = UserService(repository, tenantClient, auditPublisher, passwordService, policyClient, clock)
    private val tenantId = UUID.randomUUID()

    private fun settings(days: Int, forceOn: Boolean = false) =
        SecuritySettings(8, false, false, false, false, 0, 15, false, forcePasswordChangeEnabled = forceOn, passwordExpiryDays = days)

    private fun user(changedDaysAgo: Long?, mustChange: Boolean = false) = UserEntity(
        id = UUID.randomUUID(), tenantId = tenantId, email = "a@acme.com", displayName = "Alice", passwordHash = "stored-hash",
        mustChangePassword = mustChange, passwordChangedAt = changedDaysAgo?.let { now.minus(Duration.ofDays(it)) },
    )

    private fun signIn(u: UserEntity): VerifyPasswordResponse {
        whenever(repository.findByTenantIdAndEmail(tenantId, "a@acme.com")).thenReturn(u)
        whenever(repository.findById(u.id)).thenReturn(Optional.of(u))
        whenever(repository.save(any())).thenAnswer { it.arguments[0] }
        whenever(passwordService.matches("right-pass-1", "stored-hash")).thenReturn(true)
        return service.verifyPassword(VerifyPasswordRequest(tenantId, "a@acme.com", "right-pass-1"))
    }

    @Test
    fun `with expiry off nothing is ever expired, however old the password`() {
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(days = 0))
        val r = signIn(user(changedDaysAgo = 5000))
        assertTrue(r.valid)
        assertFalse(r.passwordExpired)
    }

    @Test
    fun `a password older than the setting is expired`() {
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(days = 90))
        val r = signIn(user(changedDaysAgo = 91))
        assertTrue(r.valid)
        assertTrue(r.passwordExpired)
        assertFalse(r.mustChangePassword)
    }

    @Test
    fun `a password younger than the setting is not expired`() {
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(days = 90))
        assertFalse(signIn(user(changedDaysAgo = 89)).passwordExpired)
    }

    @Test
    fun `a password with no recorded date is not expired, and its clock starts now`() {
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(days = 90))
        val u = user(changedDaysAgo = null)
        val r = signIn(u)
        assertFalse(r.passwordExpired)
        assertEquals(now, u.passwordChangedAt)
    }

    @Test
    fun `with expiry off no date is recorded and nothing is written`() {
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(days = 0))
        val u = user(changedDaysAgo = null)
        signIn(u)
        assertNull(u.passwordChangedAt)
        verify(repository, never()).save(any())
    }

    @Test
    fun `a temporary password takes priority over expiry`() {
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(days = 90, forceOn = true))
        val r = signIn(user(changedDaysAgo = 400, mustChange = true))
        assertTrue(r.mustChangePassword)
        assertFalse(r.passwordExpired)
    }

    @Test
    fun `if the settings cannot be read expiry is not enforced, so nobody is locked out by an outage`() {
        whenever(policyClient.securitySettings(tenantId)).thenThrow(IllegalStateException("policy down"))
        val r = signIn(user(changedDaysAgo = 400))
        assertTrue(r.valid)
        assertFalse(r.passwordExpired)
    }

    @Test
    fun `a wrong password never reveals that the password is expired`() {
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(days = 90))
        val u = user(changedDaysAgo = 400)
        whenever(repository.findByTenantIdAndEmail(tenantId, "a@acme.com")).thenReturn(u)
        whenever(passwordService.matches("wrong", "stored-hash")).thenReturn(false)
        val r = service.verifyPassword(VerifyPasswordRequest(tenantId, "a@acme.com", "wrong"))
        assertFalse(r.valid)
        assertFalse(r.passwordExpired)
    }

    // ---- the age is recorded whenever a password is set or changed

    @Test
    fun `an expired password is replaced by the person, which records the new age and clears the expiry`() {
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(days = 90))
        val u = user(changedDaysAgo = 200)
        whenever(repository.findById(u.id)).thenReturn(Optional.of(u))
        whenever(repository.save(any())).thenAnswer { it.arguments[0] }
        whenever(passwordService.matches("right-pass-1", "stored-hash")).thenReturn(true)
        whenever(passwordService.hash("brand-new-pass-7")).thenReturn("new-hash")

        service.changePassword(u.id, ChangePasswordRequest("right-pass-1", "brand-new-pass-7"))

        assertEquals(now, u.passwordChangedAt)
        assertEquals("new-hash", u.passwordHash)
    }

    @Test
    fun `an administrator reset records the age`() {
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(days = 90))
        val u = user(changedDaysAgo = 200)
        whenever(repository.findById(u.id)).thenReturn(Optional.of(u))
        whenever(repository.save(any())).thenAnswer { it.arguments[0] }
        whenever(passwordService.hash(any())).thenReturn("h")

        service.setPassword(u.id, SetPasswordRequest("temp-pass-123", mustChangePassword = true))

        assertEquals(now, u.passwordChangedAt)
    }

    @Test
    fun `a user created with a password has its age recorded, one without does not`() {
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(days = 90))
        whenever(tenantClient.exists(tenantId)).thenReturn(true)
        whenever(repository.existsByTenantIdAndEmail(any(), any())).thenReturn(false)
        whenever(passwordService.hash(any())).thenReturn("h")
        whenever(repository.save(any())).thenAnswer { it.arguments[0] }

        val withPassword = service.createUser(CreateUserRequest(tenantId, "a@acme.com", "Alice", password = "temp-pass-123"))
        val without = service.createUser(CreateUserRequest(tenantId, "b@acme.com", "Bob"))

        assertNotNull(withPassword.passwordChangedAt)
        assertNull(without.passwordChangedAt)
    }
}
