package com.iamplatform.identity

import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Optional
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** docs/specs/force-password-change-SPEC.md: the "must change" mark, enforced only while the tenant switch is on. */
class ForcePasswordChangeTest {

    private val repository = mock<UserRepository>()
    private val tenantClient = mock<TenantClient>()
    private val auditPublisher = mock<AuditPublisher>()
    private val passwordService = mock<PasswordService>()
    private val policyClient = mock<PolicyClient>()
    private val clock = Clock.fixed(Instant.parse("2026-12-03T10:00:00Z"), ZoneOffset.UTC)
    private val service = UserService(repository, tenantClient, auditPublisher, passwordService, policyClient, clock)

    private val tenantId = UUID.randomUUID()

    private fun settings(forceOn: Boolean) =
        SecuritySettings(8, false, false, false, false, 0, 15, false, forcePasswordChangeEnabled = forceOn)

    private fun user(mustChange: Boolean) = UserEntity(
        id = UUID.randomUUID(), tenantId = tenantId, email = "a@acme.com", displayName = "Alice",
        passwordHash = "stored-hash", mustChangePassword = mustChange,
    )

    private fun stored(u: UserEntity) {
        whenever(repository.findByTenantIdAndEmail(tenantId, "a@acme.com")).thenReturn(u)
        whenever(repository.findById(u.id)).thenReturn(Optional.of(u))
        whenever(repository.save(any())).thenAnswer { it.arguments[0] }
        whenever(passwordService.matches("temp-pass-1", "stored-hash")).thenReturn(true)
    }

    private fun verify() = service.verifyPassword(VerifyPasswordRequest(tenantId, "a@acme.com", "temp-pass-1"))

    // ---- the mark is set when an administrator chooses a password

    @Test
    fun `a user created with an administrator's password is marked`() {
        whenever(tenantClient.exists(tenantId)).thenReturn(true)
        whenever(repository.existsByTenantIdAndEmail(tenantId, "a@acme.com")).thenReturn(false)
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(false))
        whenever(passwordService.hash("temp-pass-1")).thenReturn("h")
        whenever(repository.save(any())).thenAnswer { it.arguments[0] }

        assertTrue(service.createUser(CreateUserRequest(tenantId, "a@acme.com", "Alice", password = "temp-pass-1", mustChangePassword = true)).mustChangePassword)
    }

    @Test
    fun `a user created without saying so, or without a password, is never marked`() {
        whenever(tenantClient.exists(tenantId)).thenReturn(true)
        whenever(repository.existsByTenantIdAndEmail(any(), any())).thenReturn(false)
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(false))
        whenever(passwordService.hash(any())).thenReturn("h")
        whenever(repository.save(any())).thenAnswer { it.arguments[0] }

        assertFalse(service.createUser(CreateUserRequest(tenantId, "a@acme.com", "Alice", password = "temp-pass-1")).mustChangePassword)
        assertFalse(service.createUser(CreateUserRequest(tenantId, "b@acme.com", "Bob", mustChangePassword = true)).mustChangePassword)
    }

    @Test
    fun `an administrator's reset marks the user, and a reset that does not ask for it clears the mark`() {
        val u = user(mustChange = false)
        whenever(repository.findById(u.id)).thenReturn(Optional.of(u))
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(false))
        whenever(passwordService.hash(any())).thenReturn("h2")
        whenever(repository.save(any())).thenAnswer { it.arguments[0] }

        service.setPassword(u.id, SetPasswordRequest("temp-pass-2", mustChangePassword = true))
        assertTrue(u.mustChangePassword)
        service.setPassword(u.id, SetPasswordRequest("chosen-pass-3"))
        assertFalse(u.mustChangePassword)
    }

    // ---- the mark is enforced only while the switch is on

    @Test
    fun `a marked user is told to change the password when the switch is on`() {
        stored(user(mustChange = true))
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(true))
        val r = verify()
        assertTrue(r.valid)
        assertTrue(r.mustChangePassword)
    }

    @Test
    fun `a marked user is not asked anything while the switch is off`() {
        stored(user(mustChange = true))
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(false))
        assertFalse(verify().mustChangePassword)
    }

    @Test
    fun `an unmarked user is never asked to change a temporary password, even with the switch on`() {
        stored(user(mustChange = false))
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(true))
        assertFalse(verify().mustChangePassword)
    }

    @Test
    fun `if the switch cannot be read a marked user is asked to change, never let through on an unknown setting`() {
        stored(user(mustChange = true))
        whenever(policyClient.securitySettings(tenantId)).thenThrow(IllegalStateException("policy down"))
        assertTrue(verify().mustChangePassword)
    }

    @Test
    fun `a wrong password never reveals the mark`() {
        val u = user(mustChange = true)
        whenever(repository.findByTenantIdAndEmail(tenantId, "a@acme.com")).thenReturn(u)
        whenever(passwordService.matches("nope", "stored-hash")).thenReturn(false)
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(true))
        val r = service.verifyPassword(VerifyPasswordRequest(tenantId, "a@acme.com", "nope"))
        assertFalse(r.valid)
        assertFalse(r.mustChangePassword)
    }

    // ---- the person's own change

    @Test
    fun `changing the password stores the new hash, clears the mark and audits the user`() {
        val u = user(mustChange = true)
        stored(u)
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(true))
        whenever(passwordService.hash("my-own-pass-9")).thenReturn("new-hash")

        service.changePassword(u.id, ChangePasswordRequest("temp-pass-1", "my-own-pass-9"))

        assertEquals("new-hash", u.passwordHash)
        assertFalse(u.mustChangePassword)
        val captor = argumentCaptor<AuditEvent>()
        verify(auditPublisher).publish(captor.capture())
        assertEquals("identity.password_changed", captor.firstValue.action)
        assertEquals(u.id.toString(), captor.firstValue.actorId)
    }

    @Test
    fun `a wrong current password is refused and nothing changes`() {
        val u = user(mustChange = true)
        stored(u)
        whenever(passwordService.matches("not-the-temp", "stored-hash")).thenReturn(false)

        val ex = assertThrows<PasswordChangeRefusedException> { service.changePassword(u.id, ChangePasswordRequest("not-the-temp", "my-own-pass-9")) }
        assertEquals("CURRENT_PASSWORD_INCORRECT", ex.code)
        assertEquals("stored-hash", u.passwordHash)
        assertTrue(u.mustChangePassword)
        verify(passwordService, never()).hash(any())
    }

    @Test
    fun `keeping the temporary password is refused`() {
        val u = user(mustChange = true)
        stored(u)
        val ex = assertThrows<PasswordChangeRefusedException> { service.changePassword(u.id, ChangePasswordRequest("temp-pass-1", "temp-pass-1")) }
        assertEquals("SAME_PASSWORD", ex.code)
        assertTrue(u.mustChangePassword)
    }

    @Test
    fun `a new password that breaks the tenant's rules is refused and the mark stays`() {
        val u = user(mustChange = true)
        stored(u)
        whenever(policyClient.securitySettings(tenantId)).thenReturn(SecuritySettings(12, false, false, false, false, 0, 15, false, forcePasswordChangeEnabled = true))

        assertThrows<WeakPasswordException> { service.changePassword(u.id, ChangePasswordRequest("temp-pass-1", "short-one")) }
        assertEquals("stored-hash", u.passwordHash)
        assertTrue(u.mustChangePassword)
        verify(passwordService, never()).hash(any())
    }

    @Test
    fun `a user with no password at all cannot use the change`() {
        val u = UserEntity(id = UUID.randomUUID(), tenantId = tenantId, email = "x@acme.com", displayName = "X", passwordHash = null)
        whenever(repository.findById(u.id)).thenReturn(Optional.of(u))
        assertThrows<PasswordChangeRefusedException> { service.changePassword(u.id, ChangePasswordRequest("anything-1", "my-own-pass-9")) }
    }

    @Test
    fun `an event is never published when the change is refused`() {
        val u = user(mustChange = true)
        stored(u)
        assertThrows<PasswordChangeRefusedException> { service.changePassword(u.id, ChangePasswordRequest("temp-pass-1", "temp-pass-1")) }
        verify(auditPublisher, never()).publish(any<AuditEvent>())
    }
}
