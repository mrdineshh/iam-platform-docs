package com.iamplatform.policy

import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.times
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** docs/specs/password-expiry-SPEC.md: the per-tenant "password expires after N days" setting (FR-3.3). Off by default; a change needs a reason and is audited. */
class PasswordExpirySettingTest {

    private val tenantId = UUID.randomUUID()
    private val repository = mock<PolicyRepository>()
    private val audit = mock<AuditPublisher>()
    private val service = PolicyService(repository, audit)

    private fun storeTenant(days: Int?): PolicyEntity {
        val t = PolicyEntity(id = UUID.randomUUID(), tenantId = tenantId, scope = PolicyScope.TENANT, scopeId = tenantId, passwordExpiryDays = days)
        whenever(repository.findByTenantIdAndScopeAndScopeId(tenantId, PolicyScope.TENANT, tenantId)).thenReturn(t)
        whenever(repository.save(any<PolicyEntity>())).thenAnswer { it.arguments[0] }
        return t
    }

    private fun put(days: Int?, reason: String? = null, scope: PolicyScope = PolicyScope.TENANT) =
        service.putPolicy(
            PutPolicyRequest(
                tenantId = tenantId, scope = scope, scopeId = if (scope == PolicyScope.TENANT) null else UUID.randomUUID(),
                passwordExpiryDays = days, passwordExpiryReason = reason,
            ),
            "admin-1",
        )

    @Test
    fun `a tenant with no policy reports expiry off`() {
        whenever(repository.findByTenantIdAndScopeAndScopeId(tenantId, PolicyScope.TENANT, tenantId)).thenReturn(null)
        assertEquals(0, service.securitySettings(tenantId).passwordExpiryDays)
    }

    @Test
    fun `the security settings report the stored number of days`() {
        storeTenant(days = 90)
        assertEquals(90, service.securitySettings(tenantId).passwordExpiryDays)
    }

    @Test
    fun `setting 90 days needs a reason, stores it and audits the admin with the old and new value`() {
        val t = storeTenant(days = null)

        assertThrows<InvalidPolicyRequestException> { put(days = 90, reason = "  ") }
        assertThrows<InvalidPolicyRequestException> { put(days = 90, reason = null) }
        verify(audit, never()).publish(any())
        assertNull(t.passwordExpiryDays)

        put(days = 90, reason = "GRT security review")
        assertEquals(90, t.passwordExpiryDays)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit, times(2)).publish(captor.capture())
        val change = captor.allValues.single { it.action == "policy.password_expiry.changed" }
        assertEquals("admin-1", change.actorId)
        assertEquals("from 0 to 90 days: GRT security review", change.reason)
    }

    @Test
    fun `0 switches it off and is stored as not set`() {
        val t = storeTenant(days = 90)
        put(days = 0, reason = "no longer required")
        assertNull(t.passwordExpiryDays)
    }

    @Test
    fun `leaving the field out keeps the stored value and needs no reason`() {
        val t = storeTenant(days = 90)
        put(days = null)
        assertEquals(90, t.passwordExpiryDays)
    }

    @Test
    fun `sending the same value again, or 0 when it is already off, is not a change`() {
        storeTenant(days = 90)
        put(days = 90, reason = null)
        storeTenant(days = null)
        put(days = 0, reason = null)
    }

    @Test
    fun `values outside 0 to 3650 are refused`() {
        storeTenant(days = null)
        assertThrows<InvalidPolicyRequestException> { put(days = -1, reason = "x") }
        assertThrows<InvalidPolicyRequestException> { put(days = 3651, reason = "x") }
    }

    @Test
    fun `it can only be set on the tenant policy`() {
        assertThrows<InvalidPolicyRequestException> { put(days = 90, reason = "x", scope = PolicyScope.OU) }
        assertThrows<InvalidPolicyRequestException> { put(days = 90, reason = "x", scope = PolicyScope.USER) }
    }
}
