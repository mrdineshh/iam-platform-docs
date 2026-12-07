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
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** docs/specs/force-password-change-SPEC.md: the per-tenant switch. Off by default; a change needs a reason and is audited. */
class ForcePasswordChangeSwitchTest {

    private val tenantId = UUID.randomUUID()
    private val repository = mock<PolicyRepository>()
    private val audit = mock<AuditPublisher>()
    private val service = PolicyService(repository, audit)

    private fun storeTenant(on: Boolean): PolicyEntity {
        val t = PolicyEntity(id = UUID.randomUUID(), tenantId = tenantId, scope = PolicyScope.TENANT, scopeId = tenantId, forcePasswordChangeEnabled = on)
        whenever(repository.findByTenantIdAndScopeAndScopeId(tenantId, PolicyScope.TENANT, tenantId)).thenReturn(t)
        whenever(repository.save(any<PolicyEntity>())).thenAnswer { it.arguments[0] }
        return t
    }

    private fun put(on: Boolean?, reason: String? = null, scope: PolicyScope = PolicyScope.TENANT) =
        service.putPolicy(
            PutPolicyRequest(
                tenantId = tenantId, scope = scope, scopeId = if (scope == PolicyScope.TENANT) null else UUID.randomUUID(),
                forcePasswordChangeEnabled = on, forcePasswordChangeReason = reason,
            ),
            "admin-1",
        )

    @Test
    fun `the security settings report the switch as off for a tenant with no policy`() {
        whenever(repository.findByTenantIdAndScopeAndScopeId(tenantId, PolicyScope.TENANT, tenantId)).thenReturn(null)
        assertFalse(service.securitySettings(tenantId).forcePasswordChangeEnabled)
    }

    @Test
    fun `the security settings report the switch once it is on`() {
        storeTenant(on = true)
        assertTrue(service.securitySettings(tenantId).forcePasswordChangeEnabled)
    }

    @Test
    fun `turning the switch on needs a reason, stores it and audits the admin with that reason`() {
        val t = storeTenant(on = false)

        assertThrows<InvalidPolicyRequestException> { put(on = true, reason = "  ") }
        assertThrows<InvalidPolicyRequestException> { put(on = true, reason = null) }
        verify(audit, never()).publish(any())
        assertFalse(t.forcePasswordChangeEnabled)

        put(on = true, reason = "GRT onboarding")
        assertTrue(t.forcePasswordChangeEnabled)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit, times(2)).publish(captor.capture())
        val toggle = captor.allValues.single { it.action == "policy.force_password_change.enabled" }
        assertEquals("admin-1", toggle.actorId)
        assertEquals("GRT onboarding", toggle.reason)
    }

    @Test
    fun `turning it off is audited too`() {
        val t = storeTenant(on = true)
        put(on = false, reason = "pilot over")
        assertFalse(t.forcePasswordChangeEnabled)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit, times(2)).publish(captor.capture())
        assertTrue(captor.allValues.any { it.action == "policy.force_password_change.disabled" })
    }

    @Test
    fun `saving the policy without the field leaves the switch as it was, and needs no reason`() {
        val t = storeTenant(on = true)
        put(on = null)
        assertTrue(t.forcePasswordChangeEnabled)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit, times(1)).publish(captor.capture())
        assertEquals("policy.updated", captor.firstValue.action)
    }

    @Test
    fun `sending the same value again is not a change and needs no reason`() {
        storeTenant(on = true)
        put(on = true, reason = null)
    }

    @Test
    fun `the switch can only be set on the tenant policy`() {
        assertThrows<InvalidPolicyRequestException> { put(on = true, reason = "x", scope = PolicyScope.OU) }
        assertThrows<InvalidPolicyRequestException> { put(on = true, reason = "x", scope = PolicyScope.USER) }
    }
}
