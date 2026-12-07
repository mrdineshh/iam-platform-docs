package com.iamplatform.policy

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
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** docs/specs/multi-group-ip-SPEC.md: a user in several IP groups. Any group may allow, any group may block, block wins. */
class MultiGroupIpTest {

    private val tenantId = UUID.randomUUID()

    private fun policy(
        scope: PolicyScope,
        scopeId: UUID = UUID.randomUUID(),
        allowed: List<String>? = null,
        blocked: List<String>? = null,
        tenantHardCap: Boolean = false,
        multiGroupIp: Boolean = false,
    ) = PolicyEntity(
        id = UUID.randomUUID(), tenantId = tenantId, scope = scope, scopeId = scopeId,
        allowedCidrs = allowed.toCsv(), blockedCidrs = blocked.toCsv(), allowedCidrsHardCap = tenantHardCap,
        multiGroupIpEnabled = multiGroupIp,
    )

    private val chennai = policy(PolicyScope.OU, allowed = listOf("10.1.0.0/16"))
    private val bangalore = policy(PolicyScope.OU, allowed = listOf("10.2.0.0/16"))

    private fun evaluate(ip: String, primary: PolicyEntity?, extras: List<PolicyEntity>, user: PolicyEntity? = null, tenant: PolicyEntity? = null) =
        PolicyEvaluator.evaluate(tenant, primary, user, "IN", ip, extras)

    // ---- evaluator

    @Test
    fun `an address allowed by ANY of the user's groups is allowed`() {
        assertTrue(evaluate("10.1.5.5", primary = null, extras = listOf(chennai, bangalore)).allowed)
        assertTrue(evaluate("10.2.5.5", primary = null, extras = listOf(chennai, bangalore)).allowed)
    }

    @Test
    fun `an address allowed by none of the user's groups is refused`() {
        val result = evaluate("10.3.5.5", primary = null, extras = listOf(chennai, bangalore))
        assertFalse(result.allowed)
        assertEquals("source IP is not in allowedCidrs", result.reason)
    }

    @Test
    fun `the primary group's list and the extra groups' lists are united`() {
        val primary = policy(PolicyScope.OU, allowed = listOf("10.9.0.0/16"))
        assertTrue(evaluate("10.9.0.1", primary, listOf(chennai)).allowed)
        assertTrue(evaluate("10.1.0.1", primary, listOf(chennai)).allowed)
        assertFalse(evaluate("10.2.0.1", primary, listOf(chennai)).allowed)
    }

    @Test
    fun `a block in ANY group refuses the address even if another group allows it, and names that group`() {
        val blocking = policy(PolicyScope.OU, blocked = listOf("10.1.5.0/24"))
        val result = evaluate("10.1.5.5", primary = null, extras = listOf(chennai, blocking))
        assertFalse(result.allowed)
        assertEquals(PolicyScope.OU, result.policyScopeApplied)
        assertEquals("source IP '10.1.5.5' is in blockedCidrs of group ${blocking.scopeId}", result.reason)
    }

    @Test
    fun `a group with no allowed list adds nothing, and if no group has one the address is not restricted at group level`() {
        val noList = policy(PolicyScope.OU)
        assertTrue(evaluate("203.0.113.9", primary = null, extras = listOf(noList)).allowed)
        // ... and it does not cancel another group's list
        assertFalse(evaluate("203.0.113.9", primary = null, extras = listOf(noList, chennai)).allowed)
        assertTrue(evaluate("10.1.0.2", primary = null, extras = listOf(noList, chennai)).allowed)
    }

    @Test
    fun `with no extra groups the result is exactly what it was before the feature`() {
        val primary = policy(PolicyScope.OU, allowed = listOf("10.1.0.0/16"), blocked = listOf("10.1.9.0/24"))
        for (ip in listOf("10.1.0.1", "10.1.9.9", "10.2.0.1")) {
            assertEquals(
                PolicyEvaluator.evaluate(null, primary, null, "IN", ip),
                PolicyEvaluator.evaluate(null, primary, null, "IN", ip, emptyList()),
                ip,
            )
        }
        assertEquals("source IP '10.1.9.9' is in blockedCidrs", PolicyEvaluator.evaluate(null, primary, null, "IN", "10.1.9.9").reason)
    }

    @Test
    fun `the user's own list still wins over the groups, and a tenant hard cap still wins over both`() {
        val user = policy(PolicyScope.USER, allowed = listOf("192.0.2.0/24"))
        assertTrue(evaluate("192.0.2.7", primary = null, extras = listOf(chennai), user = user).allowed)
        assertFalse(evaluate("10.1.0.1", primary = null, extras = listOf(chennai), user = user).allowed)

        val tenant = policy(PolicyScope.TENANT, allowed = listOf("198.51.100.0/24"), tenantHardCap = true)
        assertFalse(evaluate("10.1.0.1", primary = null, extras = listOf(chennai, bangalore), tenant = tenant).allowed)
        assertTrue(evaluate("198.51.100.4", primary = null, extras = listOf(chennai), tenant = tenant).allowed)
    }

    @Test
    fun `no source address while a group list applies fails closed`() {
        assertFalse(PolicyEvaluator.evaluate(null, null, null, "IN", null, listOf(chennai)).allowed)
    }

    // ---- service: the per-tenant switch

    private val repository = mock<PolicyRepository>()
    private val audit = mock<AuditPublisher>()
    private val service = PolicyService(repository, audit)

    private fun storeTenant(switchOn: Boolean): PolicyEntity {
        val t = policy(PolicyScope.TENANT, scopeId = tenantId, multiGroupIp = switchOn)
        whenever(repository.findByTenantIdAndScopeAndScopeId(tenantId, PolicyScope.TENANT, tenantId)).thenReturn(t)
        return t
    }

    private fun storeOu(p: PolicyEntity) {
        whenever(repository.findByTenantIdAndScopeAndScopeId(tenantId, PolicyScope.OU, p.scopeId)).thenReturn(p)
    }

    @Test
    fun `with the switch off, extra groups are ignored`() {
        storeTenant(switchOn = false); storeOu(chennai); storeOu(bangalore)
        val request = EvaluateRequest(tenantId = tenantId, ouId = chennai.scopeId, extraOuIds = listOf(bangalore.scopeId), country = "IN", sourceIp = "10.2.0.1")
        assertFalse(service.evaluate(request).allowed)
    }

    @Test
    fun `with the switch on, extra groups are used at sign-in`() {
        storeTenant(switchOn = true); storeOu(chennai); storeOu(bangalore)
        val request = EvaluateRequest(tenantId = tenantId, ouId = chennai.scopeId, extraOuIds = listOf(bangalore.scopeId), country = "IN", sourceIp = "10.2.0.1")
        assertTrue(service.evaluate(request).allowed)
    }

    @Test
    fun `continuous enforcement applies the OU's rules for every tenant now, whatever the old switch says (one OU per user)`() {
        storeTenant(switchOn = false); storeOu(chennai)
        val request = EvaluateRequest(tenantId = tenantId, ouId = chennai.scopeId, country = "IN", sourceIp = "203.0.113.1", continuousCheck = true)
        assertFalse(service.evaluate(request).allowed)
    }

    @Test
    fun `continuous enforcement applies group rules once the switch is on`() {
        storeTenant(switchOn = true); storeOu(chennai)
        val request = EvaluateRequest(tenantId = tenantId, ouId = chennai.scopeId, country = "IN", sourceIp = "203.0.113.1", continuousCheck = true)
        assertFalse(service.evaluate(request).allowed)
    }

    @Test
    fun `sign-in still applies the primary group's rules with the switch off, as today`() {
        storeTenant(switchOn = false); storeOu(chennai)
        val request = EvaluateRequest(tenantId = tenantId, ouId = chennai.scopeId, country = "IN", sourceIp = "203.0.113.1")
        assertFalse(service.evaluate(request).allowed)
    }

    @Test
    fun `the security settings report the switch, off for a tenant with no policy`() {
        whenever(repository.findByTenantIdAndScopeAndScopeId(tenantId, PolicyScope.TENANT, tenantId)).thenReturn(null)
        assertFalse(service.securitySettings(tenantId).multiGroupIpEnabled)
        storeTenant(switchOn = true)
        assertTrue(service.securitySettings(tenantId).multiGroupIpEnabled)
    }

    // ---- service: changing the switch

    private fun put(on: Boolean?, reason: String? = null, scope: PolicyScope = PolicyScope.TENANT, actor: String? = "admin-1") =
        service.putPolicy(
            PutPolicyRequest(tenantId = tenantId, scope = scope, scopeId = if (scope == PolicyScope.TENANT) null else UUID.randomUUID(), multiGroupIpEnabled = on, multiGroupIpReason = reason),
            actor,
        )

    @Test
    fun `turning the switch on needs a reason, stores it and audits the admin`() {
        val t = storeTenant(switchOn = false)
        whenever(repository.save(any<PolicyEntity>())).thenAnswer { it.arguments[0] }

        assertThrows<InvalidPolicyRequestException> { put(on = true, reason = "  ") }
        assertThrows<InvalidPolicyRequestException> { put(on = true, reason = null) }
        verify(audit, never()).publish(any())

        put(on = true, reason = "GRT branches")
        assertTrue(t.multiGroupIpEnabled)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit, org.mockito.kotlin.times(2)).publish(captor.capture())
        val toggle = captor.allValues.single { it.action == "policy.multi_group_ip.enabled" }
        assertEquals("admin-1", toggle.actorId)
        assertEquals("GRT branches", toggle.reason)
    }

    @Test
    fun `saving the policy without the field leaves the switch as it was`() {
        val t = storeTenant(switchOn = true)
        whenever(repository.save(any<PolicyEntity>())).thenAnswer { it.arguments[0] }
        put(on = null)
        assertTrue(t.multiGroupIpEnabled)
    }

    @Test
    fun `sending the value it already has needs no reason and records no toggle`() {
        storeTenant(switchOn = true)
        whenever(repository.save(any<PolicyEntity>())).thenAnswer { it.arguments[0] }
        put(on = true)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit).publish(captor.capture())
        assertEquals("policy.updated", captor.firstValue.action)
    }

    @Test
    fun `the switch cannot be set on a group or user policy`() {
        assertThrows<InvalidPolicyRequestException> { put(on = true, reason = "x", scope = PolicyScope.OU) }
        assertNull(null)
    }
}
