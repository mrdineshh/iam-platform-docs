package com.iamplatform.policy

import com.iamplatform.servicekit.audit.AuditPublisher
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.kotlin.any
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** docs/specs/user-profile-and-access-SPEC.md: extra IP locations given to one user are ADDED to the list that applies to them. */
class UserExtraIpsTest {

    private val tenantId = UUID.randomUUID()
    private val userId = UUID.randomUUID()

    private fun p(scope: PolicyScope, allowed: List<String>? = null, blocked: List<String>? = null, extras: List<String>? = null, cap: Boolean = false) =
        PolicyEntity(
            id = UUID.randomUUID(), tenantId = tenantId, scope = scope, scopeId = if (scope == PolicyScope.USER) userId else UUID.randomUUID(),
            allowedCidrs = allowed.toCsv(), blockedCidrs = blocked.toCsv(), extraAllowedCidrs = extras.toCsv(), allowedCidrsHardCap = cap,
        )

    private fun eval(ip: String, tenant: PolicyEntity? = null, ou: PolicyEntity? = null, user: PolicyEntity? = null) =
        PolicyEvaluator.evaluate(tenant, ou, user, "IN", ip)

    private val headOffice = p(PolicyScope.OU, allowed = listOf("182.72.215.2"))

    @Test
    fun `the user may sign in from the OU's IPs and from their own extra ones`() {
        val user = p(PolicyScope.USER, extras = listOf("110.235.228.0/24"))
        assertTrue(eval("182.72.215.2", ou = headOffice, user = user).allowed)
        assertTrue(eval("110.235.228.243", ou = headOffice, user = user).allowed)
        assertFalse(eval("8.8.8.8", ou = headOffice, user = user).allowed)
    }

    @Test
    fun `without extras the OU's list applies exactly as before`() {
        assertFalse(eval("110.235.228.243", ou = headOffice, user = p(PolicyScope.USER)).allowed)
        assertFalse(eval("110.235.228.243", ou = headOffice).allowed)
    }

    @Test
    fun `extras never create a restriction where there was none`() {
        val user = p(PolicyScope.USER, extras = listOf("110.235.228.0/24"))
        assertTrue(eval("8.8.8.8", user = user).allowed)
    }

    @Test
    fun `extras are added to the organization's list when the OU has none`() {
        val tenant = p(PolicyScope.TENANT, allowed = listOf("10.0.0.0/8"))
        val user = p(PolicyScope.USER, extras = listOf("110.235.228.0/24"))
        assertTrue(eval("110.235.228.9", tenant = tenant, user = user).allowed)
        assertTrue(eval("10.1.2.3", tenant = tenant, user = user).allowed)
    }

    @Test
    fun `an organization hard cap on the allowed list wins over a user's extras`() {
        val tenant = p(PolicyScope.TENANT, allowed = listOf("10.0.0.0/8"), cap = true)
        val user = p(PolicyScope.USER, extras = listOf("110.235.228.0/24"))
        assertFalse(eval("110.235.228.9", tenant = tenant, ou = headOffice, user = user).allowed)
    }

    @Test
    fun `a block anywhere still wins over an extra IP`() {
        val ou = p(PolicyScope.OU, allowed = listOf("182.72.215.2"), blocked = listOf("110.235.228.243"))
        val user = p(PolicyScope.USER, extras = listOf("110.235.228.0/24"))
        val result = eval("110.235.228.243", ou = ou, user = user)
        assertFalse(result.allowed)
        assertTrue(result.reason!!.contains("blockedCidrs"))
    }

    // ---- storing it

    private val repository = mock<PolicyRepository>()
    private val service = PolicyService(repository, mock<AuditPublisher>())

    private fun storeUser(existing: PolicyEntity?) {
        whenever(repository.findByTenantIdAndScopeAndScopeId(tenantId, PolicyScope.USER, userId)).thenReturn(existing)
        whenever(repository.save(any<PolicyEntity>())).thenAnswer { it.arguments[0] }
    }

    @Test
    fun `extras are stored on the user's policy, trimmed and de-duplicated`() {
        storeUser(null)
        val saved = service.putPolicy(
            PutPolicyRequest(tenantId = tenantId, scope = PolicyScope.USER, scopeId = userId, extraAllowedCidrs = listOf(" 110.235.228.0/24", "182.72.215.2", "182.72.215.2")),
            "admin-1",
        )
        assertEquals(listOf("110.235.228.0/24", "182.72.215.2"), saved.extraAllowedCidrsList)
    }

    @Test
    fun `a save that does not mention extras keeps them, and an empty list clears them`() {
        val existing = p(PolicyScope.USER, extras = listOf("110.235.228.0/24"))
        storeUser(existing)
        service.putPolicy(PutPolicyRequest(tenantId = tenantId, scope = PolicyScope.USER, scopeId = userId, mfaRequired = true), "admin-1")
        assertEquals(listOf("110.235.228.0/24"), existing.extraAllowedCidrsList)

        service.putPolicy(PutPolicyRequest(tenantId = tenantId, scope = PolicyScope.USER, scopeId = userId, extraAllowedCidrs = emptyList()), "admin-1")
        assertNull(existing.extraAllowedCidrsList)
    }

    @Test
    fun `extras are refused anywhere but a user's policy, and must be real IPv4 addresses or ranges`() {
        assertThrows<InvalidPolicyRequestException> {
            service.putPolicy(PutPolicyRequest(tenantId = tenantId, scope = PolicyScope.OU, scopeId = UUID.randomUUID(), extraAllowedCidrs = listOf("1.2.3.4")), "a")
        }
        storeUser(null)
        for (bad in listOf("example.com", "1.2.3", "300.1.1.1", "1.2.3.4/33", "1.2.3.4/x", "")) {
            assertThrows<InvalidPolicyRequestException>(bad) {
                service.putPolicy(PutPolicyRequest(tenantId = tenantId, scope = PolicyScope.USER, scopeId = userId, extraAllowedCidrs = listOf(bad)), "a")
            }
        }
    }

    @Test
    fun `IPv4 validation`() {
        for (ok in listOf("182.72.215.2", "110.235.228.0/24", "0.0.0.0/0", "10.0.0.0/8")) assertTrue(CidrMatcher.isValid(ok), ok)
        for (bad in listOf("example.com", "localhost", "1.2.3", "256.1.1.1", "1.2.3.4/33", "::1", "1.2.3.4/")) assertFalse(CidrMatcher.isValid(bad), bad)
    }
}
