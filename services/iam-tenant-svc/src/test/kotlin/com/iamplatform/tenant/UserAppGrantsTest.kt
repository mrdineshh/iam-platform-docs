package com.iamplatform.tenant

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
import java.util.Optional
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** docs/specs/user-profile-and-access-SPEC.md: apps given to one person on top of their OU's, and the OQ-57 ownership checks. */
class UserAppGrantsTest {

    private val tenantId = UUID.randomUUID()
    private val otherTenant = UUID.randomUUID()
    private val userId = UUID.randomUUID()
    private val ouId = UUID.randomUUID()

    private val grants = mock<UserAppGrantRepository>()
    private val oidcClients = mock<OidcClientRepository>()
    private val samlSps = mock<SamlSpRepository>()
    private val audit = mock<AuditPublisher>()
    private val service = UserAppGrantService(grants, oidcClients, samlSps, audit)

    private fun sp(tenant: UUID = tenantId) = SamlSpEntity(
        id = UUID.randomUUID(), tenantId = tenant, name = "Payroll", spEntityId = "https://p.example.com/${UUID.randomUUID()}", acsUrl = "https://p.example.com/acs",
    )

    @Test
    fun `an app of this organization is given to the person and the change is audited`() {
        val payroll = sp()
        whenever(samlSps.findAllById(listOf(payroll.id))).thenReturn(listOf(payroll))
        whenever(grants.findByUserId(userId)).thenReturn(emptyList(), listOf(UserAppGrantEntity(UUID.randomUUID(), tenantId, userId, "saml", payroll.id)))

        val result = service.set(tenantId, userId, emptyList(), listOf(payroll.id), "admin-1", "needs payroll")

        assertEquals(listOf(payroll.id), result.samlSpIds)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit).publish(captor.capture())
        assertEquals("tenant.user_app_grants.changed", captor.firstValue.action)
        assertEquals("admin-1", captor.firstValue.actorId)
        assertTrue(captor.firstValue.reason!!.contains("needs payroll"))
    }

    @Test
    fun `another organization's app is refused and nothing is stored`() {
        val foreign = sp(otherTenant)
        whenever(samlSps.findAllById(listOf(foreign.id))).thenReturn(listOf(foreign))

        assertThrows<InvalidUserRequestException> { service.set(tenantId, userId, emptyList(), listOf(foreign.id), "admin-1", "x") }

        verify(grants, never()).deleteByUserId(any())
        verify(grants, never()).saveAll(any<List<UserAppGrantEntity>>())
        verify(audit, never()).publish(any())
    }

    @Test
    fun `an app id that does not exist is refused`() {
        val missing = UUID.randomUUID()
        whenever(oidcClients.findAllById(listOf(missing))).thenReturn(emptyList())
        assertThrows<InvalidUserRequestException> { service.set(tenantId, userId, listOf(missing), emptyList(), "admin-1", "x") }
    }

    // ---- the sign-in check every app goes through

    private val oidcGroups = mock<OidcClientGroupRepository>()
    private val samlGroups = mock<SamlSpGroupRepository>()
    private val access = AppAccessService(oidcClients, samlSps, oidcGroups, samlGroups, grants)

    @Test
    fun `a person may open an app given on their profile even though their OU does not have it`() {
        val payroll = sp()
        whenever(samlSps.findById(payroll.id)).thenReturn(Optional.of(payroll))
        whenever(samlGroups.findBySamlSpId(payroll.id)).thenReturn(emptyList())
        whenever(grants.existsByUserIdAndAppKindAndAppId(userId, "saml", payroll.id)).thenReturn(true)

        assertTrue(access.check(tenantId, RemoteUserRole.USER, ouId, "SAML", payroll.id, userId = userId).allowed)
    }

    @Test
    fun `without a grant or the OU, the person may not open it`() {
        val payroll = sp()
        whenever(samlSps.findById(payroll.id)).thenReturn(Optional.of(payroll))
        whenever(samlGroups.findBySamlSpId(payroll.id)).thenReturn(emptyList())

        assertFalse(access.check(tenantId, RemoteUserRole.USER, ouId, "SAML", payroll.id, userId = userId).allowed)
    }

    @Test
    fun `a grant never opens another organization's app`() {
        val foreign = sp(otherTenant)
        whenever(samlSps.findById(foreign.id)).thenReturn(Optional.of(foreign))
        whenever(grants.existsByUserIdAndAppKindAndAppId(userId, "saml", foreign.id)).thenReturn(true)

        assertFalse(access.check(tenantId, RemoteUserRole.USER, ouId, "SAML", foreign.id, userId = userId).allowed)
    }

    // ---- OQ-57

    @Test
    fun `an administrator cannot touch another organization's SAML app settings`() {
        val spService = SamlSpService(samlSps, mock<TenantRepository>(), samlGroups, audit)
        val foreign = sp(otherTenant)
        whenever(samlSps.findById(foreign.id)).thenReturn(Optional.of(foreign))

        assertThrows<SamlSpNotFoundException> { spService.requireOwnedBy(foreign.id, tenantId) }
        spService.requireOwnedBy(foreign.id, otherTenant)
    }
}
