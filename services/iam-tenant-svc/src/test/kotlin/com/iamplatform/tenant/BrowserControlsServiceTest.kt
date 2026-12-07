package com.iamplatform.tenant

import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import org.junit.jupiter.api.Test
import org.mockito.kotlin.any
import org.mockito.kotlin.argThat
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.times
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import java.util.Optional
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class BrowserControlsServiceTest {

    private val repo = mock<TenantBrowserControlsRepository>()
    private val audit = mock<AuditPublisher>()
    private val service = BrowserControlsService(repo, audit)
    private val tenantId = UUID.randomUUID()

    private fun row(blocked: Boolean) {
        whenever(repo.findById(tenantId)).thenReturn(Optional.of(TenantBrowserControlsEntity(tenantId, blocked)))
    }

    @Test
    fun `a tenant that never chose reads as not blocking`() {
        assertFalse(service.isBlockingPersonalMicrosoft(tenantId))
    }

    @Test
    fun `it reads what was stored`() {
        row(true)
        assertTrue(service.isBlockingPersonalMicrosoft(tenantId))
        row(false)
        assertFalse(service.isBlockingPersonalMicrosoft(tenantId))
    }

    @Test
    fun `switching on stores it with who did it and audits it`() {
        service.setBlockPersonalMicrosoft(tenantId, true, "admin-1", "test reason", "1.2.3.4")
        verify(repo).save(argThat<TenantBrowserControlsEntity> { blockPersonalMicrosoft && updatedBy == "admin-1" })
        verify(audit).publish(argThat<AuditEvent> { action == "tenant.browser_controls.personal_microsoft_block.enabled" && actorId == "admin-1" && reason == "test reason" })
    }

    @Test
    fun `switching off an enabled tenant is stored and audited`() {
        row(true)
        service.setBlockPersonalMicrosoft(tenantId, false, "admin-2", "test reason", null)
        verify(repo).save(argThat<TenantBrowserControlsEntity> { !blockPersonalMicrosoft })
        verify(audit).publish(argThat<AuditEvent> { action == "tenant.browser_controls.personal_microsoft_block.disabled" })
    }

    @Test
    fun `setting what it already is changes nothing and records nothing`() {
        row(true)
        service.setBlockPersonalMicrosoft(tenantId, true, "admin-1", "test reason", null)
        verify(repo, never()).save(any<TenantBrowserControlsEntity>())
        verify(audit, never()).publish(any())
    }

    @Test
    fun `switching off a tenant that never chose creates no row and no audit`() {
        service.setBlockPersonalMicrosoft(tenantId, false, "admin-1", "test reason", null)
        verify(repo, never()).save(any<TenantBrowserControlsEntity>())
        verify(audit, never()).publish(any())
        assertEquals(false, service.isBlockingPersonalMicrosoft(tenantId))
    }

    @Test
    fun `one audit event per real change`() {
        service.setBlockPersonalMicrosoft(tenantId, true, "admin-1", "test reason", null)
        verify(audit, times(1)).publish(any())
    }

    // ---- console-managed allowed email domains

    private fun domainsRow(value: String?) {
        whenever(repo.findById(tenantId)).thenReturn(Optional.of(TenantBrowserControlsEntity(tenantId, false, allowedIdentityDomains = value)))
    }

    @Test
    fun `a tenant that never set a list is not managed`() {
        assertEquals(null, service.allowedIdentityDomains(tenantId))
        domainsRow(null)
        assertEquals(null, service.allowedIdentityDomains(tenantId))
    }

    @Test
    fun `an empty stored list is managed and empty, a stored list is read back`() {
        domainsRow("")
        assertEquals(emptyList(), service.allowedIdentityDomains(tenantId))
        domainsRow("a.com,b.org")
        assertEquals(listOf("a.com", "b.org"), service.allowedIdentityDomains(tenantId))
    }

    @Test
    fun `setting a list stores it cleaned and sorted and audits the admin with before and after`() {
        service.setAllowedDomains(tenantId, listOf(" Econz.NET ", "demo.econz.net", "econz.net", ""), "admin-1", "new customer domains", "1.2.3.4")

        verify(repo).save(argThat<TenantBrowserControlsEntity> { allowedIdentityDomains == "demo.econz.net,econz.net" && updatedBy == "admin-1" })
        verify(audit).publish(
            argThat<AuditEvent> {
                action == "tenant.allowed_domains.changed" && actorId == "admin-1" &&
                    reason!!.startsWith("new customer domains") && reason!!.contains("before=not managed") && reason!!.contains("[demo.econz.net, econz.net]")
            },
        )
    }

    @Test
    fun `an empty list is accepted as managed-and-empty`() {
        service.setAllowedDomains(tenantId, emptyList(), "admin-1", "turn it off", null)
        verify(repo).save(argThat<TenantBrowserControlsEntity> { allowedIdentityDomains == "" })
    }

    @Test
    fun `saving the same list again changes and records nothing`() {
        domainsRow("a.com")
        service.setAllowedDomains(tenantId, listOf("A.com"), "admin-1", "again", null)
        verify(repo, never()).save(any<TenantBrowserControlsEntity>())
        verify(audit, never()).publish(any())
    }

    @Test
    fun `a bad domain is refused by name and nothing is saved`() {
        for (bad in listOf("nodot", "a b.com", "evil.com/path", "*.econz.net", "x@econz.net", "-a.com", "a..com", "https://a.com")) {
            val ex = kotlin.test.assertFailsWith<InvalidDomainException>(bad) { service.setAllowedDomains(tenantId, listOf("ok.com", bad), "a", "r", null) }
            assertTrue(ex.message!!.contains(bad.take(10)))
        }
        verify(repo, never()).save(any<TenantBrowserControlsEntity>())
    }

    @Test
    fun `stopping console management returns to the installer list and is audited, once`() {
        domainsRow("a.com")
        service.resetAllowedDomains(tenantId, "admin-1", "back to installer", null)
        verify(repo).save(argThat<TenantBrowserControlsEntity> { allowedIdentityDomains == null })
        verify(audit).publish(argThat<AuditEvent> { action == "tenant.allowed_domains.reset_to_installer" && reason!!.contains("was [a.com]") })

        domainsRow(null)
        service.resetAllowedDomains(tenantId, "admin-1", "again", null)
        verify(audit, times(1)).publish(any())
    }
}
