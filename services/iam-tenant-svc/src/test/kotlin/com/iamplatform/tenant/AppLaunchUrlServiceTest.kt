package com.iamplatform.tenant

import com.iamplatform.servicekit.audit.ActorType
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
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** docs/specs/launch-url-SPEC.md: changing where an app's launchpad tile goes. */
class AppLaunchUrlServiceTest {

    private val tenantId = UUID.randomUUID()
    private val otherTenantId = UUID.randomUUID()
    private val audit = mock<AuditPublisher>()

    private val samlRepo = mock<SamlSpRepository>()
    private val samlService = SamlSpService(samlRepo, mock<TenantRepository>(), mock<SamlSpGroupRepository>(), audit)

    private fun sp(launchUrl: String? = "https://mail.google.com/a/grtjewels.com") = SamlSpEntity(
        id = UUID.randomUUID(), tenantId = tenantId, name = "Google workspace", spEntityId = "https://accounts.google.com/samlrp/x",
        acsUrl = "https://accounts.google.com/samlrp/acs?rpid=x", launchUrl = launchUrl,
    )

    private fun stored(e: SamlSpEntity): SamlSpEntity {
        whenever(samlRepo.findById(e.id)).thenReturn(Optional.of(e))
        whenever(samlRepo.save(any<SamlSpEntity>())).thenAnswer { it.arguments[0] }
        return e
    }

    @Test
    fun `an administrator changes the address, and the change is audited with who, why, and before and after`() {
        val e = stored(sp())
        val url = "https://accounts.google.com/AccountChooser?Email={email}&continue=https%3A%2F%2Fmail.google.com%2Fa%2Fgrtjewels.com"

        samlService.setLaunchUrl(e.id, tenantId, url, "admin-7", "route Gmail by email")

        assertEquals(url, e.launchUrl)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit).publish(captor.capture())
        val ev = captor.firstValue
        assertEquals("saml_sp.launch_url.changed", ev.action)
        assertEquals(ActorType.ADMIN, ev.actorType)
        assertEquals("admin-7", ev.actorId)
        assertEquals(tenantId, ev.tenantId)
        assertTrue(ev.reason!!.contains("route Gmail by email"))
        assertTrue(ev.reason!!.contains("before=https://mail.google.com/a/grtjewels.com"))
    }

    @Test
    fun `an app of another organization is reported as not found, never changed`() {
        val e = stored(sp())

        assertThrows<SamlSpNotFoundException> { samlService.setLaunchUrl(e.id, otherTenantId, "https://evil.example.com", "admin-9", "x") }

        assertEquals("https://mail.google.com/a/grtjewels.com", e.launchUrl)
        verify(samlRepo, never()).save(any<SamlSpEntity>())
        verify(audit, never()).publish(any())
    }

    @Test
    fun `an invalid address is refused and the stored one is kept`() {
        val e = stored(sp())

        assertThrows<InvalidLaunchUrlException> { samlService.setLaunchUrl(e.id, tenantId, "http://insecure.example.com", "admin-7", "x") }

        assertEquals("https://mail.google.com/a/grtjewels.com", e.launchUrl)
        verify(audit, never()).publish(any())
    }

    @Test
    fun `clearing it removes the tile address`() {
        val e = stored(sp())
        samlService.setLaunchUrl(e.id, tenantId, "  ", "admin-7", "app retired from the launchpad")
        assertNull(e.launchUrl)
    }

    @Test
    fun `an app that does not exist is not found`() {
        val id = UUID.randomUUID()
        whenever(samlRepo.findById(id)).thenReturn(Optional.empty())
        assertThrows<SamlSpNotFoundException> { samlService.setLaunchUrl(id, tenantId, "https://a.example.com", "admin-7", "x") }
    }
}
