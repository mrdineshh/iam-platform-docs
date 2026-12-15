package com.iamplatform.tenant

import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import com.iamplatform.servicekit.audit.AuditResult
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.atLeastOnce
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** docs/specs/sign-out-everywhere-SPEC.md: IAM first and always, then apps and Google, each reported on its own line. */
class SignOutEverywhereTest {

    private val sessionClient = mock<SessionClient>()
    private val oidcProvider = mock<OidcProviderClient>()
    private val googleConfig = mock<GoogleWorkspaceConfigService>()
    private val google = mock<GoogleWorkspaceDirectoryClient>()
    private val audit = mock<AuditPublisher>()
    private val service = SignOutEverywhereService(sessionClient, oidcProvider, googleConfig, google, audit)

    private val tenantId = UUID.randomUUID()
    private val adminId = UUID.randomUUID()
    private val user = RemoteUser(UUID.randomUUID(), tenantId, RemoteUserRole.USER, email = "asha@grtjewels.com")
    private val key = GoogleServiceAccountKey("sa@x.iam.gserviceaccount.com", "k", "kid")
    private val googleSetup = ProvisionGoogleUserRequest("grtjewels.com", "admin@grtjewels.com", null, key, "", "", "")

    private fun outcomeOf(r: SignOutEverywhereResponse, name: String) = r.targets.single { it.name == name }.outcome

    @Test
    fun `apps and Google are each reported, the IAM sign-out always comes first`() {
        whenever(googleConfig.loadProvisioningConfig(tenantId)).thenReturn(googleSetup)
        whenever(google.signOut("admin@grtjewels.com", key, "asha@grtjewels.com")).thenReturn(true)
        whenever(oidcProvider.logoutUser(tenantId, user.id, "asha@grtjewels.com")).thenReturn(
            listOf(
                RemoteAppLogout("OIDC", UUID.randomUUID(), "Payroll", null, "SIGNED_OUT"),
                RemoteAppLogout("SAML", UUID.randomUUID(), "Zoho", "https://zoho.com", "NOT_SUPPORTED", "No logout URL set"),
                RemoteAppLogout("SAML", UUID.randomUUID(), "Gmail", "google.com/a/grtjewels.com", "NOT_SUPPORTED", "No logout URL set"),
            ),
        )

        val r = service.signOut(tenantId, user, adminId, "1.2.3.4")

        verify(sessionClient).terminateAllForUser(tenantId, user.id, "admin-revoked-by-$adminId")
        assertEquals("IAM platform", r.targets.first().name)
        assertEquals("SIGNED_OUT", outcomeOf(r, "Google Workspace"))
        assertEquals("SIGNED_OUT", outcomeOf(r, "Payroll"))
        assertEquals("NOT_SUPPORTED", outcomeOf(r, "Zoho"))
        // Google's SAML app takes the Admin API result: Google does not accept SAML logout.
        assertEquals("SIGNED_OUT", outcomeOf(r, "Gmail"))

        val captor = argumentCaptor<AuditEvent>()
        verify(audit, atLeastOnce()).publish(captor.capture())
        val summary = captor.allValues.single { it.action == "session.signed_out_everywhere" }
        assertEquals(AuditResult.SUCCESS, summary.result)
    }

    @Test
    fun `a missing Google permission is reported as failed with the fix, and apps still get their logout`() {
        whenever(googleConfig.loadProvisioningConfig(tenantId)).thenReturn(googleSetup)
        whenever(google.signOut(any(), any(), any())).thenThrow(GoogleProvisioningException("Google refused the sign-out permission. Add the scope ..."))
        whenever(oidcProvider.logoutUser(any(), any(), any())).thenReturn(listOf(RemoteAppLogout("OIDC", UUID.randomUUID(), "Payroll", null, "SIGNED_OUT")))

        val r = service.signOut(tenantId, user, adminId, null)

        assertEquals("FAILED", outcomeOf(r, "Google Workspace"))
        assertEquals("SIGNED_OUT", outcomeOf(r, "Payroll"))
        val captor = argumentCaptor<AuditEvent>()
        verify(audit, atLeastOnce()).publish(captor.capture())
        assertEquals(AuditResult.FAILURE, captor.allValues.single { it.action == "session.signed_out_everywhere" }.result)
    }

    @Test
    fun `apps unreachable is one failed line, the IAM sign-out still happened`() {
        whenever(oidcProvider.logoutUser(any(), any(), any())).thenThrow(RuntimeException("connection refused"))

        val r = service.signOut(tenantId, user, adminId, null)

        verify(sessionClient).terminateAllForUser(any(), any(), any())
        assertEquals("FAILED", outcomeOf(r, "Apps"))
    }

    @Test
    fun `no Google setup means no Google line, and an email on another domain is skipped`() {
        val r1 = service.signOut(tenantId, user, adminId, null)
        assertNull(r1.targets.firstOrNull { it.name == "Google Workspace" })

        whenever(googleConfig.loadProvisioningConfig(tenantId)).thenReturn(googleSetup)
        val other = user.copy(email = "asha@gmail.com")
        val r2 = service.signOut(tenantId, other, adminId, null)
        assertEquals("SKIPPED", outcomeOf(r2, "Google Workspace"))
        verify(google, never()).signOut(any(), any(), any())
    }

    @Test
    fun `when ending the IAM sessions fails nothing else is attempted`() {
        whenever(sessionClient.terminateAllForUser(any(), any(), any())).thenThrow(RuntimeException("session-svc down"))
        assertThrows<RuntimeException> { service.signOut(tenantId, user, adminId, null) }
        verify(oidcProvider, never()).logoutUser(any(), any(), any())
    }

    @Test
    fun `a sign-out started by a laptop's network is attributed to the system and names the laptop`() {
        val deviceId = UUID.randomUUID()

        val r = service.signOutForNetwork(tenantId, user, deviceId, "49.37.1.2")

        verify(sessionClient).terminateAllForUser(tenantId, user.id, "network-not-allowed-device-$deviceId")
        assertEquals("IAM platform", r.targets.first().name)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit, atLeastOnce()).publish(captor.capture())
        val summary = captor.allValues.single { it.action == "session.signed_out_network" }
        assertEquals(com.iamplatform.servicekit.audit.ActorType.SYSTEM, summary.actorType)
        assertEquals("iam-tenant-svc", summary.actorId)
    }

    @Test
    fun `logout URLs must be plain https addresses`() {
        assertEquals("https://app.example.com/logout", LogoutUrls.normalize(" https://app.example.com/logout "))
        assertNull(LogoutUrls.normalize("  "))
        assertThrows<InvalidLaunchUrlException> { LogoutUrls.normalize("http://app.example.com/logout") }
        assertThrows<InvalidLaunchUrlException> { LogoutUrls.normalize("https://app.example.com/logout?u={email}") }
        assertThrows<InvalidLaunchUrlException> { LogoutUrls.normalize("https://me:pw@app.example.com/logout") }
    }
}
