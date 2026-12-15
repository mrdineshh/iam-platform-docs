package com.iamplatform.oidc

import com.iamplatform.oidc.client.RemoteOidcClient
import com.iamplatform.oidc.client.RemoteSamlSp
import com.iamplatform.oidc.client.TenantClient
import com.iamplatform.servicekit.audit.AuditPublisher
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.SignedJWT
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.net.URLDecoder
import java.security.KeyPairGenerator
import java.time.Instant
import java.util.Date
import java.util.UUID
import javax.xml.crypto.dsig.XMLSignatureFactory
import javax.xml.crypto.dsig.dom.DOMValidateContext
import javax.xml.parsers.DocumentBuilderFactory
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** docs/specs/sign-out-everywhere-SPEC.md: what is sent to each app, and the guard on where it may be sent. */
class LogoutServiceTest {

    private val rsaKey: RSAKey = RSAKeyGenerator(2048).keyID("k1").generate()
    private val tokenService = TokenService(mock<OidcSigningKeyProvider>().also { whenever(it.get()).thenReturn(rsaKey) })

    private val samlMaterial: SamlSigningMaterial = run {
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val name = X500Name("CN=test")
        val holder = JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(), Date.from(Instant.now().plusSeconds(3600)), name, kp.public)
            .build(JcaContentSignerBuilder("SHA256withRSA").build(kp.private))
        SamlSigningMaterial(kp.private, JcaX509CertificateConverter().getCertificate(holder))
    }

    private val tracker = mock<AppSignInTracker>()
    private val tenantClient = mock<TenantClient>()
    private val sender = mock<LogoutHttpSender>()
    private val service = LogoutService(
        tracker, tenantClient, tokenService,
        mock<SamlSigningKeyProvider>().also { whenever(it.get()).thenReturn(samlMaterial) },
        sender, mock<AuditPublisher>(), OidcProperties(issuer = "https://idp.example.com"),
    )

    private val tenantId = UUID.randomUUID()
    private val userId = UUID.randomUUID()
    private val request = LogoutUserRequest(tenantId, userId, "asha@grtjewels.com")

    @Test
    fun `an OIDC app with a logout URL gets a valid back-channel logout token`() {
        val clientId = UUID.randomUUID()
        whenever(tracker.list(userId)).thenReturn(listOf(AppSignIn("OIDC", clientId, tenantId)))
        whenever(tenantClient.findClient(clientId)).thenReturn(
            RemoteOidcClient(clientId, tenantId, "Payroll", listOf("https://payroll.example.com/cb"), Instant.now(), "https://payroll.example.com/bcl"),
        )
        whenever(sender.post(eq("https://payroll.example.com/bcl"), eq("application/x-www-form-urlencoded"), any(), any())).thenReturn(200 to "")

        val result = service.logoutUser(request).apps.single()

        assertEquals("SIGNED_OUT", result.outcome)
        val body = argumentCaptor<String>()
        verify(sender).post(any(), any(), body.capture(), any())
        val token = SignedJWT.parse(URLDecoder.decode(body.firstValue.removePrefix("logout_token="), "UTF-8"))
        assertEquals("logout+jwt", token.header.type.type)
        val claims = tokenService.verifyAndParse(token.serialize())
        assertEquals("https://idp.example.com", claims.issuer)
        assertEquals(listOf(clientId.toString()), claims.audience)
        assertEquals(userId.toString(), claims.subject)
        assertTrue((claims.getJSONObjectClaim("events")).containsKey(BACKCHANNEL_LOGOUT_EVENT))
        assertNull(claims.getClaim("nonce"))
        assertTrue(claims.jwtid.isNotBlank())
        verify(tracker).clear(userId)
    }

    @Test
    fun `a SAML app gets a signed LogoutRequest naming the email and the session we issued`() {
        val spId = UUID.randomUUID()
        whenever(tracker.list(userId)).thenReturn(listOf(AppSignIn("SAML", spId, tenantId, "https://zoho.com", "asha@grtjewels.com", "_assert1")))
        whenever(tenantClient.findSamlSpByEntityId("https://zoho.com")).thenReturn(
            RemoteSamlSp(spId, tenantId, "Zoho", "https://zoho.com", "https://zoho.com/acs", Instant.now(), "https://zoho.com/slo"),
        )
        whenever(sender.post(eq("https://zoho.com/slo"), any(), any(), any()))
            .thenReturn(200 to "<samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/>")

        assertEquals("SIGNED_OUT", service.logoutUser(request).apps.single().outcome)

        val body = argumentCaptor<String>()
        verify(sender).post(any(), any(), body.capture(), any())
        val doc = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }.newDocumentBuilder()
            .parse(ByteArrayInputStream(body.firstValue.toByteArray()))
        val logout = doc.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:protocol", "LogoutRequest").item(0) as org.w3c.dom.Element
        logout.setIdAttribute("ID", true)
        assertEquals("https://zoho.com/slo", logout.getAttribute("Destination"))
        assertEquals("asha@grtjewels.com", doc.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:assertion", "NameID").item(0).textContent)
        assertEquals("_assert1", doc.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:protocol", "SessionIndex").item(0).textContent)

        val sig = doc.getElementsByTagNameNS("http://www.w3.org/2000/09/xmldsig#", "Signature").item(0)
        val valid = XMLSignatureFactory.getInstance("DOM")
            .unmarshalXMLSignature(DOMValidateContext(samlMaterial.certificate.publicKey, sig))
            .validate(DOMValidateContext(samlMaterial.certificate.publicKey, sig))
        assertTrue(valid)
    }

    @Test
    fun `apps without a logout URL are reported, failures do not stop the others, another tenant's app is never contacted`() {
        val a = UUID.randomUUID()
        val b = UUID.randomUUID()
        val foreign = UUID.randomUUID()
        whenever(tracker.list(userId)).thenReturn(listOf(AppSignIn("OIDC", a, tenantId), AppSignIn("OIDC", b, tenantId), AppSignIn("OIDC", foreign, tenantId)))
        whenever(tenantClient.findClient(a)).thenReturn(RemoteOidcClient(a, tenantId, "Alpha", emptyList(), Instant.now(), null))
        whenever(tenantClient.findClient(b)).thenReturn(RemoteOidcClient(b, tenantId, "Beta", emptyList(), Instant.now(), "https://beta.example.com/bcl"))
        whenever(tenantClient.findClient(foreign)).thenReturn(RemoteOidcClient(foreign, UUID.randomUUID(), "Other", emptyList(), Instant.now(), "https://x.example.com/bcl"))
        whenever(sender.post(eq("https://beta.example.com/bcl"), any(), any(), any())).thenThrow(LogoutDeliveryException("The app could not be reached"))

        val apps = service.logoutUser(request).apps.associateBy { it.name }

        assertEquals("NOT_SUPPORTED", apps["Alpha"]!!.outcome)
        assertEquals("FAILED", apps["Beta"]!!.outcome)
        assertEquals("NOT_SUPPORTED", apps["Removed app"]!!.outcome)
        verify(sender, never()).post(eq("https://x.example.com/bcl"), any(), any(), any())
    }

    @Test
    fun `logouts are only sent to public https addresses`() {
        assertThrows<LogoutDeliveryException> { LogoutHttpSender.requirePublicHttps("http://example.com/logout") }
        assertThrows<LogoutDeliveryException> { LogoutHttpSender.requirePublicHttps("https://127.0.0.1/logout") }
        assertThrows<LogoutDeliveryException> { LogoutHttpSender.requirePublicHttps("https://10.0.0.5/logout") }
        assertThrows<LogoutDeliveryException> { LogoutHttpSender.requirePublicHttps("https://192.168.1.1/logout") }
        assertThrows<LogoutDeliveryException> { LogoutHttpSender.requirePublicHttps("https://169.254.169.254/latest") }
        assertThrows<LogoutDeliveryException> { LogoutHttpSender.requirePublicHttps("https://100.64.0.1/logout") }
        assertThrows<LogoutDeliveryException> { LogoutHttpSender.requirePublicHttps("https://[::1]/logout") }
        assertThrows<LogoutDeliveryException> { LogoutHttpSender.requirePublicHttps("https://u:p@example.com/logout") }
        assertEquals("8.8.8.8", LogoutHttpSender.requirePublicHttps("https://8.8.8.8/logout").host)
        assertFalse(runCatching { LogoutHttpSender.requirePublicHttps("https://1.1.1.1/x") }.isFailure)
    }
}
