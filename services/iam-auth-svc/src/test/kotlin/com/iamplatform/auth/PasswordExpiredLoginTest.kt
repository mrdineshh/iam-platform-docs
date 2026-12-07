package com.iamplatform.auth

import com.iamplatform.auth.client.DeviceClient
import com.iamplatform.auth.client.EvaluateResponse
import com.iamplatform.auth.client.GeoClient
import com.iamplatform.auth.client.GeoResolution
import com.iamplatform.auth.client.IdentityClient
import com.iamplatform.auth.client.LoginDeviceCheckResponse
import com.iamplatform.auth.client.PolicyClient
import com.iamplatform.auth.client.RemoteUserStatus
import com.iamplatform.auth.client.SessionClient
import com.iamplatform.auth.client.TenantClient
import com.iamplatform.auth.client.VerifyPasswordResponse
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

/** docs/specs/password-expiry-SPEC.md (FR-3.3): an expired password must be replaced before any sign-in step, and no session exists meanwhile (AP-1, AP-3). */
class PasswordExpiredLoginTest {

    private val identityClient = mock<IdentityClient>()
    private val geoClient = mock<GeoClient>()
    private val policyClient = mock<PolicyClient>()
    private val deviceClient = mock<DeviceClient>()
    private val sessionClient = mock<SessionClient>()
    private val auditPublisher = mock<AuditPublisher>()
    private val tenantClient = mock<TenantClient>()
    private val service = AuthService(identityClient, geoClient, policyClient, deviceClient, sessionClient, auditPublisher, tenantClient)

    private val tenantId = UUID.randomUUID()
    private val userId = UUID.randomUUID()

    init {
        whenever(tenantClient.checkLoginDevice(any())).thenReturn(LoginDeviceCheckResponse(allowed = true))
        whenever(geoClient.resolve("8.8.8.8")).thenReturn(GeoResolution("8.8.8.8", resolved = true, country = "US"))
        whenever(policyClient.evaluate(tenantId, userId, null, "US", "8.8.8.8")).thenReturn(EvaluateResponse(allowed = true))
        whenever(identityClient.verifyPassword(tenantId, "alice@acme.com", "old-pass-1")).thenReturn(
            VerifyPasswordResponse(valid = true, userId = userId, status = RemoteUserStatus.ACTIVE, passwordExpired = true),
        )
    }

    private val login = LoginRequest(tenantId, "alice@acme.com", "old-pass-1", "8.8.8.8")
    private val precheck = PrecheckRequest(tenantId, "alice@acme.com", "old-pass-1", "8.8.8.8")
    private val change = ChangePasswordRequest(tenantId, "alice@acme.com", "old-pass-1", "brand-new-pass-7", "8.8.8.8")

    @Test
    fun `login with an expired password is stopped before any second factor or session, and audited`() {
        val ex = assertThrows<LoginDeniedException> { service.login(login) }

        assertEquals(AuthErrorCode.PASSWORD_EXPIRED, ex.errorCode)
        verify(sessionClient, never()).issue(any(), any(), any(), any(), any())
        verify(deviceClient, never()).sendPush(any(), any())
        val captor = argumentCaptor<AuditEvent>()
        verify(auditPublisher).publish(captor.capture())
        assertEquals("auth.password_change_required", captor.firstValue.action)
        assertEquals("password expired", captor.firstValue.reason)
    }

    @Test
    fun `precheck with an expired password is stopped the same way, before a QR or a code is asked for`() {
        val ex = assertThrows<LoginDeniedException> { service.precheck(precheck) }

        assertEquals(AuthErrorCode.PASSWORD_EXPIRED, ex.errorCode)
        verify(deviceClient, never()).ensurePending(any(), any())
    }

    @Test
    fun `the person replaces an expired password through the change step, with no session issued`() {
        service.changePassword(change)

        verify(identityClient).changePassword(userId, "old-pass-1", "brand-new-pass-7")
        verify(sessionClient, never()).issue(any(), any(), any(), any(), any())
        val captor = argumentCaptor<AuditEvent>()
        verify(auditPublisher).publish(captor.capture())
        assertEquals("auth.password_changed", captor.firstValue.action)
    }

    @Test
    fun `a password that is neither temporary nor expired is still turned away from the change step`() {
        whenever(identityClient.verifyPassword(tenantId, "alice@acme.com", "old-pass-1")).thenReturn(
            VerifyPasswordResponse(valid = true, userId = userId, status = RemoteUserStatus.ACTIVE),
        )

        val ex = assertThrows<LoginDeniedException> { service.changePassword(change) }

        assertEquals(AuthErrorCode.PASSWORD_CHANGE_NOT_REQUIRED, ex.errorCode)
        verify(identityClient, never()).changePassword(any(), any(), any())
    }

    @Test
    fun `the location rule still comes first for an expired password`() {
        whenever(policyClient.evaluate(tenantId, userId, null, "US", "8.8.8.8")).thenReturn(EvaluateResponse(allowed = false, reason = "source IP is not in allowedCidrs"))

        val ex = assertThrows<LoginDeniedException> { service.login(login) }

        assertEquals(AuthErrorCode.POLICY_DENIED, ex.errorCode)
    }
}
