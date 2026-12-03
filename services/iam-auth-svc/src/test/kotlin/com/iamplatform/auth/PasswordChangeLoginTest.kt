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
import kotlin.test.assertTrue

/** docs/specs/force-password-change-SPEC.md: a temporary password must be replaced before any sign-in step, and no session exists meanwhile (AP-1, AP-3). */
class PasswordChangeLoginTest {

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
    }

    private fun verified(mustChange: Boolean) = VerifyPasswordResponse(
        valid = true, userId = userId, status = RemoteUserStatus.ACTIVE, mustChangePassword = mustChange,
    )

    private fun passwordIs(response: VerifyPasswordResponse) {
        whenever(identityClient.verifyPassword(tenantId, "alice@acme.com", "temp-pass-1")).thenReturn(response)
    }

    private val login = LoginRequest(tenantId, "alice@acme.com", "temp-pass-1", "8.8.8.8")
    private val precheck = PrecheckRequest(tenantId, "alice@acme.com", "temp-pass-1", "8.8.8.8")
    private val change = ChangePasswordRequest(tenantId, "alice@acme.com", "temp-pass-1", "my-own-pass-9", "8.8.8.8")

    @Test
    fun `login with a temporary password is stopped before any second factor or session, and audited`() {
        passwordIs(verified(mustChange = true))

        val ex = assertThrows<LoginDeniedException> { service.login(login) }

        assertEquals(AuthErrorCode.PASSWORD_CHANGE_REQUIRED, ex.errorCode)
        verify(sessionClient, never()).issue(any(), any(), any(), any(), any())
        verify(deviceClient, never()).sendPush(any(), any())
        verify(deviceClient, never()).ensurePending(any(), any())
        val captor = argumentCaptor<AuditEvent>()
        verify(auditPublisher).publish(captor.capture())
        assertEquals("auth.password_change_required", captor.firstValue.action)
    }

    @Test
    fun `precheck with a temporary password is stopped the same way, before a QR or a code is asked for`() {
        passwordIs(verified(mustChange = true))

        val ex = assertThrows<LoginDeniedException> { service.precheck(precheck) }

        assertEquals(AuthErrorCode.PASSWORD_CHANGE_REQUIRED, ex.errorCode)
        verify(deviceClient, never()).ensurePending(any(), any())
        verify(deviceClient, never()).resetAndEnroll(any(), any())
    }

    @Test
    fun `the location rule comes first, so a refused location is told so and not asked to change the password`() {
        passwordIs(verified(mustChange = true))
        whenever(policyClient.evaluate(tenantId, userId, null, "US", "8.8.8.8")).thenReturn(EvaluateResponse(allowed = false, reason = "source IP is not in allowedCidrs"))

        val ex = assertThrows<LoginDeniedException> { service.login(login) }

        assertEquals(AuthErrorCode.POLICY_DENIED, ex.errorCode)
    }

    @Test
    fun `a user who is not asked to change goes straight on to the second factor as always`() {
        passwordIs(verified(mustChange = false))
        whenever(policyClient.evaluate(tenantId, userId, null, "US", "8.8.8.8")).thenReturn(EvaluateResponse(allowed = true, mfaRequired = false))

        val response = service.precheck(precheck)

        assertEquals(false, response.mfaRequired)
    }

    // ---- the change itself

    @Test
    fun `changing the password asks identity to set it, issues no session, and audits success`() {
        passwordIs(verified(mustChange = true))

        service.changePassword(change)

        verify(identityClient).changePassword(userId, "temp-pass-1", "my-own-pass-9")
        verify(sessionClient, never()).issue(any(), any(), any(), any(), any())
        val captor = argumentCaptor<AuditEvent>()
        verify(auditPublisher).publish(captor.capture())
        assertEquals("auth.password_changed", captor.firstValue.action)
    }

    @Test
    fun `a wrong temporary password in the change step is an ordinary failed sign-in`() {
        whenever(identityClient.verifyPassword(tenantId, "alice@acme.com", "temp-pass-1")).thenReturn(VerifyPasswordResponse(valid = false))

        assertThrows<InvalidCredentialsException> { service.changePassword(change) }

        verify(identityClient, never()).changePassword(any(), any(), any())
        val captor = argumentCaptor<AuditEvent>()
        verify(auditPublisher).publish(captor.capture())
        assertEquals("auth.login_failure", captor.firstValue.action)
    }

    @Test
    fun `a locked account cannot change its password through this step`() {
        whenever(identityClient.verifyPassword(tenantId, "alice@acme.com", "temp-pass-1")).thenReturn(VerifyPasswordResponse(valid = false, locked = true))

        val ex = assertThrows<LoginDeniedException> { service.changePassword(change) }

        assertEquals(AuthErrorCode.ACCOUNT_LOCKED, ex.errorCode)
        verify(identityClient, never()).changePassword(any(), any(), any())
    }

    @Test
    fun `a refused location cannot be used to try or change passwords`() {
        passwordIs(verified(mustChange = true))
        whenever(policyClient.evaluate(tenantId, userId, null, "US", "8.8.8.8")).thenReturn(EvaluateResponse(allowed = false, reason = "source IP is not in allowedCidrs"))

        assertThrows<LoginDeniedException> { service.changePassword(change) }

        verify(identityClient, never()).changePassword(any(), any(), any())
    }

    @Test
    fun `this is not a general change-password, someone who is not asked to change is turned away`() {
        passwordIs(verified(mustChange = false))

        val ex = assertThrows<LoginDeniedException> { service.changePassword(change) }

        assertEquals(AuthErrorCode.PASSWORD_CHANGE_NOT_REQUIRED, ex.errorCode)
        verify(identityClient, never()).changePassword(any(), any(), any())
    }

    @Test
    fun `a refusal about the new password is passed on with its code and audited as a failure`() {
        passwordIs(verified(mustChange = true))
        whenever(identityClient.changePassword(userId, "temp-pass-1", "my-own-pass-9"))
            .thenThrow(PasswordChangeRefusedException("Password must be at least 12 characters.", "WEAK_PASSWORD"))

        val ex = assertThrows<PasswordChangeRefusedException> { service.changePassword(change) }

        assertEquals("WEAK_PASSWORD", ex.code)
        val captor = argumentCaptor<AuditEvent>()
        verify(auditPublisher).publish(captor.capture())
        assertEquals("auth.password_change_refused", captor.firstValue.action)
        assertTrue(captor.firstValue.reason!!.contains("WEAK_PASSWORD"))
    }
}
