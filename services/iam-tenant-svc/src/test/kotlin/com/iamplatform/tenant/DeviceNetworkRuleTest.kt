package com.iamplatform.tenant

import com.iamplatform.servicekit.audit.ActorType
import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import org.junit.jupiter.api.Test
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

/** docs/specs/device-network-check-SPEC.md: a laptop on a network its owner's rules refuse signs the owner out, once, and only when sure. */
class DeviceNetworkRuleTest {

    private val rules = mock<DeviceNetworkRuleService>()
    private val heartbeats = mock<DeviceHeartbeatRepository>()
    private val devices = mock<IamDeviceRepository>()
    private val pep = mock<SessionNetworkClient>()
    private val identityClient = mock<IdentityClient>()
    private val signOut = mock<SignOutEverywhereService>()
    private val audit = mock<AuditPublisher>()
    private val enforcer = DeviceNetworkEnforcer(rules, heartbeats, devices, pep, identityClient, signOut, audit)

    private val tenantId = UUID.randomUUID()
    private val deviceId = UUID.randomUUID()
    private val userId = UUID.randomUUID()
    private val officeIp = "115.97.66.26"
    private val homeIp = "49.37.1.2"

    private fun heartbeat(lastCheckedIp: String? = null) = DeviceHeartbeatEntity(deviceId, healthStatus = "HEALTHY", agentVersion = "0.3.7", policyVersion = 1, lastCheckedIp = lastCheckedIp)

    private fun givenRuleOnAndLaptop(lastCheckedIp: String? = null): DeviceHeartbeatEntity {
        whenever(rules.isOn(tenantId)).thenReturn(true)
        val hb = heartbeat(lastCheckedIp)
        whenever(heartbeats.findById(deviceId)).thenReturn(Optional.of(hb))
        whenever(devices.findById(deviceId)).thenReturn(Optional.of(IamDeviceEntity(deviceId, tenantId, userId, UUID.randomUUID(), ownership = "CORPORATE", lifecycleStatus = "APPROVED")))
        whenever(identityClient.findUser(userId)).thenReturn(RemoteUser(userId, tenantId, RemoteUserRole.USER, email = "asha@grtjewels.com"))
        whenever(signOut.signOutForNetwork(any(), any(), any(), any())).thenReturn(SignOutEverywhereResponse(1, listOf(SignOutTarget("IAM platform", "IAM", "SIGNED_OUT"))))
        return hb
    }

    @Test
    fun `a laptop on a network the owner's rules refuse signs the owner out, once, and the IP is remembered`() {
        val hb = givenRuleOnAndLaptop(lastCheckedIp = officeIp)
        whenever(pep.checkUser(tenantId, userId, homeIp)).thenReturn(UserNetworkVerdict(allowed = false, reason = "source IP is not in allowedCidrs", shouldTerminate = true))

        enforcer.onHeartbeat(tenantId, deviceId, homeIp)

        verify(signOut).signOutForNetwork(tenantId, RemoteUser(userId, tenantId, RemoteUserRole.USER, email = "asha@grtjewels.com"), deviceId, homeIp)
        assertEquals(homeIp, hb.lastCheckedIp)
        verify(heartbeats).save(hb)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit).publish(captor.capture())
        assertEquals("device.network_violation", captor.firstValue.action)
        assertEquals(ActorType.AGENT, captor.firstValue.actorType)
        assertEquals(deviceId.toString(), captor.firstValue.deviceId)
        assertTrue(captor.firstValue.reason!!.contains(homeIp))

        // The next heartbeat from the same network does not sign anyone out again.
        enforcer.onHeartbeat(tenantId, deviceId, homeIp)
        verify(signOut, org.mockito.kotlin.times(1)).signOutForNetwork(any(), any(), any(), any())
    }

    @Test
    fun `an allowed network is remembered and signs nobody out`() {
        val hb = givenRuleOnAndLaptop()
        whenever(pep.checkUser(tenantId, userId, officeIp)).thenReturn(UserNetworkVerdict(allowed = true))

        enforcer.onHeartbeat(tenantId, deviceId, officeIp)

        assertEquals(officeIp, hb.lastCheckedIp)
        verify(signOut, never()).signOutForNetwork(any(), any(), any(), any())
    }

    @Test
    fun `a check that could not be made signs nobody out and is tried again at the next heartbeat`() {
        val hb = givenRuleOnAndLaptop()
        whenever(pep.checkUser(tenantId, userId, homeIp)).thenReturn(UserNetworkVerdict(allowed = false, reason = "location could not be verified", shouldTerminate = false))
        enforcer.onHeartbeat(tenantId, deviceId, homeIp)

        whenever(pep.checkUser(tenantId, userId, homeIp)).thenReturn(null) // the PEP itself unreachable
        enforcer.onHeartbeat(tenantId, deviceId, homeIp)

        assertEquals(null, hb.lastCheckedIp)
        verify(signOut, never()).signOutForNetwork(any(), any(), any(), any())
        verify(heartbeats, never()).save(any())
    }

    @Test
    fun `an unchanged IP is not checked again`() {
        givenRuleOnAndLaptop(lastCheckedIp = officeIp)
        enforcer.onHeartbeat(tenantId, deviceId, officeIp)
        verify(pep, never()).checkUser(any(), any(), any())
    }

    @Test
    fun `with the rule off, or an address that is not the laptop's public one, nothing is checked`() {
        whenever(rules.isOn(tenantId)).thenReturn(false)
        enforcer.onHeartbeat(tenantId, deviceId, homeIp)

        givenRuleOnAndLaptop()
        enforcer.onHeartbeat(tenantId, deviceId, null)
        enforcer.onHeartbeat(tenantId, deviceId, "172.18.0.1") // the platform's own Docker network: the request did not come through the proxy
        enforcer.onHeartbeat(tenantId, deviceId, "not-an-ip.example.com")

        verify(pep, never()).checkUser(any(), any(), any())
    }

    @Test
    fun `a failure inside the check never fails the heartbeat`() {
        givenRuleOnAndLaptop()
        whenever(pep.checkUser(any(), any(), any())).thenThrow(RuntimeException("boom"))
        enforcer.onHeartbeat(tenantId, deviceId, homeIp) // must not throw
    }

    @Test
    fun `only public addresses count as a laptop's network`() {
        assertTrue(DeviceNetworkEnforcer.isPublic("115.97.66.26"))
        assertTrue(DeviceNetworkEnforcer.isPublic("2001:4860:7:805::db"))
        assertFalse(DeviceNetworkEnforcer.isPublic("10.0.0.5"))
        assertFalse(DeviceNetworkEnforcer.isPublic("192.168.1.9"))
        assertFalse(DeviceNetworkEnforcer.isPublic("172.18.0.1"))
        assertFalse(DeviceNetworkEnforcer.isPublic("127.0.0.1"))
        assertFalse(DeviceNetworkEnforcer.isPublic("169.254.169.254"))
        assertFalse(DeviceNetworkEnforcer.isPublic("100.64.0.1"))
        assertFalse(DeviceNetworkEnforcer.isPublic("::1"))
        assertFalse(DeviceNetworkEnforcer.isPublic("example.com"))
        assertFalse(DeviceNetworkEnforcer.isPublic(""))
    }

    @Test
    fun `switching the rule is audited with the reason and an unchanged switch is a no-op`() {
        val repo = mock<TenantDeviceNetworkRuleRepository>()
        val service = DeviceNetworkRuleService(repo, audit)
        whenever(repo.findById(tenantId)).thenReturn(Optional.empty())

        service.set(tenantId, true, "admin-1", "GRT wants office-only access", "1.2.3.4")

        val captor = argumentCaptor<AuditEvent>()
        verify(audit).publish(captor.capture())
        assertEquals("tenant.device_network_rule.enabled", captor.firstValue.action)
        assertEquals("GRT wants office-only access", captor.firstValue.reason)

        whenever(repo.findById(tenantId)).thenReturn(Optional.of(TenantDeviceNetworkRuleEntity(tenantId, signOutOnNetworkChange = true)))
        service.set(tenantId, true, "admin-1", "again", null)
        verify(audit, org.mockito.kotlin.times(1)).publish(any())
    }
}
