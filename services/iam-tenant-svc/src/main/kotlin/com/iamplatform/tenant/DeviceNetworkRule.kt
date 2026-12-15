package com.iamplatform.tenant

import com.iamplatform.servicekit.audit.ActorType
import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import com.iamplatform.servicekit.audit.AuditResult
import com.iamplatform.servicekit.correlation.CorrelationId
import jakarta.persistence.Column
import jakarta.persistence.Entity
import jakarta.persistence.Id
import jakarta.persistence.Table
import jakarta.servlet.http.HttpServletRequest
import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.NotNull
import jakarta.validation.constraints.Size
import org.slf4j.LoggerFactory
import org.springframework.data.jpa.repository.JpaRepository
import org.springframework.http.ResponseEntity
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import java.net.InetAddress
import java.time.Instant
import java.util.UUID

/**
 * docs/specs/device-network-check-SPEC.md: when on for a tenant, an enrolled laptop that reports a public IP its owner's rules do not
 * allow signs the owner out everywhere (IAM, apps, Google Workspace). Off by default: a tenant with no row behaves exactly as before.
 */
@Entity
@Table(name = "tenant_device_network_rule")
class TenantDeviceNetworkRuleEntity(
    @Id @Column(name = "tenant_id") var tenantId: UUID,
    @Column(name = "sign_out_on_network_change", nullable = false) var signOutOnNetworkChange: Boolean = false,
    @Column(name = "updated_at", nullable = false) var updatedAt: Instant = Instant.now(),
    @Column(name = "updated_by", length = 64) var updatedBy: String? = null,
)

interface TenantDeviceNetworkRuleRepository : JpaRepository<TenantDeviceNetworkRuleEntity, UUID>

data class DeviceNetworkRuleResponse(val signOutOnNetworkChange: Boolean)

data class DeviceNetworkRuleRequest(
    @field:NotNull val signOutOnNetworkChange: Boolean?,
    @field:NotBlank @field:Size(max = 500) val reason: String? = null,
)

@Service
class DeviceNetworkRuleService(
    private val rules: TenantDeviceNetworkRuleRepository,
    private val auditPublisher: AuditPublisher,
) {
    fun isOn(tenantId: UUID): Boolean = rules.findById(tenantId).map { it.signOutOnNetworkChange }.orElse(false)

    @Transactional
    fun set(tenantId: UUID, on: Boolean, actorId: String, reason: String, sourceIp: String?) {
        val existing = rules.findById(tenantId).orElse(null)
        if (existing != null && existing.signOutOnNetworkChange == on) return
        val row = existing ?: TenantDeviceNetworkRuleEntity(tenantId)
        row.signOutOnNetworkChange = on
        row.updatedAt = Instant.now()
        row.updatedBy = actorId
        rules.save(row)
        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.ADMIN,
                actorId = actorId,
                action = if (on) "tenant.device_network_rule.enabled" else "tenant.device_network_rule.disabled",
                result = AuditResult.SUCCESS,
                reason = reason,
                sourceIp = sourceIp,
            ),
        )
    }
}

/**
 * Called on every device heartbeat with the public IP the proxy saw. Checks only a CHANGE of IP, and only while the tenant's rule is on.
 * The IP is remembered only after a conclusive answer, so a check that could not be made (location unknown, policy service down) is simply
 * tried again at the next heartbeat, and nobody is signed out for an infrastructure problem.
 */
@Service
class DeviceNetworkEnforcer(
    private val rules: DeviceNetworkRuleService,
    private val heartbeats: DeviceHeartbeatRepository,
    private val devices: IamDeviceRepository,
    private val pep: SessionNetworkClient,
    private val identityClient: IdentityClient,
    private val signOut: SignOutEverywhereService,
    private val auditPublisher: AuditPublisher,
) {
    private val log = LoggerFactory.getLogger(javaClass)

    /** Never throws: a heartbeat must never fail because of this. */
    fun onHeartbeat(tenantId: UUID, deviceId: UUID, publicIp: String?) {
        try {
            check(tenantId, deviceId, publicIp)
        } catch (ex: Exception) {
            log.warn("Network check for device {} failed: {}", deviceId, ex.message)
        }
    }

    private fun check(tenantId: UUID, deviceId: UUID, publicIp: String?) {
        val ip = publicIp?.takeIf { isPublic(it) } ?: return
        if (!rules.isOn(tenantId)) return
        val heartbeat = heartbeats.findById(deviceId).orElse(null) ?: return
        if (heartbeat.lastCheckedIp == ip) return
        val device = devices.findById(deviceId).orElse(null)?.takeIf { it.tenantId == tenantId } ?: return

        val verdict = pep.checkUser(tenantId, device.userId, ip) ?: return
        if (!verdict.allowed && !verdict.shouldTerminate) return // could not check: try again at the next heartbeat

        heartbeat.lastCheckedIp = ip
        heartbeats.save(heartbeat)
        if (verdict.allowed) return

        val user = identityClient.findUser(device.userId) ?: return
        val result = signOut.signOutForNetwork(tenantId, user, deviceId, ip)
        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.AGENT,
                actorId = deviceId.toString(),
                action = "device.network_violation",
                result = AuditResult.DENIED,
                reason = "owner=${device.userId}; ip=$ip; ${verdict.reason ?: "network not allowed"}; " +
                    result.targets.joinToString(", ") { "${it.name}=${it.outcome}" },
                sourceIp = ip,
                deviceId = deviceId.toString(),
            ),
        )
    }

    companion object {
        private val IPV4 = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

        /** A private, loopback or link-local address is the platform's own network, not the laptop's: never checked. */
        fun isPublic(ip: String): Boolean {
            // Only an address literal is ever parsed: anything else would make InetAddress look the text up as a host name.
            val literal = IPV4.matches(ip) || (ip.contains(':') && ip.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' })
            if (!literal) return false
            val address = try {
                InetAddress.getByName(ip)
            } catch (ex: Exception) {
                return false
            }
            if (address.isAnyLocalAddress || address.isLoopbackAddress || address.isLinkLocalAddress || address.isSiteLocalAddress || address.isMulticastAddress) return false
            val b = address.address
            if (b.size == 4 && (b[0].toInt() and 0xff) == 100 && (b[1].toInt() and 0xc0) == 64) return false // 100.64.0.0/10
            if (b.size == 16 && (b[0].toInt() and 0xfe) == 0xfc) return false // fc00::/7
            return true
        }
    }
}

@RestController
@RequestMapping("/api/v1/endpoint/network-rule")
class DeviceNetworkRuleController(
    private val service: DeviceNetworkRuleService,
    private val adminAccessGuard: AdminAccessGuard,
) {
    @GetMapping
    fun get(
        @RequestParam tenantId: UUID,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<DeviceNetworkRuleResponse> {
        adminAccessGuard.requireValidSession(sessionToken)
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        return ResponseEntity.ok(DeviceNetworkRuleResponse(service.isOn(tenantId)))
    }

    @PutMapping
    fun put(
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: DeviceNetworkRuleRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
        httpRequest: HttpServletRequest,
    ): ResponseEntity<DeviceNetworkRuleResponse> {
        val admin = adminAccessGuard.requireValidSession(sessionToken)
        adminAccessGuard.requireSuperAdmin(sessionToken, tenantId, "change the laptop network rule")
        service.set(tenantId, request.signOutOnNetworkChange!!, admin.userId.toString(), request.reason!!.trim(), httpRequest.remoteAddr)
        return ResponseEntity.ok(DeviceNetworkRuleResponse(request.signOutOnNetworkChange))
    }
}
