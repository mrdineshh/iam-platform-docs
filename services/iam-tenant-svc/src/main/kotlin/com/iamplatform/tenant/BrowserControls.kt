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
import org.springframework.data.jpa.repository.JpaRepository
import org.springframework.http.ResponseEntity
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import java.time.Instant
import java.util.UUID

/**
 * Tenant-wide browser controls that an administrator switches from the Admin Console and the endpoint agent applies
 * (docs/DECISIONS.md, 2026-11-19: "central switch for the personal Microsoft sign-in block"). Off by default: a tenant with
 * no row behaves as if every switch were off.
 *
 * The setting travels to the laptops in the device policy, in its OWN signed block (see
 * [DevicePolicyCanonical.encodeBrowserControls]) so that the policy signature every installed agent already checks does not
 * change by a single byte. An agent that does not know about browser controls simply ignores the block.
 */
@Entity
@Table(name = "tenant_browser_controls")
class TenantBrowserControlsEntity(
    @Id @Column(name = "tenant_id") var tenantId: UUID,
    @Column(name = "block_personal_microsoft", nullable = false) var blockPersonalMicrosoft: Boolean = false,
    @Column(name = "updated_at", nullable = false) var updatedAt: Instant = Instant.now(),
    @Column(name = "updated_by", length = 64) var updatedBy: String? = null,
    // NULL = not managed from the console; '' = managed, empty; 'a.com,b.com' = the managed list (see AllowedDomains).
    @Column(name = "allowed_identity_domains") var allowedIdentityDomains: String? = null,
)

interface TenantBrowserControlsRepository : JpaRepository<TenantBrowserControlsEntity, UUID>

data class BrowserControlsResponse(val blockPersonalMicrosoft: Boolean, val allowedIdentityDomains: List<String>? = null)

class InvalidDomainException(message: String) : RuntimeException(message)

data class AllowedDomainsRequest(
    @field:NotNull @field:Size(max = AllowedDomains.MAX) val domains: List<String>?,
    // Spec 13.2: a privileged action, so it carries the administrator's reason.
    @field:NotBlank @field:Size(max = 500) val reason: String?,
)

data class ResetAllowedDomainsRequest(@field:NotBlank @field:Size(max = 500) val reason: String?)

/**
 * The email domains an endpoint agent lets people sign in to Chrome and Edge with. The same strict rule the agent applies
 * (`browser_policy::normalize_domain`): the value ends up inside a regular expression and a comma-separated registry value, so
 * anything beyond letters, digits, hyphens and dots is refused outright instead of being escaped.
 */
object AllowedDomains {
    const val MAX = 100

    fun normalize(raw: String): String {
        val d = raw.trim().lowercase()
        val valid = d.length <= 253 && d.contains('.') &&
            d.split('.').all { label ->
                label.isNotEmpty() && label.length <= 63 && !label.startsWith('-') && !label.endsWith('-') &&
                    label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }
            }
        if (!valid) throw InvalidDomainException("'${raw.trim().take(80)}' is not a valid domain (for example: company.com)")
        return d
    }

    /** Cleaned, without repeats, sorted: the stored and the signed form are the same, so the signed text is stable. */
    fun clean(raw: List<String>): List<String> = raw.filter { it.isNotBlank() }.map { normalize(it) }.distinct().sorted()
}

data class BrowserControlsRequest(
    @field:NotNull val blockPersonalMicrosoft: Boolean?,
    // Spec 13.2: a privileged action, so it carries the administrator's reason.
    @field:NotBlank @field:Size(max = 500) val reason: String? = null,
)

@Service
class BrowserControlsService(
    private val controls: TenantBrowserControlsRepository,
    private val auditPublisher: AuditPublisher,
) {
    fun isBlockingPersonalMicrosoft(tenantId: UUID): Boolean =
        controls.findById(tenantId).map { it.blockPersonalMicrosoft }.orElse(false)

    /** null = not managed from the console (laptops keep their installer list); empty = managed, restriction off. */
    fun allowedIdentityDomains(tenantId: UUID): List<String>? =
        controls.findById(tenantId).map { it.allowedIdentityDomains }.orElse(null)
            ?.let { if (it.isBlank()) emptyList() else it.split(",") }

    @Transactional
    fun setAllowedDomains(tenantId: UUID, domains: List<String>, actorId: String, reason: String, sourceIp: String?) {
        val cleaned = AllowedDomains.clean(domains)
        val before = allowedIdentityDomains(tenantId)
        if (before == cleaned) return // nothing changes, nothing is recorded as a decision
        val row = controls.findById(tenantId).orElse(null) ?: TenantBrowserControlsEntity(tenantId)
        row.allowedIdentityDomains = cleaned.joinToString(",")
        row.updatedAt = Instant.now()
        row.updatedBy = actorId
        controls.save(row)
        audit(tenantId, actorId, "tenant.allowed_domains.changed", "$reason (before=${describe(before)}; after=${describe(cleaned)})", sourceIp)
    }

    @Transactional
    fun resetAllowedDomains(tenantId: UUID, actorId: String, reason: String, sourceIp: String?) {
        val row = controls.findById(tenantId).orElse(null) ?: return
        val before = allowedIdentityDomains(tenantId) ?: return
        row.allowedIdentityDomains = null
        row.updatedAt = Instant.now()
        row.updatedBy = actorId
        controls.save(row)
        audit(tenantId, actorId, "tenant.allowed_domains.reset_to_installer", "$reason (was ${describe(before)})", sourceIp)
    }

    private fun describe(list: List<String>?): String = if (list == null) "not managed" else "[${list.joinToString(", ")}]"

    private fun audit(tenantId: UUID, actorId: String, action: String, reason: String, sourceIp: String?) {
        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.ADMIN,
                actorId = actorId,
                action = action,
                result = AuditResult.SUCCESS,
                reason = reason,
                sourceIp = sourceIp,
            ),
        )
    }

    @Transactional
    fun setBlockPersonalMicrosoft(tenantId: UUID, blocked: Boolean, actorId: String, reason: String, sourceIp: String?) {
        val existing = controls.findById(tenantId).orElse(null)
        // Switching to what it already is changes nothing and is not recorded as a decision.
        if (existing != null && existing.blockPersonalMicrosoft == blocked) return
        if (existing == null && !blocked) return
        val row = existing ?: TenantBrowserControlsEntity(tenantId)
        row.blockPersonalMicrosoft = blocked
        row.updatedAt = Instant.now()
        row.updatedBy = actorId
        controls.save(row)
        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.ADMIN,
                actorId = actorId,
                action = if (blocked) "tenant.browser_controls.personal_microsoft_block.enabled" else "tenant.browser_controls.personal_microsoft_block.disabled",
                result = AuditResult.SUCCESS,
                reason = reason,
                sourceIp = sourceIp,
            ),
        )
    }
}

@RestController
@RequestMapping("/api/v1/endpoint/browser-controls")
class BrowserControlsController(
    private val service: BrowserControlsService,
    private val adminAccessGuard: AdminAccessGuard,
) {
    @GetMapping
    fun get(
        @RequestParam tenantId: UUID,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<BrowserControlsResponse> {
        adminAccessGuard.requireValidSession(sessionToken)
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        return ResponseEntity.ok(BrowserControlsResponse(service.isBlockingPersonalMicrosoft(tenantId), service.allowedIdentityDomains(tenantId)))
    }

    @PutMapping
    fun put(
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: BrowserControlsRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
        httpRequest: HttpServletRequest,
    ): ResponseEntity<BrowserControlsResponse> {
        val admin = adminAccessGuard.requireValidSession(sessionToken)
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        adminAccessGuard.requireSuperAdmin(sessionToken, tenantId, "change endpoint security settings")
        service.setBlockPersonalMicrosoft(tenantId, request.blockPersonalMicrosoft!!, admin.userId.toString(), request.reason!!.trim(), httpRequest.remoteAddr)
        return ResponseEntity.ok(BrowserControlsResponse(request.blockPersonalMicrosoft, service.allowedIdentityDomains(tenantId)))
    }
}

/** The tenant's allowed email domains for the endpoint agent, managed from the Admin Console (docs/specs/console-allowed-domains-SPEC.md). */
@RestController
@RequestMapping("/api/v1/endpoint/allowed-domains")
class AllowedDomainsController(
    private val service: BrowserControlsService,
    private val adminAccessGuard: AdminAccessGuard,
) {
    @PutMapping
    fun put(
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: AllowedDomainsRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
        httpRequest: HttpServletRequest,
    ): ResponseEntity<BrowserControlsResponse> {
        val admin = adminAccessGuard.requireValidSession(sessionToken)
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        adminAccessGuard.requireSuperAdmin(sessionToken, tenantId, "change endpoint security settings")
        service.setAllowedDomains(tenantId, request.domains!!, admin.userId.toString(), request.reason!!.trim(), httpRequest.remoteAddr)
        return ResponseEntity.ok(BrowserControlsResponse(service.isBlockingPersonalMicrosoft(tenantId), service.allowedIdentityDomains(tenantId)))
    }

    // POST, not DELETE: the reason travels in the body, and the console's shared HTTP helper sends no body with DELETE.
    @PostMapping("/reset")
    fun reset(
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: ResetAllowedDomainsRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
        httpRequest: HttpServletRequest,
    ): ResponseEntity<BrowserControlsResponse> {
        val admin = adminAccessGuard.requireValidSession(sessionToken)
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        adminAccessGuard.requireSuperAdmin(sessionToken, tenantId, "change endpoint security settings")
        service.resetAllowedDomains(tenantId, admin.userId.toString(), request.reason!!.trim(), httpRequest.remoteAddr)
        return ResponseEntity.ok(BrowserControlsResponse(service.isBlockingPersonalMicrosoft(tenantId), service.allowedIdentityDomains(tenantId)))
    }
}
