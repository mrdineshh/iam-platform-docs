package com.iamplatform.tenant

import com.iamplatform.servicekit.audit.ActorType
import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import com.iamplatform.servicekit.audit.AuditResult
import com.iamplatform.servicekit.correlation.CorrelationId
import jakarta.servlet.http.HttpServletRequest
import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.NotNull
import jakarta.validation.constraints.Pattern
import jakarta.validation.constraints.Size
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PatchMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import java.util.UUID

/** A change the group's current use does not allow (for example an IP-only group that still has app access). */
class IpGroupConflictException(message: String) : RuntimeException(message)

data class SetGroupKindAdminRequest(
    @field:NotNull @field:Pattern(regexp = "STANDARD|IP_ONLY") val kind: String?,
    // Spec 13.2: a privileged action, so it carries the administrator's reason.
    @field:NotBlank @field:Size(max = 500) val reason: String?,
)

data class SetUserIpGroupsAdminRequest(
    @field:NotNull @field:Size(max = 50) val groupIds: List<UUID>?,
    @field:NotBlank @field:Size(max = 500) val reason: String?,
)

data class BulkMembersAdminRequest(
    @field:NotNull @field:Size(max = 500) val emails: List<String>?,
    @field:NotBlank @field:Size(max = 500) val reason: String?,
)

data class IpGroupsAdminResponse(val groupIds: List<UUID>)

/**
 * Multi-group IP restriction, admin side (docs/specs/multi-group-ip-SPEC.md). The identity service holds the data and is mTLS-only;
 * this proxy checks the caller is an admin of the tenant, that the group and user really belong to it, requires a reason, and records
 * the audit event with the ADMIN as the actor (the identity service alone would record the system). Whether the groups are USED in
 * a sign-in decision is the tenant's multiGroupIpEnabled switch in iam-policy-svc; editing here is always allowed so an admin can
 * prepare the groups before switching it on.
 */
@RestController
@RequestMapping("/api/v1/admin")
class IpGroupAdminController(
    private val groupClient: GroupClient,
    private val identityClient: IdentityClient,
    private val adminAccessGuard: AdminAccessGuard,
    private val oidcClientGroupRepository: OidcClientGroupRepository,
    private val samlSpGroupRepository: SamlSpGroupRepository,
    private val auditPublisher: AuditPublisher,
) {
    @PatchMapping("/groups/{id}/kind")
    fun setKind(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: SetGroupKindAdminRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
        httpRequest: HttpServletRequest,
    ): ResponseEntity<RemoteGroup> {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        val admin = adminAccessGuard.requireValidSession(sessionToken)
        val group = requireGroupInTenant(id, tenantId)
        val kind = request.kind!!
        // App access lives in this service's own database, so only this service can say whether the group still has any.
        if (kind == "IP_ONLY" &&
            (oidcClientGroupRepository.findByGroupId(id).isNotEmpty() || samlSpGroupRepository.findByGroupId(id).isNotEmpty())
        ) {
            throw IpGroupConflictException("'${group.name}' still gives access to apps; remove its app access before making it IP only")
        }
        val updated = groupClient.setKind(id, kind)
        if (group.kind != updated.kind) {
            audit(tenantId, admin.userId, "identity.group_kind_changed", "${request.reason!!.trim()} (group='${group.name}'; ${group.kind} -> ${updated.kind})", httpRequest)
        }
        return ResponseEntity.ok(updated)
    }

    @GetMapping("/users/{userId}/ip-groups")
    fun getUserIpGroups(
        @PathVariable userId: UUID,
        @RequestParam tenantId: UUID,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<IpGroupsAdminResponse> {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        requireUserInTenant(userId, tenantId)
        return ResponseEntity.ok(IpGroupsAdminResponse(groupClient.ipGroupsOf(userId)))
    }

    @PutMapping("/users/{userId}/ip-groups")
    fun setUserIpGroups(
        @PathVariable userId: UUID,
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: SetUserIpGroupsAdminRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
        httpRequest: HttpServletRequest,
    ): ResponseEntity<IpGroupsAdminResponse> {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        val admin = adminAccessGuard.requireValidSession(sessionToken)
        val user = requireUserInTenant(userId, tenantId)
        val before = groupClient.ipGroupsOf(userId)
        val after = groupClient.setIpGroups(userId, request.groupIds!!)
        if (before.toSet() != after.toSet()) {
            audit(
                tenantId, admin.userId, "identity.user_ip_groups_changed",
                "${request.reason!!.trim()} (user=${user.email}; before=${preview(before)}; after=${preview(after)})", httpRequest,
            )
        }
        return ResponseEntity.ok(IpGroupsAdminResponse(after))
    }

    @PostMapping("/groups/{id}/members/bulk")
    fun bulkAdd(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: BulkMembersAdminRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
        httpRequest: HttpServletRequest,
    ): ResponseEntity<RemoteBulkMembersResult> {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        val admin = adminAccessGuard.requireValidSession(sessionToken)
        val group = requireGroupInTenant(id, tenantId)
        val result = groupClient.bulkAddMembers(id, request.emails!!)
        audit(
            tenantId, admin.userId, "identity.group_members_bulk_added",
            "${request.reason!!.trim()} (group='${group.name}'; added=${result.added.size}; alreadyMember=${result.alreadyMember.size}; " +
                "notFound=${result.notFound.size}; rejected=${result.rejected.size})",
            httpRequest,
        )
        return ResponseEntity.ok(result)
    }

    private fun requireGroupInTenant(id: UUID, tenantId: UUID): RemoteGroup =
        groupClient.listGroups(tenantId).find { it.id == id } ?: throw GroupNotFoundException(id)

    private fun requireUserInTenant(userId: UUID, tenantId: UUID): RemoteUser {
        val user = identityClient.findUser(userId)
        if (user == null || user.tenantId != tenantId) throw UserNotFoundForDeletionException(userId)
        return user
    }

    /** Ids only, and not more than a handful, so one audit line stays readable. */
    private fun preview(ids: List<UUID>): String =
        if (ids.size <= 5) ids.toString() else ids.take(5).toString() + " +${ids.size - 5} more"

    private fun audit(tenantId: UUID, adminId: UUID, action: String, reason: String, httpRequest: HttpServletRequest) {
        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.ADMIN,
                actorId = adminId.toString(),
                action = action,
                result = AuditResult.SUCCESS,
                reason = reason,
                sourceIp = httpRequest.remoteAddr,
            ),
        )
    }
}
