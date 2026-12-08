package com.iamplatform.tenant

import com.iamplatform.servicekit.audit.ActorType
import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import com.iamplatform.servicekit.audit.AuditResult
import com.iamplatform.servicekit.correlation.CorrelationId
import jakarta.servlet.http.HttpServletRequest
import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PatchMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import java.util.UUID

data class UpdateUserRoleRequest(
    @field:jakarta.validation.constraints.NotNull val role: RemoteUserRole?,
    @field:NotBlank @field:Size(max = 500) val reason: String,
)

data class UpdateUserNameRequest(
    @field:NotBlank @field:Size(max = 127) val firstName: String,
    @field:Size(max = 127) val lastName: String = "",
)

/** What happened to the name in Google Workspace: UPDATED, NOT_CONFIGURED / NOT_ON_DOMAIN / NOT_FOUND (nothing to change), or FAILED (with the reason). */
data class UpdateUserNameResponse(val user: RemoteUser, val google: String, val googleDetail: String? = null)

/**
 * The user profile page's own endpoints (docs/specs/user-profile-and-access-SPEC.md): the person's name, and the extra apps given to them on top
 * of their OU's. Tenant admin only, for users of their own organization only; every change is audited with the administrator.
 */
@RestController
@RequestMapping("/api/v1/admin/users")
class UserProfileController(
    private val adminAccessGuard: AdminAccessGuard,
    private val identityClient: IdentityClient,
    private val grantService: UserAppGrantService,
    private val googleWorkspaceConfigService: GoogleWorkspaceConfigService,
    private val googleWorkspaceDirectoryClient: GoogleWorkspaceDirectoryClient,
    private val auditPublisher: AuditPublisher,
) {
    @PatchMapping("/{id}/name")
    fun updateName(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: UpdateUserNameRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
        httpRequest: HttpServletRequest,
    ): ResponseEntity<UpdateUserNameResponse> {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        val admin = adminAccessGuard.requireValidSession(sessionToken)
        val before = requireUserInTenant(id, tenantId)
        adminAccessGuard.requireCanManage(sessionToken, tenantId, before.role)

        val updated = identityClient.updateName(id, request.firstName.trim(), request.lastName.trim())
        val google = googleNameStep(tenantId, updated, request)

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.ADMIN,
                actorId = admin.userId.toString(),
                action = "tenant.user.name_changed",
                result = AuditResult.SUCCESS,
                reason = "user=$id ${before.email}; '${before.displayName}' -> '${updated.displayName}'; google=${google.google}".take(480),
                sourceIp = httpRequest.remoteAddr,
            ),
        )
        return ResponseEntity.ok(google.copy(user = updated))
    }

    // Best effort: the platform name has already changed; a Google failure is reported to the admin, never undone.
    private fun googleNameStep(tenantId: UUID, user: RemoteUser, request: UpdateUserNameRequest): UpdateUserNameResponse {
        val config = googleWorkspaceConfigService.loadProvisioningConfig(tenantId) ?: return UpdateUserNameResponse(user, "NOT_CONFIGURED")
        val email = user.email ?: return UpdateUserNameResponse(user, "NOT_ON_DOMAIN")
        if (!config.manages(email)) return UpdateUserNameResponse(user, "NOT_ON_DOMAIN")
        return try {
            if (googleWorkspaceDirectoryClient.setName(config.adminEmail, config.serviceAccountKey, email, request.firstName.trim(), request.lastName.trim())) {
                UpdateUserNameResponse(user, "UPDATED")
            } else {
                UpdateUserNameResponse(user, "NOT_FOUND")
            }
        } catch (ex: GoogleProvisioningException) {
            UpdateUserNameResponse(user, "FAILED", ex.message)
        }
    }

    /**
     * Changes a person's role (docs/specs/super-admin-SPEC.md). Super admin only. A super admin cannot change their own role (another super admin must), and
     * the organization always keeps at least one active super admin. Audited with the reason and before -> after.
     */
    @PatchMapping("/{id}/role")
    fun updateRole(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: UpdateUserRoleRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
        httpRequest: HttpServletRequest,
    ): ResponseEntity<RemoteUser> {
        val admin = adminAccessGuard.requireSuperAdmin(sessionToken, tenantId, "change someone's role")
        val target = requireUserInTenant(id, tenantId)
        val newRole = request.role!!
        if (target.id == admin.userId) throw InvalidUserRequestException("You can't change your own role. Ask another super admin.")
        if (target.role == newRole) return ResponseEntity.ok(target)
        if (newRole != RemoteUserRole.SUPER_ADMIN) adminAccessGuard.requireNotLastSuperAdmin(tenantId, target)

        val updated = identityClient.updateRole(id, newRole)
        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.ADMIN,
                actorId = admin.userId.toString(),
                action = "tenant.user.role_changed",
                result = AuditResult.SUCCESS,
                reason = "${request.reason.trim()} (user=$id ${target.email}; ${target.role} -> $newRole)".take(480),
                sourceIp = httpRequest.remoteAddr,
            ),
        )
        return ResponseEntity.ok(updated)
    }

    @GetMapping("/{id}/app-grants")
    fun getAppGrants(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<UserAppGrantsResponse> {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        requireUserInTenant(id, tenantId)
        return ResponseEntity.ok(grantService.list(id))
    }

    @PutMapping("/{id}/app-grants")
    fun setAppGrants(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: SetUserAppGrantsRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<UserAppGrantsResponse> {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        val admin = adminAccessGuard.requireValidSession(sessionToken)
        requireUserInTenant(id, tenantId)
        return ResponseEntity.ok(grantService.set(tenantId, id, request.oidcClientIds!!, request.samlSpIds!!, admin.userId.toString(), request.reason))
    }

    private fun requireUserInTenant(id: UUID, tenantId: UUID): RemoteUser {
        val user = identityClient.findUser(id)
        if (user == null || user.tenantId != tenantId) throw AdminAccessDeniedException("user not found in this organization")
        return user
    }
}
