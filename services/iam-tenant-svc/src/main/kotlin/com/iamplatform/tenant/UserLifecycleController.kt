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
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import java.util.UUID

class CannotSuspendSelfException : RuntimeException("You can't suspend your own account.")

data class ResetPasswordRequest(
    @field:NotBlank @field:Size(min = 8, max = 128) val password: String,
    // Spec 13.2: a privileged action, so it carries the administrator's reason.
    @field:NotBlank @field:Size(max = 500) val reason: String,
    // Also set the same password on the user's Google Workspace account (only possible for a synced Google user).
    val alsoResetGoogle: Boolean = false,
)

/**
 * What happened on the Google side. RESET: changed there too. NOT_REQUESTED: this user is on the synced Google domain but the
 * admin did not ask to change it. NOT_CONFIGURED / NOT_ON_DOMAIN / NOT_FOUND: the user is not a synced Google Workspace user,
 * so only the platform password changed. FAILED: asked for, but Google refused (the platform password did change).
 */
data class ResetPasswordResponse(val google: String, val googleDetail: String? = null)

data class LifecycleResponse(
    val userId: UUID,
    val status: String,
    val sessionsEnded: Int,
    // One entry per downstream target (Google Workspace and each SCIM app).
    val targets: List<TargetResult>,
)

/**
 * Suspend and reactivate a user, and propagate the change to integrated apps.
 *
 * Suspending, in order: mark the user SUSPENDED in iam-identity-svc (so they
 * can no longer sign in and iam-enforcement-svc blocks their next request),
 * end every live session now (so a suspended user is signed out immediately
 * rather than at expiry), then suspend them in Google Workspace and in every
 * SCIM-connected app. Reactivating reverses the status and the downstream
 * accounts. Downstream failures never undo the platform-side change; they are
 * returned per target so the admin sees them and can retry.
 */
@RestController
@RequestMapping("/api/v1/admin/users")
class UserLifecycleController(
    private val identityClient: IdentityClient,
    private val sessionClient: SessionClient,
    private val adminAccessGuard: AdminAccessGuard,
    private val googleWorkspaceConfigService: GoogleWorkspaceConfigService,
    private val googleWorkspaceDirectoryClient: GoogleWorkspaceDirectoryClient,
    private val provisioningService: ProvisioningService,
    private val scimConnectionService: ScimConnectionService,
    private val auditPublisher: AuditPublisher,
    private val deviceClient: DeviceClient,
) {
    @PostMapping("/{id}/suspend")
    fun suspend(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @RequestHeader("X-Session-Token") sessionToken: String,
        httpRequest: HttpServletRequest,
    ): ResponseEntity<LifecycleResponse> = ResponseEntity.ok(change(id, tenantId, sessionToken, httpRequest, suspend = true))

    @PostMapping("/{id}/reactivate")
    fun reactivate(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @RequestHeader("X-Session-Token") sessionToken: String,
        httpRequest: HttpServletRequest,
    ): ResponseEntity<LifecycleResponse> = ResponseEntity.ok(change(id, tenantId, sessionToken, httpRequest, suspend = false))

    /**
     * "Lost phone" recovery: deletes the user's enrolled authenticator without ever decrypting or
     * returning the old secret to the admin or anyone else -- see DeviceClient.resetDevice and
     * DeviceService.resetDevice for why that boundary matters. The user is left with no second factor;
     * iam-auth-svc's existing first-login enrollment path shows THEM a fresh QR the next time they sign
     * in needing one, same as original setup. Does not end sessions or change status -- unlike suspend,
     * this isn't a security action against the user, so an admin may use it on their own account too.
     */
    @PostMapping("/{id}/reset-2fa")
    fun resetTwoFactor(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @RequestHeader("X-Session-Token") sessionToken: String,
        httpRequest: HttpServletRequest,
    ): ResponseEntity<Void> {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        val admin = adminAccessGuard.requireValidSession(sessionToken)
        val user = requireUserInTenant(id, tenantId)
        adminAccessGuard.requireCanManage(sessionToken, tenantId, user.role)

        deviceClient.resetDevice(tenantId, id)

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.ADMIN,
                actorId = admin.userId.toString(),
                action = "identity.2fa_reset_by_admin",
                result = AuditResult.SUCCESS,
                reason = "targetUser=$id (${user.email})",
                sourceIp = httpRequest.remoteAddr,
            ),
        )
        return ResponseEntity.noContent().build()
    }

    /**
     * Sets a new platform password for one user (the admin chooses it and hands it over). The platform password always changes; Google Workspace changes too only when
     * the admin asks for it and the user is a synced Google user. Connected apps are not touched. The user's live sessions are ended so the old password stops
     * working everywhere, except when an admin resets their own (that would sign them out of the screen they are using).
     * The password itself is never logged or audited.
     */
    @PostMapping("/{id}/reset-password")
    fun resetPassword(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: ResetPasswordRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
        httpRequest: HttpServletRequest,
    ): ResponseEntity<ResetPasswordResponse> {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        val admin = adminAccessGuard.requireValidSession(sessionToken)
        val user = requireUserInTenant(id, tenantId)
        adminAccessGuard.requireCanManage(sessionToken, tenantId, user.role)

        identityClient.setPassword(id, request.password)
        // The platform password is already changed; whatever happens in Google is reported, never undone.
        val google = googlePasswordStep(tenantId, user, request, admin.userId, httpRequest.remoteAddr)

        var sessionsEnded = 0
        if (admin.userId != id) {
            sessionsEnded = sessionClient.listForUser(tenantId, id).size
            sessionClient.terminateAllForUser(tenantId, id, "password-reset-by-admin-${admin.userId}")
        }

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.ADMIN,
                actorId = admin.userId.toString(),
                action = "identity.password_reset_by_admin",
                result = AuditResult.SUCCESS,
                reason = "${request.reason.trim()} (targetUser=$id ${user.email}; sessionsEnded=$sessionsEnded)",
                sourceIp = httpRequest.remoteAddr,
            ),
        )
        return ResponseEntity.ok(google)
    }

    private fun googlePasswordStep(tenantId: UUID, user: RemoteUser, request: ResetPasswordRequest, adminId: UUID, sourceIp: String?): ResetPasswordResponse {
        val config = googleWorkspaceConfigService.loadProvisioningConfig(tenantId) ?: return ResetPasswordResponse("NOT_CONFIGURED")
        val email = user.email ?: return ResetPasswordResponse("NOT_ON_DOMAIN")
        if (!config.manages(email)) return ResetPasswordResponse("NOT_ON_DOMAIN", config.domain)
        if (!request.alsoResetGoogle) return ResetPasswordResponse("NOT_REQUESTED")

        val response = try {
            if (googleWorkspaceDirectoryClient.setPassword(config.adminEmail, config.serviceAccountKey, email, request.password)) {
                ResetPasswordResponse("RESET")
            } else {
                ResetPasswordResponse("NOT_FOUND")
            }
        } catch (ex: GoogleProvisioningException) {
            ResetPasswordResponse("FAILED", ex.message)
        }
        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.ADMIN,
                actorId = adminId.toString(),
                action = "google_workspace_user.password_reset",
                result = if (response.google == "FAILED") AuditResult.FAILURE else AuditResult.SUCCESS,
                reason = "${request.reason.trim()} (targetUser=${user.id} $email; outcome=${response.google})",
                sourceIp = sourceIp,
            ),
        )
        return response
    }

    // Where each integrated app stands for one user, with the last error if a push failed.
    @GetMapping("/{id}/provisioning")
    fun provisioningStatus(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<List<UserProvisioningStatus>> {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        requireUserInTenant(id, tenantId)
        return ResponseEntity.ok(scimConnectionService.statusForUser(tenantId, id))
    }

    // Re-runs provisioning for this user so the apps match their current status. Safe to repeat.
    @PostMapping("/{id}/provisioning/retry")
    fun retry(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<List<TargetResult>> {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        val user = requireUserInTenant(id, tenantId)
        adminAccessGuard.requireCanManage(sessionToken, tenantId, user.role)
        val active = user.status != RemoteUserStatus.SUSPENDED
        val results = provisioningService.reconcile(
            ProvisionUser(id, tenantId, user.email ?: "", user.displayName ?: "", active),
        )
        return ResponseEntity.ok(results)
    }

    private fun change(id: UUID, tenantId: UUID, sessionToken: String, httpRequest: HttpServletRequest, suspend: Boolean): LifecycleResponse {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        val admin = adminAccessGuard.requireValidSession(sessionToken)
        val user = requireUserInTenant(id, tenantId)
        adminAccessGuard.requireCanManage(sessionToken, tenantId, user.role)
        if (suspend) adminAccessGuard.requireNotLastSuperAdmin(tenantId, user)
        // An admin suspending themselves would lock the tenant out of the console.
        if (suspend && admin.userId == id) throw CannotSuspendSelfException()

        identityClient.updateStatus(id, if (suspend) RemoteUserStatus.SUSPENDED else RemoteUserStatus.ACTIVE)

        // Signed out now, not at expiry: a suspended user must not keep using what they already have.
        var sessionsEnded = 0
        if (suspend) {
            sessionsEnded = sessionClient.listForUser(tenantId, id).size
            sessionClient.terminateAllForUser(tenantId, id, "suspended-by-admin-${admin.userId}")
        }

        val targets = mutableListOf<TargetResult>()
        targets += googleTarget(tenantId, user, suspend)
        targets += provisioningService.reconcile(
            ProvisionUser(id, tenantId, user.email ?: "", user.displayName ?: "", active = !suspend),
        )

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.ADMIN,
                actorId = admin.userId.toString(),
                action = if (suspend) "identity.suspended_by_admin" else "identity.reactivated_by_admin",
                result = AuditResult.SUCCESS,
                reason = "targetUser=$id; sessionsEnded=$sessionsEnded; downstreamFailures=${targets.count { !it.ok }}",
                sourceIp = httpRequest.remoteAddr,
            ),
        )

        return LifecycleResponse(id, if (suspend) "SUSPENDED" else "ACTIVE", sessionsEnded, targets)
    }

    private fun googleTarget(tenantId: UUID, user: RemoteUser, suspend: Boolean): List<TargetResult> {
        val config = googleWorkspaceConfigService.loadProvisioningConfig(tenantId) ?: return emptyList()
        val email = user.email ?: return emptyList()
        if (!config.manages(email)) {
            return listOf(TargetResult("Google Workspace", "skipped", ok = true, error = "Email is not on the Google domain ${config.domain}"))
        }
        val result = try {
            val applied = googleWorkspaceDirectoryClient.setSuspended(config.adminEmail, config.serviceAccountKey, email, suspend)
            if (applied) {
                TargetResult("Google Workspace", if (suspend) "suspended" else "reactivated", ok = true)
            } else {
                TargetResult("Google Workspace", "skipped", ok = true, error = "No matching Google account")
            }
        } catch (ex: GoogleProvisioningException) {
            TargetResult("Google Workspace", "failed", ok = false, error = ex.message)
        }
        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.SYSTEM,
                actorId = "iam-tenant-svc",
                action = if (suspend) "google_workspace_user.suspended" else "google_workspace_user.reactivated",
                result = if (result.ok) AuditResult.SUCCESS else AuditResult.FAILURE,
                reason = result.error,
            ),
        )
        return listOf(result)
    }

    // The target id comes from the URL, so confirm it is really a user of this tenant first.
    private fun requireUserInTenant(userId: UUID, tenantId: UUID): RemoteUser {
        val user = identityClient.findUser(userId)
        if (user == null || user.tenantId != tenantId) throw UserNotFoundForDeletionException(userId)
        return user
    }
}
