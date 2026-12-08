package com.iamplatform.tenant

import org.springframework.stereotype.Component
import java.util.UUID

// Added for Service 14 (iam-admin-console). 401 vs 403 distinction matters
// to the console's own UI copy ("your session expired" vs "you don't have
// permission") -- see docs/specs/iam-admin-console-SPEC.md Section 4.
class AdminSessionInvalidException : RuntimeException("Session unknown or expired")
class AdminAccessDeniedException(message: String) : RuntimeException(message)

/**
 * Gates every admin-console-only endpoint added in this service. Not shared
 * via iam-service-kit -- this is authorization business logic, not
 * technical infra, and BUILD_PLAN.md Section 4.5 explicitly restricts
 * iam-service-kit to technical infra only. Same duplicate-per-service
 * pattern iam-policy-svc's own copy of this class follows.
 */
@Component
class AdminAccessGuard(
    private val sessionClient: SessionClient,
    private val identityClient: IdentityClient,
) {
    fun requireTenantAdmin(sessionToken: String, tenantId: UUID) {
        val session = requireValidSession(sessionToken)
        if (session.tenantId != tenantId) {
            throw AdminAccessDeniedException("session does not belong to this tenant")
        }
        val user = identityClient.findUser(session.userId)
            ?: throw AdminAccessDeniedException("user for this session no longer exists")
        if (!user.role.isAdmin) {
            throw AdminAccessDeniedException("admin role required")
        }
    }

    /**
     * Super-only actions (docs/specs/super-admin-SPEC.md section 2): managing admins, the organization-wide policy, integrations and endpoint-security
     * settings. [what] completes "Only a super admin can ..." so a normal admin sees exactly why. Returns the caller's session.
     */
    fun requireSuperAdmin(sessionToken: String, tenantId: UUID, what: String): RemoteSession {
        requireTenantAdmin(sessionToken, tenantId)
        val session = requireValidSession(sessionToken)
        val user = identityClient.findUser(session.userId) ?: throw AdminAccessDeniedException("user for this session no longer exists")
        if (user.role != RemoteUserRole.SUPER_ADMIN) throw AdminAccessDeniedException("Only a super admin can $what.")
        return session
    }

    /** Acting on another person's account: only a super admin may act on an ADMIN or SUPER_ADMIN account. */
    fun requireCanManage(sessionToken: String, tenantId: UUID, targetRole: RemoteUserRole?) {
        if (targetRole.isAdmin) requireSuperAdmin(sessionToken, tenantId, "manage an administrator's account")
    }

    /** There is always at least one active SUPER_ADMIN per company: suspending, deleting or demoting the last one is refused. */
    fun requireNotLastSuperAdmin(tenantId: UUID, target: RemoteUser) {
        if (target.role != RemoteUserRole.SUPER_ADMIN) return
        val activeSupers = identityClient.listUsers(tenantId).count { it.role == RemoteUserRole.SUPER_ADMIN && it.status == RemoteUserStatus.ACTIVE && it.id != target.id }
        if (activeSupers == 0) throw InvalidUserRequestException("This is the last super admin of the organization. Make someone else super admin first.")
    }

    /**
     * Confirms the caller has a live session, without requiring ADMIN --
     * used by the self-service 2FA endpoints (any authenticated user
     * enrolling their own device, not an org-wide admin action).
     */
    fun requireValidSession(sessionToken: String): RemoteSession =
        sessionClient.find(sessionToken) ?: throw AdminSessionInvalidException()
}
