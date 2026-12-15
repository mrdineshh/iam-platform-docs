package com.iamplatform.tenant

import com.iamplatform.servicekit.audit.ActorType
import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import com.iamplatform.servicekit.audit.AuditResult
import com.iamplatform.servicekit.correlation.CorrelationId
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import java.util.UUID

/** One line of the "Sign out everywhere" result. outcome = SIGNED_OUT | FAILED | NOT_SUPPORTED | SKIPPED. */
data class SignOutTarget(val name: String, val kind: String, val outcome: String, val detail: String? = null)

data class SignOutEverywhereResponse(val revoked: Int, val targets: List<SignOutTarget>)

/**
 * docs/specs/sign-out-everywhere-SPEC.md. The IAM sessions are ended first and always (that part failing fails the request); after that every
 * app the user signed in to gets a logout, and Google Workspace is told to end the user's Google sessions. Those steps are best effort and
 * reported one line each: one app failing never stops the others and never undoes the IAM sign-out.
 */
@Service
class SignOutEverywhereService(
    private val sessionClient: SessionClient,
    private val oidcProviderClient: OidcProviderClient,
    private val googleWorkspaceConfigService: GoogleWorkspaceConfigService,
    private val googleWorkspaceDirectoryClient: GoogleWorkspaceDirectoryClient,
    private val auditPublisher: AuditPublisher,
) {
    private val log = LoggerFactory.getLogger(javaClass)

    fun signOut(tenantId: UUID, user: RemoteUser, adminId: UUID, sourceIp: String?): SignOutEverywhereResponse =
        perform(tenantId, user, ActorType.ADMIN, adminId.toString(), "admin-revoked-by-$adminId", "session.signed_out_everywhere", sourceIp)

    /**
     * The same sign-out, started by the platform when an enrolled laptop reports a network its owner's rules do not allow
     * (docs/specs/device-network-check-SPEC.md). The system is the actor; the laptop is named in the session's end reason.
     */
    fun signOutForNetwork(tenantId: UUID, user: RemoteUser, deviceId: UUID, sourceIp: String?): SignOutEverywhereResponse =
        perform(tenantId, user, ActorType.SYSTEM, "iam-tenant-svc", "network-not-allowed-device-$deviceId", "session.signed_out_network", sourceIp)

    private fun perform(
        tenantId: UUID, user: RemoteUser, actorType: ActorType, actorId: String, terminateReason: String, auditAction: String, sourceIp: String?,
    ): SignOutEverywhereResponse {
        val count = sessionClient.listForUser(tenantId, user.id).size
        sessionClient.terminateAllForUser(tenantId, user.id, terminateReason)

        val google = googleTarget(tenantId, user)
        val apps = appTargets(tenantId, user, googleSignedOut = google?.outcome == "SIGNED_OUT")
        val targets = listOf(SignOutTarget("IAM platform", "IAM", "SIGNED_OUT", "$count session${if (count == 1) "" else "s"} ended")) +
            listOfNotNull(google) + apps

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = actorType,
                actorId = actorId,
                action = auditAction,
                result = if (targets.any { it.outcome == "FAILED" }) AuditResult.FAILURE else AuditResult.SUCCESS,
                reason = ("targetUser=${user.id}; sessions=$count; " + targets.drop(1).joinToString("; ") { "${it.name}=${it.outcome}" }).take(480),
                sourceIp = sourceIp,
            ),
        )
        return SignOutEverywhereResponse(count, targets)
    }

    private fun appTargets(tenantId: UUID, user: RemoteUser, googleSignedOut: Boolean): List<SignOutTarget> {
        val email = user.email ?: return emptyList()
        val results = try {
            oidcProviderClient.logoutUser(tenantId, user.id, email)
        } catch (ex: Exception) {
            log.warn("Sending app logouts failed for user {}: {}", user.id, ex.message)
            return listOf(SignOutTarget("Apps", "APPS", "FAILED", "The apps could not be contacted. The platform sign-out still happened."))
        }
        return results.map { app ->
            // Google is a SAML app that does not accept SAML logout; its real sign-out is the Admin API call above.
            if (app.kind == "SAML" && isGoogle(app.entityId) && app.outcome != "SIGNED_OUT") {
                SignOutTarget(
                    app.name, app.kind,
                    if (googleSignedOut) "SIGNED_OUT" else app.outcome,
                    if (googleSignedOut) "Through Google Workspace (see above)" else app.detail,
                )
            } else {
                SignOutTarget(app.name, app.kind, app.outcome, app.detail)
            }
        }
    }

    private fun googleTarget(tenantId: UUID, user: RemoteUser): SignOutTarget? {
        val config = googleWorkspaceConfigService.loadProvisioningConfig(tenantId) ?: return null
        val email = user.email ?: return null
        if (!config.manages(email)) {
            return SignOutTarget("Google Workspace", "GOOGLE", "SKIPPED", "Email is not on the Google domain ${config.domain}")
        }
        val target = try {
            if (googleWorkspaceDirectoryClient.signOut(config.adminEmail, config.serviceAccountKey, email)) {
                SignOutTarget("Google Workspace", "GOOGLE", "SIGNED_OUT", "All Google sessions ended (can take a few minutes)")
            } else {
                SignOutTarget("Google Workspace", "GOOGLE", "SKIPPED", "No matching Google account")
            }
        } catch (ex: GoogleProvisioningException) {
            SignOutTarget("Google Workspace", "GOOGLE", "FAILED", ex.message)
        }
        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.SYSTEM,
                actorId = "iam-tenant-svc",
                action = "google_workspace_user.signed_out",
                result = when (target.outcome) {
                    "SIGNED_OUT" -> AuditResult.SUCCESS
                    "FAILED" -> AuditResult.FAILURE
                    else -> AuditResult.SUCCESS
                },
                reason = "targetUser=${user.id}; ${target.outcome}${target.detail?.let { "; $it" } ?: ""}".take(480),
            ),
        )
        return target
    }

    private fun isGoogle(entityId: String?): Boolean =
        entityId != null && (entityId == "google.com" || entityId.startsWith("google.com/") || entityId.startsWith("https://google.com") ||
            entityId.startsWith("https://www.google.com"))
}
