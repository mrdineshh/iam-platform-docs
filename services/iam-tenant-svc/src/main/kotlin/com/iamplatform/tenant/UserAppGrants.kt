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
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.NotNull
import jakarta.validation.constraints.Size
import org.springframework.data.jpa.repository.JpaRepository
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.Instant
import java.util.UUID

/**
 * An app given to ONE person on their profile page, on top of the apps their OU gives them (docs/specs/user-profile-and-access-SPEC.md).
 * [appKind] is "oidc" or "saml"; [appId] is the OIDC client or SAML SP id. Checked by the launchpad (MyAppsController) and by the sign-in check
 * every app goes through (AppAccessService), so "what you see" and "what you can open" stay the same.
 */
@Entity
@Table(name = "user_app_grants")
class UserAppGrantEntity(
    @Id
    @Column(name = "id")
    var id: UUID,

    @Column(name = "tenant_id", nullable = false)
    var tenantId: UUID,

    @Column(name = "user_id", nullable = false)
    var userId: UUID,

    @Column(name = "app_kind", nullable = false, length = 8)
    var appKind: String,

    @Column(name = "app_id", nullable = false)
    var appId: UUID,

    @Column(name = "created_at", nullable = false)
    var createdAt: Instant = Instant.now(),
)

interface UserAppGrantRepository : JpaRepository<UserAppGrantEntity, UUID> {
    fun findByUserId(userId: UUID): List<UserAppGrantEntity>

    fun existsByUserIdAndAppKindAndAppId(userId: UUID, appKind: String, appId: UUID): Boolean

    @Transactional
    fun deleteByUserId(userId: UUID)

    @Transactional
    fun deleteByAppKindAndAppId(appKind: String, appId: UUID)
}

data class UserAppGrantsResponse(val oidcClientIds: List<UUID>, val samlSpIds: List<UUID>)

data class SetUserAppGrantsRequest(
    @field:NotNull @field:Size(max = 200) val oidcClientIds: List<UUID>?,
    @field:NotNull @field:Size(max = 200) val samlSpIds: List<UUID>?,
    @field:NotBlank @field:Size(max = 500) val reason: String,
)

class InvalidUserRequestException(message: String) : RuntimeException(message)

@Service
class UserAppGrantService(
    private val grants: UserAppGrantRepository,
    private val oidcClients: OidcClientRepository,
    private val samlSps: SamlSpRepository,
    private val auditPublisher: AuditPublisher,
) {
    fun list(userId: UUID): UserAppGrantsResponse {
        val all = grants.findByUserId(userId)
        return UserAppGrantsResponse(
            oidcClientIds = all.filter { it.appKind == OIDC }.map { it.appId },
            samlSpIds = all.filter { it.appKind == SAML }.map { it.appId },
        )
    }

    fun has(userId: UUID, appKind: String, appId: UUID): Boolean = grants.existsByUserIdAndAppKindAndAppId(userId, appKind.lowercase(), appId)

    /**
     * Replaces the person's extra apps with exactly these. Every app must belong to [tenantId]: an id from another organization is refused, never stored.
     * Audited with the administrator, the reason and what was added and removed.
     */
    @Transactional
    fun set(tenantId: UUID, userId: UUID, oidcClientIds: List<UUID>, samlSpIds: List<UUID>, actorId: String, reason: String): UserAppGrantsResponse {
        val oidc = oidcClientIds.distinct()
        val saml = samlSpIds.distinct()
        if (oidc.isNotEmpty() && oidcClients.findAllById(oidc).let { found -> found.size != oidc.size || found.any { it.tenantId != tenantId } }) {
            throw InvalidUserRequestException("One of the apps does not belong to this organization.")
        }
        if (saml.isNotEmpty() && samlSps.findAllById(saml).let { found -> found.size != saml.size || found.any { it.tenantId != tenantId } }) {
            throw InvalidUserRequestException("One of the apps does not belong to this organization.")
        }

        val before = list(userId)
        grants.deleteByUserId(userId)
        grants.flush()
        grants.saveAll(
            oidc.map { UserAppGrantEntity(UUID.randomUUID(), tenantId, userId, OIDC, it) } +
                saml.map { UserAppGrantEntity(UUID.randomUUID(), tenantId, userId, SAML, it) },
        )
        val after = list(userId)

        val added = (after.oidcClientIds - before.oidcClientIds.toSet()) + (after.samlSpIds - before.samlSpIds.toSet())
        val removed = (before.oidcClientIds - after.oidcClientIds.toSet()) + (before.samlSpIds - after.samlSpIds.toSet())
        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = tenantId,
                actorType = ActorType.ADMIN,
                actorId = actorId,
                action = "tenant.user_app_grants.changed",
                result = AuditResult.SUCCESS,
                reason = "${reason.trim()} (user=$userId; added=$added; removed=$removed)".take(480),
            ),
        )
        return after
    }

    companion object {
        const val OIDC = "oidc"
        const val SAML = "saml"
    }
}
