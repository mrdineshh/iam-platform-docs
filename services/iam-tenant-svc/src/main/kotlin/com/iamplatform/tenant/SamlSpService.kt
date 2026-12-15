package com.iamplatform.tenant

import com.iamplatform.servicekit.audit.ActorType
import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import com.iamplatform.servicekit.audit.AuditResult
import com.iamplatform.servicekit.correlation.CorrelationId
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.util.UUID

@Service
class SamlSpService(
    private val repository: SamlSpRepository,
    private val tenantRepository: TenantRepository,
    private val groupRepository: SamlSpGroupRepository,
    private val auditPublisher: AuditPublisher,
) {

    fun createSamlSp(request: CreateSamlSpRequest): SamlSpEntity {
        if (!tenantRepository.existsById(request.tenantId)) {
            throw TenantNotFoundException(request.tenantId)
        }
        if (repository.existsBySpEntityId(request.spEntityId)) {
            throw SamlSpEntityIdAlreadyExistsException(request.spEntityId)
        }

        val sp = repository.save(
            SamlSpEntity(
                id = UUID.randomUUID(),
                tenantId = request.tenantId,
                name = request.name,
                spEntityId = request.spEntityId,
                acsUrl = request.acsUrl,
                launchUrl = request.launchUrl,
            ),
        )

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = sp.tenantId,
                actorType = ActorType.SYSTEM,
                actorId = "iam-tenant-svc",
                action = "saml_sp.created",
                result = AuditResult.SUCCESS,
                reason = "spEntityId=${sp.spEntityId}",
            ),
        )

        return sp
    }

    fun getSamlSp(id: UUID): SamlSpEntity =
        repository.findById(id).orElseThrow { SamlSpNotFoundException(id) }

    fun listSamlSps(tenantId: UUID): List<SamlSpEntity> =
        repository.findByTenantId(tenantId)

    // Group-based launchpad visibility counterpart to
    // OidcClientService.listClientsForGroup -- see that method's comment.
    fun listSamlSpsForGroup(groupId: UUID): List<SamlSpEntity> {
        val spIds = groupRepository.findByGroupId(groupId).map { it.samlSpId }
        return if (spIds.isEmpty()) emptyList() else repository.findAllById(spIds)
    }

    fun getGroupIds(spId: UUID): List<UUID> {
        if (!repository.existsById(spId)) throw SamlSpNotFoundException(spId)
        return groupRepository.findBySamlSpId(spId).map { it.groupId }
    }

    /**
     * Changes the address this app's launchpad tile opens. An administrator may only change their OWN organization's apps (the id alone says
     * nothing about whose it is), the address is validated (https only, `{email}` the only placeholder) and the change is audited with who made it.
     */
    @Transactional
    fun setLaunchUrl(spId: UUID, tenantId: UUID, rawLaunchUrl: String?, actorId: String, reason: String): SamlSpEntity {
        val sp = repository.findById(spId).orElseThrow { SamlSpNotFoundException(spId) }
        if (sp.tenantId != tenantId) throw SamlSpNotFoundException(spId)
        val cleaned = LaunchUrls.normalize(rawLaunchUrl)
        val before = sp.launchUrl
        sp.launchUrl = cleaned
        repository.save(sp)

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = sp.tenantId,
                actorType = ActorType.ADMIN,
                actorId = actorId,
                action = "saml_sp.launch_url.changed",
                result = AuditResult.SUCCESS,
                reason = "${reason.trim()} (app=${sp.name}; before=${before ?: "none"}; after=${cleaned ?: "none"})".take(480),
            ),
        )
        return sp
    }

    /** docs/specs/sign-out-everywhere-SPEC.md: own organization only, validated, audited with before/after. */
    @Transactional
    fun setLogoutUrl(id: UUID, tenantId: UUID, rawLogoutUrl: String?, actorId: String, reason: String): SamlSpEntity {
        val app = repository.findById(id).orElseThrow { SamlSpNotFoundException(id) }
        if (app.tenantId != tenantId) throw SamlSpNotFoundException(id)
        val cleaned = LogoutUrls.normalize(rawLogoutUrl)
        val before = app.logoutUrl
        app.logoutUrl = cleaned
        repository.save(app)

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = app.tenantId,
                actorType = ActorType.ADMIN,
                actorId = actorId,
                action = "saml_sp.logout_url.changed",
                result = AuditResult.SUCCESS,
                reason = "${reason.trim()} (app=${app.name}; before=${before ?: "none"}; after=${cleaned ?: "none"})".take(480),
            ),
        )
        return app
    }

    /** OQ-57: an administrator may only change their own organization's apps. Another organization's app answers "not found". */
    fun requireOwnedBy(spId: UUID, tenantId: UUID) {
        val sp = repository.findById(spId).orElseThrow { SamlSpNotFoundException(spId) }
        if (sp.tenantId != tenantId) throw SamlSpNotFoundException(spId)
    }

    @Transactional
    fun setAllowPendingDevice(spId: UUID, allowed: Boolean) {
        val sp = repository.findById(spId).orElseThrow { SamlSpNotFoundException(spId) }
        sp.allowPendingDevice = allowed
        repository.save(sp)
    }

    @Transactional
    fun setRequireTrustedDevice(spId: UUID, required: Boolean) {
        val sp = repository.findById(spId).orElseThrow { SamlSpNotFoundException(spId) }
        sp.requireTrustedDevice = required
        repository.save(sp)
    }

    @Transactional
    fun setGroups(spId: UUID, groupIds: List<UUID>) {
        if (!repository.existsById(spId)) throw SamlSpNotFoundException(spId)
        groupRepository.deleteBySamlSpId(spId)
        // Flush the delete BEFORE inserting: Hibernate runs inserts ahead of deletes, so re-saving a selection that keeps a
        // group that is already assigned hit the unique index (HTTP 500 "temporarily unavailable" in the console).
        groupRepository.flush()
        groupRepository.saveAll(groupIds.distinct().map { SamlSpGroupEntity(UUID.randomUUID(), spId, it) })
    }

    // Internal-only (iam-oidcprovider-svc resolving an incoming
    // AuthnRequest's Issuer) -- no session gating, same unauthenticated
    // mTLS-only-inbound pattern as OidcClientController.getClient.
    fun findBySpEntityId(spEntityId: String): SamlSpEntity? =
        repository.findBySpEntityId(spEntityId)
}
