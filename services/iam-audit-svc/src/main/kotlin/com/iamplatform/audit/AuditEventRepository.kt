package com.iamplatform.audit

import com.iamplatform.servicekit.audit.ActorType
import org.springframework.data.jpa.repository.JpaRepository
import java.util.UUID

interface AuditEventRepository : JpaRepository<AuditEventEntity, UUID> {
    /** One company's events by one kind of actor, newest first (admin activity, docs/specs/super-admin-SPEC.md section 5). */
    fun findByTenantIdAndActorTypeOrderByOccurredAtDesc(tenantId: UUID, actorType: ActorType, pageable: org.springframework.data.domain.Pageable): List<AuditEventEntity>
}
