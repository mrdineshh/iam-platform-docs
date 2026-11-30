package com.iamplatform.identity

import jakarta.persistence.Column
import jakarta.persistence.Entity
import jakarta.persistence.Id
import jakarta.persistence.Table
import org.springframework.data.jpa.repository.JpaRepository
import java.time.Instant
import java.util.UUID

/** One IP-only group a user belongs to. A user may have many; users.group_id remains their single main group. */
@Entity
@Table(name = "user_ip_groups")
class UserIpGroupEntity(
    @Id
    @Column(name = "id")
    var id: UUID,

    @Column(name = "tenant_id", nullable = false)
    var tenantId: UUID,

    @Column(name = "user_id", nullable = false)
    var userId: UUID,

    @Column(name = "group_id", nullable = false)
    var groupId: UUID,

    @Column(name = "created_at", nullable = false)
    var createdAt: Instant = Instant.now(),
)

interface UserIpGroupRepository : JpaRepository<UserIpGroupEntity, UUID> {
    fun findByUserId(userId: UUID): List<UserIpGroupEntity>
    fun findByTenantId(tenantId: UUID): List<UserIpGroupEntity>
    fun existsByGroupId(groupId: UUID): Boolean
    fun existsByUserIdAndGroupId(userId: UUID, groupId: UUID): Boolean
    fun countByUserId(userId: UUID): Long
}
