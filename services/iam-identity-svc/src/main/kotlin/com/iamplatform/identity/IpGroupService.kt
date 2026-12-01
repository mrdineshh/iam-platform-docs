package com.iamplatform.identity

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.Instant
import java.util.UUID

/**
 * A user's IP-only groups (docs/specs/multi-group-ip-SPEC.md). Everything here is additive to the existing single "main group":
 * users.group_id still decides app access and today's group policy, and an IP-only group can never be anyone's main group.
 * Admin actions are audited, with the admin as the actor, by iam-tenant-svc's proxy (this service is mTLS-only and sees no admin).
 */
@Service
class IpGroupService(
    private val groups: GroupRepository,
    private val users: UserRepository,
    private val memberships: UserIpGroupRepository,
    private val policyClient: PolicyClient,
) {
    fun idsFor(userId: UUID): List<UUID> = memberships.findByUserId(userId).map { it.groupId }.sorted()

    /**
     * The user's IP-only groups as the REST of the platform may use them (sign-in IP check, continuous enforcement, app access):
     * empty while the tenant's "several IP groups per user" switch is off, so with it off every service behaves exactly as before.
     * The admin screens read [idsFor] instead, so memberships can be prepared before the switch is turned on. If the switch cannot
     * be read the answer is "off" (fewer groups, never more access).
     */
    fun effectiveIdsFor(userId: UUID, tenantId: UUID): List<UUID> = if (switchOn(tenantId)) idsFor(userId) else emptyList()

    private val switchCache = java.util.concurrent.ConcurrentHashMap<UUID, Pair<Boolean, Long>>()

    private fun switchOn(tenantId: UUID): Boolean {
        val now = System.currentTimeMillis()
        switchCache[tenantId]?.let { (on, at) -> if (now - at < SWITCH_CACHE_MS) return on }
        return try {
            policyClient.securitySettings(tenantId).multiGroupIpEnabled.also { switchCache[tenantId] = it to now }
        } catch (ex: Exception) {
            false
        }
    }

    /** One query for a whole tenant, so the user list does not ask once per user. */
    fun idsByUser(tenantId: UUID): Map<UUID, List<UUID>> =
        memberships.findByTenantId(tenantId).groupBy({ it.userId }, { it.groupId }).mapValues { it.value.sorted() }

    @Transactional
    fun setUserGroups(userId: UUID, groupIds: List<UUID>): List<UUID> {
        val user = users.findById(userId).orElseThrow { UserNotFoundException(userId) }
        val wanted = groupIds.distinct()
        if (wanted.size > MAX_GROUPS_PER_USER) {
            throw InvalidIpGroupRequestException("A user can be in at most $MAX_GROUPS_PER_USER IP groups")
        }
        val found = groups.findAllById(wanted).associateBy { it.id }
        for (id in wanted) {
            val group = found[id] ?: throw GroupNotFoundException(id)
            if (group.tenantId != user.tenantId) throw InvalidIpGroupRequestException("Group $id belongs to another organization")
            if (group.kind != GroupKind.IP_ONLY) throw InvalidIpGroupRequestException("'${group.name}' is not an IP-only group")
        }
        val current = memberships.findByUserId(userId)
        current.filter { it.groupId !in wanted }.forEach { memberships.delete(it) }
        wanted.filter { id -> current.none { it.groupId == id } }
            .forEach { memberships.save(UserIpGroupEntity(UUID.randomUUID(), user.tenantId, userId, it, Instant.now())) }
        return idsFor(userId)
    }

    @Transactional
    fun bulkAdd(groupId: UUID, emails: List<String>): BulkMembersResult {
        val group = groups.findById(groupId).orElseThrow { GroupNotFoundException(groupId) }
        if (group.kind != GroupKind.IP_ONLY) {
            throw GroupKindConflictException("Only an IP-only group can take members this way; mark '${group.name}' as IP only first")
        }
        if (emails.size > MAX_BULK) throw InvalidIpGroupRequestException("At most $MAX_BULK emails per call")

        val added = mutableListOf<String>()
        val already = mutableListOf<String>()
        val notFound = mutableListOf<String>()
        val rejected = mutableListOf<RejectedMember>()
        val seen = mutableSetOf<String>()
        for (raw in emails) {
            val email = raw.trim()
            if (email.isEmpty()) continue
            if (!seen.add(email.lowercase())) continue
            if (email.length > MAX_EMAIL || !email.contains('@')) {
                rejected += RejectedMember(email, "not a valid email address")
                continue
            }
            val user = users.findByTenantIdAndEmailIgnoreCase(group.tenantId, email)
            when {
                user == null -> notFound += email
                memberships.existsByUserIdAndGroupId(user.id, groupId) -> already += user.email
                memberships.countByUserId(user.id) >= MAX_GROUPS_PER_USER ->
                    rejected += RejectedMember(user.email, "already in $MAX_GROUPS_PER_USER IP groups")
                else -> {
                    memberships.save(UserIpGroupEntity(UUID.randomUUID(), group.tenantId, user.id, groupId, Instant.now()))
                    added += user.email
                }
            }
        }
        return BulkMembersResult(added, already, notFound, rejected)
    }

    @Transactional
    fun setKind(groupId: UUID, kind: GroupKind): GroupEntity {
        val group = groups.findById(groupId).orElseThrow { GroupNotFoundException(groupId) }
        if (group.kind == kind) return group
        if (kind == GroupKind.IP_ONLY && users.findByGroupId(groupId).isNotEmpty()) {
            throw GroupKindConflictException("'${group.name}' is some users' main group; move them to another group first")
        }
        if (kind == GroupKind.STANDARD && memberships.existsByGroupId(groupId)) {
            throw GroupKindConflictException("'${group.name}' still has IP-only members; remove them first")
        }
        group.kind = kind
        return groups.save(group)
    }

    /** An IP-only group must never become a user's main group: that is what app access and the old policy path read. */
    fun requireStandard(groupId: UUID) {
        val group = groups.findById(groupId).orElseThrow { GroupNotFoundException(groupId) }
        if (group.kind != GroupKind.STANDARD) {
            throw GroupKindConflictException("'${group.name}' is an IP-only group and cannot be a user's main group")
        }
    }

    companion object {
        const val MAX_GROUPS_PER_USER = 50
        const val MAX_BULK = 500
        const val MAX_EMAIL = 320
        const val SWITCH_CACHE_MS = 15_000L
    }
}
