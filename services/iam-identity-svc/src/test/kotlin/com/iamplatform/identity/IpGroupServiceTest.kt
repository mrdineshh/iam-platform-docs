package com.iamplatform.identity

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.times
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import java.util.Optional
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class IpGroupServiceTest {

    private val groups = mock<GroupRepository>()
    private val users = mock<UserRepository>()
    private val memberships = mock<UserIpGroupRepository>()
    private val policyClient = mock<PolicyClient>()
    private val service = IpGroupService(groups, users, memberships, policyClient)

    private val tenantId = UUID.randomUUID()
    private val userId = UUID.randomUUID()

    private fun user(id: UUID = userId, email: String = "a@grt.com", tenant: UUID = tenantId) =
        UserEntity(id = id, tenantId = tenant, email = email, displayName = "A")

    private fun group(kind: GroupKind = GroupKind.IP_ONLY, tenant: UUID = tenantId, name: String = "Chennai") =
        GroupEntity(id = UUID.randomUUID(), tenantId = tenant, name = name, kind = kind)

    private fun store(vararg gs: GroupEntity) {
        gs.forEach { whenever(groups.findById(it.id)).thenReturn(Optional.of(it)) }
        whenever(groups.findAllById(gs.map { it.id })).thenReturn(gs.toList())
    }

    // ---- a user's set of IP-only groups

    @Test
    fun `a user can be put in several IP-only groups`() {
        whenever(users.findById(userId)).thenReturn(Optional.of(user()))
        val chennai = group(name = "Chennai"); val bangalore = group(name = "Bangalore")
        store(chennai, bangalore)
        whenever(memberships.findByUserId(userId)).thenReturn(emptyList())

        service.setUserGroups(userId, listOf(chennai.id, bangalore.id))

        val saved = argumentCaptor<UserIpGroupEntity>()
        verify(memberships, times(2)).save(saved.capture())
        assertEquals(setOf(chennai.id, bangalore.id), saved.allValues.map { it.groupId }.toSet())
        assertTrue(saved.allValues.all { it.tenantId == tenantId && it.userId == userId })
    }

    @Test
    fun `replacing the set removes the groups that are no longer listed and keeps the rest`() {
        whenever(users.findById(userId)).thenReturn(Optional.of(user()))
        val chennai = group(); val bangalore = group(name = "Bangalore")
        store(bangalore)
        val old = UserIpGroupEntity(UUID.randomUUID(), tenantId, userId, chennai.id)
        val keep = UserIpGroupEntity(UUID.randomUUID(), tenantId, userId, bangalore.id)
        whenever(memberships.findByUserId(userId)).thenReturn(listOf(old, keep))

        service.setUserGroups(userId, listOf(bangalore.id))

        verify(memberships).delete(old)
        verify(memberships, never()).delete(keep)
        verify(memberships, never()).save(any<UserIpGroupEntity>())
    }

    @Test
    fun `only IP-only groups of the same organization are accepted`() {
        whenever(users.findById(userId)).thenReturn(Optional.of(user()))
        val standard = group(kind = GroupKind.STANDARD, name = "Finance")
        store(standard)
        assertThrows<InvalidIpGroupRequestException> { service.setUserGroups(userId, listOf(standard.id)) }

        val foreign = group(tenant = UUID.randomUUID())
        store(foreign)
        assertThrows<InvalidIpGroupRequestException> { service.setUserGroups(userId, listOf(foreign.id)) }

        val missing = UUID.randomUUID()
        whenever(groups.findAllById(listOf(missing))).thenReturn(emptyList())
        assertThrows<GroupNotFoundException> { service.setUserGroups(userId, listOf(missing)) }
        verify(memberships, never()).save(any<UserIpGroupEntity>())
    }

    @Test
    fun `more than 50 groups for one user is refused`() {
        whenever(users.findById(userId)).thenReturn(Optional.of(user()))
        assertThrows<InvalidIpGroupRequestException> { service.setUserGroups(userId, List(51) { UUID.randomUUID() }) }
    }

    // ---- bulk add

    @Test
    fun `bulk add sorts every address into exactly one answer and never fails as a whole`() {
        val chennai = group()
        store(chennai)
        val fresh = user(email = "fresh@grt.com")
        val member = user(id = UUID.randomUUID(), email = "member@grt.com")
        val full = user(id = UUID.randomUUID(), email = "full@grt.com")
        whenever(users.findByTenantIdAndEmailIgnoreCase(tenantId, "fresh@grt.com")).thenReturn(fresh)
        whenever(users.findByTenantIdAndEmailIgnoreCase(tenantId, "MEMBER@grt.com")).thenReturn(member)
        whenever(users.findByTenantIdAndEmailIgnoreCase(tenantId, "full@grt.com")).thenReturn(full)
        whenever(users.findByTenantIdAndEmailIgnoreCase(tenantId, "nobody@grt.com")).thenReturn(null)
        whenever(memberships.existsByUserIdAndGroupId(member.id, chennai.id)).thenReturn(true)
        whenever(memberships.countByUserId(full.id)).thenReturn(50L)

        val result = service.bulkAdd(
            chennai.id,
            listOf(" fresh@grt.com ", "MEMBER@grt.com", "full@grt.com", "nobody@grt.com", "not-an-email", "FRESH@grt.com", ""),
        )

        assertEquals(listOf("fresh@grt.com"), result.added)
        assertEquals(listOf("member@grt.com"), result.alreadyMember)
        assertEquals(listOf("nobody@grt.com"), result.notFound)
        assertEquals(listOf("full@grt.com", "not-an-email"), result.rejected.map { it.email }.sorted())
        assertEquals(2, result.rejected.size)
        verify(memberships, times(1)).save(any<UserIpGroupEntity>())
    }

    @Test
    fun `bulk add needs an IP-only group and at most 500 addresses`() {
        val standard = group(kind = GroupKind.STANDARD)
        store(standard)
        assertThrows<GroupKindConflictException> { service.bulkAdd(standard.id, listOf("a@grt.com")) }

        val ipOnly = group()
        store(ipOnly)
        assertThrows<InvalidIpGroupRequestException> { service.bulkAdd(ipOnly.id, List(501) { "u$it@grt.com" }) }
    }

    // ---- kind

    @Test
    fun `a group that is somebody's main group cannot become IP only`() {
        val g = group(kind = GroupKind.STANDARD)
        store(g)
        whenever(users.findByGroupId(g.id)).thenReturn(listOf(user()))
        assertThrows<GroupKindConflictException> { service.setKind(g.id, GroupKind.IP_ONLY) }
        assertEquals(GroupKind.STANDARD, g.kind)
    }

    @Test
    fun `an empty group can change kind, and an IP-only group with members cannot go back`() {
        val g = group(kind = GroupKind.STANDARD)
        store(g)
        whenever(users.findByGroupId(g.id)).thenReturn(emptyList())
        whenever(groups.save(g)).thenReturn(g)
        service.setKind(g.id, GroupKind.IP_ONLY)
        assertEquals(GroupKind.IP_ONLY, g.kind)

        whenever(memberships.existsByGroupId(g.id)).thenReturn(true)
        assertThrows<GroupKindConflictException> { service.setKind(g.id, GroupKind.STANDARD) }
        assertEquals(GroupKind.IP_ONLY, g.kind)
    }

    @Test
    fun `an IP-only group can never be a user's main group`() {
        val ipOnly = group()
        store(ipOnly)
        assertThrows<GroupKindConflictException> { service.requireStandard(ipOnly.id) }
        val standard = group(kind = GroupKind.STANDARD)
        store(standard)
        service.requireStandard(standard.id)
    }

    // ---- reading

    @Test
    fun `the user list gets every user's groups from one query`() {
        val a = UUID.randomUUID(); val b = UUID.randomUUID(); val u1 = UUID.randomUUID(); val u2 = UUID.randomUUID()
        whenever(memberships.findByTenantId(tenantId)).thenReturn(
            listOf(
                UserIpGroupEntity(UUID.randomUUID(), tenantId, u1, a),
                UserIpGroupEntity(UUID.randomUUID(), tenantId, u1, b),
                UserIpGroupEntity(UUID.randomUUID(), tenantId, u2, a),
            ),
        )
        val byUser = service.idsByUser(tenantId)
        assertEquals(setOf(a, b), byUser.getValue(u1).toSet())
        assertEquals(listOf(a), byUser.getValue(u2))
        verify(memberships, times(1)).findByTenantId(tenantId)
    }

    // ---- the switch decides whether a user's IP-only groups count outside the admin screens

    private fun settings(on: Boolean) = SecuritySettings(8, false, false, false, false, 0, 15, false, multiGroupIpEnabled = on)

    @Test
    fun `with the switch off the rest of the platform sees no IP-only groups`() {
        val g = UUID.randomUUID()
        whenever(memberships.findByUserId(userId)).thenReturn(listOf(UserIpGroupEntity(UUID.randomUUID(), tenantId, userId, g)))
        whenever(policyClient.securitySettings(tenantId)).thenReturn(settings(on = false))
        assertEquals(emptyList(), service.effectiveIdsFor(userId, tenantId))
        // the admin screens still see them
        assertEquals(listOf(g), service.idsFor(userId))
    }

    @Test
    fun `with the switch on the groups are reported`() {
        val g = UUID.randomUUID()
        val other = UUID.randomUUID()
        whenever(memberships.findByUserId(userId)).thenReturn(listOf(UserIpGroupEntity(UUID.randomUUID(), tenantId, userId, g)))
        whenever(policyClient.securitySettings(other)).thenReturn(settings(on = true))
        assertEquals(listOf(g), service.effectiveIdsFor(userId, other))
    }

    @Test
    fun `if the switch cannot be read the answer is none, never more access`() {
        val t = UUID.randomUUID()
        whenever(memberships.findByUserId(userId)).thenReturn(listOf(UserIpGroupEntity(UUID.randomUUID(), t, userId, UUID.randomUUID())))
        whenever(policyClient.securitySettings(t)).thenThrow(RuntimeException("policy-svc down"))
        assertEquals(emptyList(), service.effectiveIdsFor(userId, t))
    }
}
