package com.iamplatform.tenant

import com.iamplatform.servicekit.http.ResilientHttpClient
import com.iamplatform.servicekit.http.resilientRestClientBuilder
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry
import io.github.resilience4j.retry.RetryRegistry
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Component
import org.springframework.web.client.RestClient
import java.time.Instant
import java.util.UUID

data class RemoteGroup(val id: UUID, val tenantId: UUID, val name: String, val createdAt: Instant, val kind: String = "STANDARD")
data class CreateRemoteGroupRequest(val tenantId: UUID, val name: String)
data class AssignRemoteGroupRequest(val groupId: UUID?)
data class SetRemoteGroupKindRequest(val kind: String)
data class RemoteIpGroups(val groupIds: List<UUID>)
data class SetRemoteIpGroupsRequest(val groupIds: List<UUID>)
data class BulkRemoteMembersRequest(val emails: List<String>)
data class RemoteRejectedMember(val email: String, val why: String)
data class RemoteBulkMembersResult(
    val added: List<String>,
    val alreadyMember: List<String>,
    val notFound: List<String>,
    val rejected: List<RemoteRejectedMember>,
)

/**
 * Proxies to iam-identity-svc's new /api/v1/groups + PATCH .../group --
 * same mTLS-only-inbound reasoning as IdentityClient's other methods.
 */
@Component
class GroupClient(
    @Value("\${iam.dependencies.identity-svc}") baseUrl: String,
    restClientBuilder: RestClient.Builder,
    circuitBreakerRegistry: CircuitBreakerRegistry,
    retryRegistry: RetryRegistry,
) {
    private val client = ResilientHttpClient(
        resilientRestClientBuilder(restClientBuilder, baseUrl).build(),
        circuitBreakerRegistry,
        retryRegistry,
        "identity-svc",
    )

    fun createGroup(tenantId: UUID, name: String): RemoteGroup =
        client.post("/api/v1/groups", CreateRemoteGroupRequest(tenantId, name), RemoteGroup::class.java)

    fun listGroups(tenantId: UUID): List<RemoteGroup> =
        client.get("/api/v1/groups?tenantId=$tenantId", Array<RemoteGroup>::class.java).toList()

    fun assignGroup(userId: UUID, groupId: UUID?): RemoteUser =
        client.patch("/api/v1/users/$userId/group", AssignRemoteGroupRequest(groupId), RemoteUser::class.java)

    fun deleteGroup(id: UUID): Unit = client.delete("/api/v1/groups/$id")

    // Multi-group IP (docs/specs/multi-group-ip-SPEC.md). A rule the identity service names is passed on in words the admin can read.
    fun setKind(id: UUID, kind: String): RemoteGroup =
        translated { client.patch("/api/v1/groups/$id/kind", SetRemoteGroupKindRequest(kind), RemoteGroup::class.java) }

    fun ipGroupsOf(userId: UUID): List<UUID> =
        translated { client.get("/api/v1/users/$userId/ip-groups", RemoteIpGroups::class.java).groupIds }

    fun setIpGroups(userId: UUID, groupIds: List<UUID>): List<UUID> =
        translated { client.patch("/api/v1/users/$userId/ip-groups", SetRemoteIpGroupsRequest(groupIds), RemoteIpGroups::class.java).groupIds }

    fun bulkAddMembers(groupId: UUID, emails: List<String>): RemoteBulkMembersResult =
        translated { client.post("/api/v1/groups/$groupId/members/bulk", BulkRemoteMembersRequest(emails), RemoteBulkMembersResult::class.java) }

    private fun <T> translated(call: () -> T): T =
        try {
            call()
        } catch (ex: org.springframework.web.client.HttpClientErrorException.BadRequest) {
            val body = runCatching { ex.getResponseBodyAs(UpstreamErrorBody::class.java) }.getOrNull()
            throw UpstreamBadRequestException(body?.message ?: "The request was rejected.", body?.errorCode)
        } catch (ex: org.springframework.web.client.HttpClientErrorException.Conflict) {
            val body = runCatching { ex.getResponseBodyAs(UpstreamErrorBody::class.java) }.getOrNull()
            throw IpGroupConflictException(body?.message ?: "That change conflicts with the group's current use.")
        }
}
