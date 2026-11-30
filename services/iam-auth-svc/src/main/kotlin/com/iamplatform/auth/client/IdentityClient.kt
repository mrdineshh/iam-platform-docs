package com.iamplatform.auth.client

import com.iamplatform.servicekit.http.ResilientHttpClient
import com.iamplatform.servicekit.http.resilientRestClientBuilder
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry
import io.github.resilience4j.retry.RetryRegistry
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Component
import org.springframework.web.client.RestClient
import java.util.UUID

enum class RemoteUserStatus { ACTIVE, SUSPENDED }

// Added for Service 14 (iam-admin-console) -- see docs/DECISIONS.md.
enum class RemoteUserRole { ADMIN, USER }

data class VerifyPasswordRequest(val tenantId: UUID, val email: String, val password: String)
data class VerifyPasswordResponse(
    val valid: Boolean,
    val userId: UUID? = null,
    val status: RemoteUserStatus? = null,
    val role: RemoteUserRole? = null,
    val groupId: UUID? = null,
    // The user's IP-only groups (multi-group IP). Sent on to the policy engine, which uses them only if the tenant switched it on.
    val ipGroupIds: List<UUID> = emptyList(),
    // Set (with valid=false) when the correct password was given for a locked
    // account -- see iam-identity-svc's verifyPassword for why it isn't
    // revealed to a wrong guess.
    val locked: Boolean = false,
    val permanentlyLocked: Boolean = false,
)

// Added for the break-glass 2FA reset path (BreakGlassService) -- it needs
// to resolve a user by email without a password, which verify-password
// can't do.
/** Who an email belongs to and which OU they are in, or nothing: see iam-identity-svc's /users/lookup. */
data class RemoteUserLookup(val id: UUID, val groupId: UUID?, val ipGroupIds: List<UUID> = emptyList())

data class RemoteUserListEntry(val id: UUID, val email: String, val role: RemoteUserRole)

data class RemoteLockState(val locked: Boolean = false, val permanentlyLocked: Boolean = false)

/**
 * The only path allowed to check a password (AP-3-adjacent: iam-auth-svc
 * never touches password hashes itself -- iam-identity-svc owns that,
 * see docs/DECISIONS.md, Service 7 entry). verify-password always returns
 * 200 (never a business 404), so unlike TenantClient there's no NotFound
 * case to exempt from the circuit breaker.
 */
@Component
class IdentityClient(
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

    // FR-3.5: a wrong second-factor code counts towards the account lockout like a wrong password; a completed sign-in clears the count.
    fun recordSignInFailed(userId: UUID): RemoteLockState =
        client.post("/api/v1/users/$userId/sign-in-failed", emptyMap<String, String>(), RemoteLockState::class.java)

    fun recordSignInSucceeded(userId: UUID): RemoteLockState =
        client.post("/api/v1/users/$userId/sign-in-succeeded", emptyMap<String, String>(), RemoteLockState::class.java)

    fun verifyPassword(tenantId: UUID, email: String, password: String): VerifyPasswordResponse =
        client.post(
            "/api/v1/users/verify-password",
            VerifyPasswordRequest(tenantId, email, password),
            VerifyPasswordResponse::class.java,
        )

    /** Null when no such user (HTTP 404). Any other failure propagates, so the caller decides what an unreachable service means. */
    fun lookupUser(tenantId: UUID, email: String): RemoteUserLookup? =
        try {
            // POST with the email in the body: putting it in the address made the shared client encode it a second time
            // ("rs%40..." became "rs%2540..."), so no user was ever found and the tenant-wide rule was applied instead.
            client.post("/api/v1/users/lookup", mapOf("tenantId" to tenantId, "email" to email), RemoteUserLookup::class.java)
        } catch (ex: org.springframework.web.client.HttpClientErrorException.NotFound) {
            null
        }

    fun listUsers(tenantId: UUID): List<RemoteUserListEntry> =
        client.get("/api/v1/users?tenantId=$tenantId", Array<RemoteUserListEntry>::class.java).toList()
}
