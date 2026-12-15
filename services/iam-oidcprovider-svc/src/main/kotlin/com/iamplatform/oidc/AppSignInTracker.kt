package com.iamplatform.oidc

import tools.jackson.databind.ObjectMapper
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.stereotype.Component
import java.time.Duration
import java.util.UUID

/** One app a user signed in to through this platform, remembered so an admin's "sign out everywhere" knows whom to tell. */
data class AppSignIn(
    val kind: String, // "OIDC" or "SAML"
    val appId: UUID,
    val tenantId: UUID,
    val entityId: String? = null, // SAML only
    val nameId: String? = null, // SAML only: the NameID we asserted (the email)
    val sessionIndex: String? = null, // SAML only: the assertion id we issued
)

/**
 * docs/specs/sign-out-everywhere-SPEC.md. Valkey hash per user, one field per app (`OIDC:{id}` / `SAML:{id}`), so signing in to the same app
 * again only replaces that app's entry. Kept 30 days from the last sign-in -- longer than any app session we know of -- and cleared once the
 * user has been signed out everywhere.
 */
@Component
class AppSignInTracker(
    private val redis: StringRedisTemplate,
    private val objectMapper: ObjectMapper,
) {
    fun record(userId: UUID, signIn: AppSignIn) {
        val key = key(userId)
        redis.opsForHash<String, String>().put(key, "${signIn.kind}:${signIn.appId}", objectMapper.writeValueAsString(signIn))
        redis.expire(key, TTL)
    }

    fun list(userId: UUID): List<AppSignIn> =
        redis.opsForHash<String, String>().values(key(userId)).mapNotNull {
            try {
                objectMapper.readValue(it, AppSignIn::class.java)
            } catch (ex: Exception) {
                null
            }
        }

    fun clear(userId: UUID) {
        redis.delete(key(userId))
    }

    private fun key(userId: UUID) = "sso:apps:$userId"

    companion object {
        val TTL: Duration = Duration.ofDays(30)
    }
}
