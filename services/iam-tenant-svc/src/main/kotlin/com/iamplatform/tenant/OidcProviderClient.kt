package com.iamplatform.tenant

import com.iamplatform.servicekit.http.ResilientHttpClient
import com.iamplatform.servicekit.http.resilientRestClientBuilder
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry
import io.github.resilience4j.retry.RetryRegistry
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Component
import org.springframework.web.client.RestClient
import java.time.Duration
import java.util.UUID

/** docs/specs/sign-out-everywhere-SPEC.md: one app's result. outcome = SIGNED_OUT | FAILED | NOT_SUPPORTED. */
data class RemoteAppLogout(val kind: String, val appId: UUID?, val name: String, val entityId: String? = null, val outcome: String, val detail: String? = null)
data class RemoteLogoutUserRequest(val tenantId: UUID, val userId: UUID, val email: String)
data class RemoteLogoutUserResponse(val apps: List<RemoteAppLogout> = emptyList())

data class RemoteSamlIdpInfo(val entityId: String, val ssoUrl: String, val certificatePem: String)

/**
 * Only used to proxy iam-oidcprovider-svc's SAML IdP metadata (entity ID,
 * SSO URL, signing certificate) through to admin-console's browser --
 * iam-oidcprovider-svc has no CORS config (nothing else calls it directly
 * from a browser), so this service-to-service hop is the path, same
 * reasoning as every other internal-only lookup in this codebase.
 */
@Component
class OidcProviderClient(
    @Value("\${iam.dependencies.oidcprovider-svc}") baseUrl: String,
    restClientBuilder: RestClient.Builder,
    circuitBreakerRegistry: CircuitBreakerRegistry,
    retryRegistry: RetryRegistry,
) {
    private val client = ResilientHttpClient(
        resilientRestClientBuilder(restClientBuilder, baseUrl).build(),
        circuitBreakerRegistry,
        retryRegistry,
        "oidcprovider-svc",
    )

    // Sending logouts to several apps can take a few seconds (each app gets up to 5 s, sent in parallel), and a logout must not be sent twice
    // by a retry: own client, longer read timeout, no retry or circuit breaker.
    private val logoutClient = resilientRestClientBuilder(restClientBuilder.clone(), baseUrl, readTimeout = Duration.ofSeconds(30)).build()

    /** Asks iam-oidcprovider-svc to send a logout to every app the user signed in to (docs/specs/sign-out-everywhere-SPEC.md). */
    fun logoutUser(tenantId: UUID, userId: UUID, email: String): List<RemoteAppLogout> =
        logoutClient.post()
            .uri("/internal/logout/user")
            .body(RemoteLogoutUserRequest(tenantId, userId, email))
            .retrieve()
            .body(RemoteLogoutUserResponse::class.java)
            ?.apps
            .orEmpty()

    fun samlIdpInfo(): RemoteSamlIdpInfo =
        client.get("/saml/idp-info", RemoteSamlIdpInfo::class.java)
}
