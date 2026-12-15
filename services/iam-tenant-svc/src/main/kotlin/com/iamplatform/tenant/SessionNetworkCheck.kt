package com.iamplatform.tenant

import com.iamplatform.servicekit.error.ErrorResponse
import com.iamplatform.servicekit.http.resilientRestClientBuilder
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.annotation.Configuration
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.stereotype.Component
import org.springframework.web.client.HttpClientErrorException
import org.springframework.web.client.RestClient
import org.springframework.web.servlet.HandlerInterceptor
import org.springframework.web.servlet.config.annotation.InterceptorRegistry
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer
import tools.jackson.databind.ObjectMapper
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.util.HexFormat
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

enum class NetworkCheckOutcome { ALLOWED, DENIED, SESSION_GONE, UNAVAILABLE }

data class NetworkCheckResult(val outcome: NetworkCheckOutcome, val reason: String? = null)

private data class EnforceBody(val sourceIp: String, val checkDevice: Boolean = false)

private data class UserNetworkBody(val tenantId: UUID, val userId: UUID, val sourceIp: String)

/** The PEP's answer about a person and a network. Only [shouldTerminate] is a policy refusal; a plain `allowed = false` means "could not check". */
data class UserNetworkVerdict(val allowed: Boolean = false, val reason: String? = null, val shouldTerminate: Boolean = false)

/**
 * Asks iam-enforcement-svc (the PEP) whether this session may still be used from this IP: the same session, user-status, device, location and
 * merged-policy decision the gateway applies to protected apps (docs/specs/continuous-network-check-SPEC.md). A refusal by policy also ends
 * the session there. Plain client with a short timeout and no retry: this runs on every console request.
 */
@Component
class SessionNetworkClient(
    @Value("\${iam.dependencies.enforcement-svc:http://iam-enforcement-svc:8080}") baseUrl: String,
    restClientBuilder: RestClient.Builder,
) {
    private val client = resilientRestClientBuilder(restClientBuilder.clone(), baseUrl, readTimeout = Duration.ofSeconds(4)).build()

    fun check(sessionToken: String, sourceIp: String): NetworkCheckResult =
        try {
            client.post()
                .uri("/api/v1/enforce")
                .header("X-Session-Token", sessionToken)
                .body(EnforceBody(sourceIp))
                .retrieve()
                .toBodilessEntity()
            NetworkCheckResult(NetworkCheckOutcome.ALLOWED)
        } catch (ex: HttpClientErrorException.Unauthorized) {
            val reason = ex.responseBodyAsString.let { Regex("\"message\"\\s*:\\s*\"([^\"]*)\"").find(it)?.groupValues?.get(1) }
            when (reason) {
                SESSION_NOT_FOUND -> NetworkCheckResult(NetworkCheckOutcome.SESSION_GONE, reason)
                LOCATION_UNVERIFIED, POLICY_UNAVAILABLE -> NetworkCheckResult(NetworkCheckOutcome.UNAVAILABLE, reason)
                else -> NetworkCheckResult(NetworkCheckOutcome.DENIED, reason)
            }
        } catch (ex: Exception) {
            NetworkCheckResult(NetworkCheckOutcome.UNAVAILABLE, "the access check could not be reached")
        }

    /**
     * docs/specs/device-network-check-SPEC.md: may this person be on this network? Null when the PEP could not be reached, which the caller
     * treats as "could not check" -- nobody is signed out for it.
     */
    fun checkUser(tenantId: UUID, userId: UUID, sourceIp: String): UserNetworkVerdict? =
        try {
            client.post()
                .uri("/internal/network-check")
                .body(UserNetworkBody(tenantId, userId, sourceIp))
                .retrieve()
                .body(UserNetworkVerdict::class.java)
        } catch (ex: Exception) {
            null
        }

    companion object {
        // iam-enforcement-svc's own messages for "this is not a policy decision".
        const val SESSION_NOT_FOUND = "session not found, expired, or terminated"
        const val LOCATION_UNVERIFIED = "location could not be verified"
        const val POLICY_UNAVAILABLE = "policy could not be evaluated"
    }
}

/**
 * docs/specs/continuous-network-check-SPEC.md: re-checks the session against the sign-in network rules on every console request, not only at
 * sign-in. Only requests that came from a browser through the public proxy (they carry X-Forwarded-For) and carry a session are checked; calls
 * from other platform services have no forwarding header and are not affected. Runs inside Spring MVC, after CORS, so the browser can read the
 * refusal. "Allowed" is remembered for 30 seconds per (session, IP) so a page's burst of calls costs one check; a refusal is never remembered.
 */
@Component
class SessionNetworkInterceptor(
    private val client: SessionNetworkClient,
    private val objectMapper: ObjectMapper,
    @Value("\${iam.network-check.enabled:true}") private val enabled: Boolean,
) : HandlerInterceptor {
    private val log = LoggerFactory.getLogger(javaClass)
    private val allowedUntil = ConcurrentHashMap<String, Instant>()

    override fun preHandle(request: HttpServletRequest, response: HttpServletResponse, handler: Any): Boolean {
        if (!enabled || request.method == "OPTIONS") return true
        val token = request.getHeader("X-Session-Token")?.takeIf { it.isNotBlank() } ?: return true
        val ip = clientIp(request.getHeader("X-Forwarded-For")) ?: return true

        val key = "${sha256(token)}|$ip"
        val now = Instant.now()
        if ((allowedUntil[key] ?: Instant.MIN).isAfter(now)) return true

        val result = client.check(token, ip)
        return when (result.outcome) {
            NetworkCheckOutcome.ALLOWED -> {
                if (allowedUntil.size > MAX_ENTRIES) allowedUntil.entries.removeIf { it.value.isBefore(now) }
                allowedUntil[key] = now.plus(ALLOWED_FOR)
                true
            }
            // Expired or ended: let the request continue so the endpoint answers exactly as it always has.
            NetworkCheckOutcome.SESSION_GONE -> true
            NetworkCheckOutcome.DENIED -> {
                log.info("Session refused for IP {}: {}", ip, result.reason)
                write(response, request, HttpStatus.UNAUTHORIZED, DENIED_CODE, "You are no longer on an allowed network. Please sign in again from an allowed network.")
                false
            }
            NetworkCheckOutcome.UNAVAILABLE -> {
                log.warn("Session network check unavailable for IP {}: {}", ip, result.reason)
                write(response, request, HttpStatus.SERVICE_UNAVAILABLE, UNAVAILABLE_CODE, "Your access could not be checked right now. Please try again in a moment.")
                false
            }
        }
    }

    private fun write(response: HttpServletResponse, request: HttpServletRequest, status: HttpStatus, code: String, message: String) {
        response.status = status.value()
        response.contentType = MediaType.APPLICATION_JSON_VALUE
        val body = ErrorResponse.of(status.value(), status.reasonPhrase, message, request.requestURI, errorCode = code)
        response.writer.write(objectMapper.writeValueAsString(body))
    }

    companion object {
        const val DENIED_CODE = "SESSION_NETWORK_DENIED"
        const val UNAVAILABLE_CODE = "SESSION_CHECK_UNAVAILABLE"
        private val ALLOWED_FOR: Duration = Duration.ofSeconds(30)
        private const val MAX_ENTRIES = 10_000

        /** The real client as the public proxy saw it: Caddy appends the address it saw, so it is the last hop. Null when not proxied. */
        fun clientIp(forwardedFor: String?): String? =
            forwardedFor?.split(",")?.map { it.trim() }?.lastOrNull { it.isNotEmpty() }?.removePrefix("::ffff:")

        private fun sha256(value: String): String =
            HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8)))
    }
}

@Configuration
class SessionNetworkConfig(private val interceptor: SessionNetworkInterceptor) : WebMvcConfigurer {
    override fun addInterceptors(registry: InterceptorRegistry) {
        registry.addInterceptor(interceptor).addPathPatterns("/api/v1/**")
    }
}
