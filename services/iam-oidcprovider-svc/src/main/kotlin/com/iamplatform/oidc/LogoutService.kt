package com.iamplatform.oidc

import com.iamplatform.oidc.client.TenantClient
import com.iamplatform.servicekit.audit.ActorType
import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import com.iamplatform.servicekit.audit.AuditResult
import com.iamplatform.servicekit.correlation.CorrelationId
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import org.springframework.stereotype.Service
import java.net.InetAddress
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

data class LogoutUserRequest(val tenantId: UUID, val userId: UUID, val email: String)

/** One app's result. outcome = SIGNED_OUT | FAILED | NOT_SUPPORTED. */
data class AppLogoutResult(val kind: String, val appId: UUID?, val name: String, val entityId: String? = null, val outcome: String, val detail: String? = null)

data class LogoutUserResponse(val apps: List<AppLogoutResult>)

class LogoutDeliveryException(message: String) : RuntimeException(message)

/**
 * Sends one logout message to an app's logout address. Only `https://` addresses on public hosts: the address is typed by an admin, and this
 * service sits inside the platform's network, so a host that resolves to a private, loopback or link-local address is refused (no calls into
 * our own services). Redirects are not followed, 5 seconds at most, and a plain client without the platform's internal mTLS certificate.
 */
@Component
class LogoutHttpSender {
    private val client: HttpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(5))
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()

    /** Returns the response status and body; throws LogoutDeliveryException with a short, admin-readable reason. */
    fun post(url: String, contentType: String, body: String, extraHeaders: Map<String, String> = emptyMap()): Pair<Int, String> {
        val uri = requirePublicHttps(url)
        val builder = HttpRequest.newBuilder(uri)
            .timeout(Duration.ofSeconds(5))
            .header("Content-Type", contentType)
            .POST(HttpRequest.BodyPublishers.ofString(body))
        extraHeaders.forEach { (k, v) -> builder.header(k, v) }
        val response = try {
            client.send(builder.build(), HttpResponse.BodyHandlers.ofString())
        } catch (ex: java.net.http.HttpTimeoutException) {
            throw LogoutDeliveryException("The app did not answer within 5 seconds")
        } catch (ex: Exception) {
            throw LogoutDeliveryException("The app could not be reached")
        }
        return response.statusCode() to (response.body() ?: "")
    }

    companion object {
        fun requirePublicHttps(url: String): URI {
            val uri = try {
                URI(url)
            } catch (ex: Exception) {
                throw LogoutDeliveryException("The logout URL is not a valid address")
            }
            if (uri.scheme != "https" || uri.host.isNullOrBlank() || uri.rawUserInfo != null) {
                throw LogoutDeliveryException("The logout URL must be a plain https:// address")
            }
            val addresses = try {
                InetAddress.getAllByName(uri.host)
            } catch (ex: Exception) {
                throw LogoutDeliveryException("The logout URL's host name could not be found")
            }
            if (addresses.any { !isPublic(it) }) throw LogoutDeliveryException("The logout URL points to a private network address")
            return uri
        }

        private fun isPublic(a: InetAddress): Boolean {
            if (a.isAnyLocalAddress || a.isLoopbackAddress || a.isLinkLocalAddress || a.isSiteLocalAddress || a.isMulticastAddress) return false
            val b = a.address
            // 100.64.0.0/10 (carrier-grade NAT) and IPv6 unique-local fc00::/7 are private too, but not covered by the checks above.
            if (b.size == 4 && (b[0].toInt() and 0xff) == 100 && (b[1].toInt() and 0xc0) == 64) return false
            if (b.size == 16 && (b[0].toInt() and 0xfe) == 0xfc) return false
            return true
        }
    }
}

/**
 * docs/specs/sign-out-everywhere-SPEC.md. For every app the user signed in to (AppSignInTracker): an OIDC app gets a back-channel
 * `logout_token`, a SAML app a signed SOAP LogoutRequest, an app with no logout address is reported as not supported. Sent in parallel, one
 * result each, never throws for a single app.
 */
@Service
class LogoutService(
    private val tracker: AppSignInTracker,
    private val tenantClient: TenantClient,
    private val tokenService: TokenService,
    private val samlSigningKeyProvider: SamlSigningKeyProvider,
    private val sender: LogoutHttpSender,
    private val auditPublisher: AuditPublisher,
    private val properties: OidcProperties,
) {
    private val log = LoggerFactory.getLogger(javaClass)

    fun logoutUser(request: LogoutUserRequest): LogoutUserResponse {
        val signIns = tracker.list(request.userId).filter { it.tenantId == request.tenantId }
        val futures = signIns.map { signIn -> CompletableFuture.supplyAsync { logoutOne(request, signIn) } }
        val results = futures.map {
            try {
                it.get(20, TimeUnit.SECONDS)
            } catch (ex: Exception) {
                AppLogoutResult("APP", null, "An app", outcome = "FAILED", detail = "No answer in time")
            }
        }
        tracker.clear(request.userId)
        return LogoutUserResponse(results.sortedBy { it.name.lowercase() })
    }

    private fun logoutOne(request: LogoutUserRequest, signIn: AppSignIn): AppLogoutResult {
        val result = try {
            when (signIn.kind) {
                "OIDC" -> logoutOidc(request, signIn)
                "SAML" -> logoutSaml(request, signIn)
                else -> AppLogoutResult(signIn.kind, signIn.appId, "Unknown app", outcome = "NOT_SUPPORTED")
            }
        } catch (ex: Exception) {
            log.warn("Logout for app {} failed: {}", signIn.appId, ex.message)
            AppLogoutResult(signIn.kind, signIn.appId, "App", signIn.entityId, "FAILED", "Unexpected error")
        }
        if (result.outcome != "NOT_SUPPORTED") {
            auditPublisher.publish(
                AuditEvent(
                    correlationId = CorrelationId.get(),
                    tenantId = request.tenantId,
                    actorType = ActorType.SYSTEM,
                    actorId = "iam-oidcprovider-svc",
                    action = "app.logout_sent",
                    result = if (result.outcome == "SIGNED_OUT") AuditResult.SUCCESS else AuditResult.FAILURE,
                    reason = "targetUser=${request.userId}; app=${result.name} (${result.kind} ${result.appId}); ${result.detail ?: result.outcome}".take(480),
                ),
            )
        }
        return result
    }

    private fun logoutOidc(request: LogoutUserRequest, signIn: AppSignIn): AppLogoutResult {
        val client = tenantClient.findClient(signIn.appId)
        if (client == null || client.tenantId != request.tenantId) {
            return AppLogoutResult("OIDC", signIn.appId, "Removed app", outcome = "NOT_SUPPORTED", detail = "The app no longer exists")
        }
        val url = client.logoutUrl
            ?: return AppLogoutResult("OIDC", client.clientId, client.name, outcome = "NOT_SUPPORTED", detail = "No logout URL set for this app")
        val token = tokenService.issueLogoutToken(properties.issuer, client.clientId, request.userId, request.tenantId)
        return try {
            val (status, _) = sender.post(url, "application/x-www-form-urlencoded", "logout_token=${URLEncoder.encode(token, "UTF-8")}")
            if (status == 200 || status == 204) {
                AppLogoutResult("OIDC", client.clientId, client.name, outcome = "SIGNED_OUT")
            } else {
                AppLogoutResult("OIDC", client.clientId, client.name, outcome = "FAILED", detail = "The app answered $status")
            }
        } catch (ex: LogoutDeliveryException) {
            AppLogoutResult("OIDC", client.clientId, client.name, outcome = "FAILED", detail = ex.message)
        }
    }

    private fun logoutSaml(request: LogoutUserRequest, signIn: AppSignIn): AppLogoutResult {
        val sp = signIn.entityId?.let { tenantClient.findSamlSpByEntityId(it) }
        if (sp == null || sp.tenantId != request.tenantId) {
            return AppLogoutResult("SAML", signIn.appId, "Removed app", signIn.entityId, "NOT_SUPPORTED", "The app no longer exists")
        }
        val url = sp.logoutUrl
            ?: return AppLogoutResult("SAML", sp.id, sp.name, sp.spEntityId, "NOT_SUPPORTED", "No logout URL set for this app")
        val signing = samlSigningKeyProvider.get()
        val soap = SamlResponseBuilder.buildSignedLogoutRequestSoap(
            SamlLogoutRequest(
                idpEntityId = "${properties.issuer}/saml/metadata",
                destination = url,
                nameId = signIn.nameId ?: request.email,
                sessionIndex = signIn.sessionIndex,
            ),
            signing.privateKey,
            signing.certificate,
        )
        return try {
            val (status, body) = sender.post(
                url, "text/xml; charset=utf-8", soap,
                mapOf("SOAPAction" to "http://www.oasis-open.org/committees/security"),
            )
            if (status in 200..299 && SAML_SUCCESS in body) {
                AppLogoutResult("SAML", sp.id, sp.name, sp.spEntityId, "SIGNED_OUT")
            } else {
                AppLogoutResult("SAML", sp.id, sp.name, sp.spEntityId, "FAILED", "The app did not confirm the logout (status $status)")
            }
        } catch (ex: LogoutDeliveryException) {
            AppLogoutResult("SAML", sp.id, sp.name, sp.spEntityId, "FAILED", ex.message)
        }
    }

    companion object {
        private const val SAML_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
    }
}
