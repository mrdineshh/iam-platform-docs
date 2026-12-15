package com.iamplatform.oidc

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.springframework.stereotype.Component
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.UUID

class InvalidTokenException(message: String) : RuntimeException(message)

const val BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"

@Component
class TokenService(
    private val signingKeyProvider: OidcSigningKeyProvider,
) {

    fun issueIdToken(issuer: String, clientId: UUID, subject: UUID, tenantId: UUID, email: String, ttl: Duration): String {
        val claims = JWTClaimsSet.Builder()
            .issuer(issuer)
            .subject(subject.toString())
            .audience(clientId.toString())
            .claim("tenant_id", tenantId.toString())
            .claim("email", email)
            .issueTime(Date.from(Instant.now()))
            .expirationTime(Date.from(Instant.now().plus(ttl)))
            .build()
        return sign(claims)
    }

    fun issueAccessToken(issuer: String, subject: UUID, tenantId: UUID, email: String, scope: String, ttl: Duration): String {
        val claims = JWTClaimsSet.Builder()
            .issuer(issuer)
            .subject(subject.toString())
            .claim("tenant_id", tenantId.toString())
            .claim("email", email)
            .claim("scope", scope)
            .issueTime(Date.from(Instant.now()))
            .expirationTime(Date.from(Instant.now().plus(ttl)))
            .build()
        return sign(claims)
    }

    /**
     * OpenID Connect Back-Channel Logout 1.0, section 2.4: a signed JWT naming the user (`sub`) for one client (`aud`), with the back-channel
     * logout event and a unique `jti`; it must never carry a `nonce`. Short-lived: the app is expected to act on it at once.
     */
    fun issueLogoutToken(issuer: String, clientId: UUID, subject: UUID, tenantId: UUID): String {
        val now = Instant.now()
        val claims = JWTClaimsSet.Builder()
            .issuer(issuer)
            .subject(subject.toString())
            .audience(clientId.toString())
            .claim("tenant_id", tenantId.toString())
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(120)))
            .jwtID(UUID.randomUUID().toString())
            .claim("events", mapOf(BACKCHANNEL_LOGOUT_EVENT to emptyMap<String, Any>()))
            .build()
        val rsaKey = signingKeyProvider.get()
        val header = JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey.keyID).type(com.nimbusds.jose.JOSEObjectType("logout+jwt")).build()
        val signedJwt = SignedJWT(header, claims)
        try {
            signedJwt.sign(RSASSASigner(rsaKey))
        } catch (ex: JOSEException) {
            throw IllegalStateException("failed to sign logout token", ex)
        }
        return signedJwt.serialize()
    }

    /** Throws InvalidTokenException for a bad signature, malformed token, or expiry -- never returns a partial result. */
    fun verifyAndParse(token: String): JWTClaimsSet {
        val signedJwt = try {
            SignedJWT.parse(token)
        } catch (ex: Exception) {
            throw InvalidTokenException("malformed token")
        }

        val verifier = RSASSAVerifier(signingKeyProvider.get().toRSAPublicKey())
        if (!signedJwt.verify(verifier)) {
            throw InvalidTokenException("signature verification failed")
        }

        val claims = signedJwt.jwtClaimsSet
        val expiry = claims.expirationTime ?: throw InvalidTokenException("no expiry claim")
        if (expiry.before(Date.from(Instant.now()))) {
            throw InvalidTokenException("token expired")
        }
        return claims
    }

    fun publicJwkSet(): JWKSet = JWKSet(signingKeyProvider.get().toPublicJWK())

    private fun sign(claims: JWTClaimsSet): String {
        val rsaKey = signingKeyProvider.get()
        val header = JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey.keyID).build()
        val signedJwt = SignedJWT(header, claims)
        try {
            signedJwt.sign(RSASSASigner(rsaKey))
        } catch (ex: JOSEException) {
            throw IllegalStateException("failed to sign token", ex)
        }
        return signedJwt.serialize()
    }
}
