package com.iamplatform.tenant

import java.net.URI

class InvalidLaunchUrlException(message: String) : RuntimeException(message)

/**
 * The address a launchpad tile opens (docs/specs/launch-url-SPEC.md). An administrator may put the literal text `{email}` in it: the launchpad
 * replaces it with the signed-in person's own email when the tile is opened, so an app that needs to know who is signing in (Google Workspace
 * picks the sign-in system from the email) is told up front. No other placeholder exists.
 */
object LaunchUrls {
    const val EMAIL_PLACEHOLDER = "{email}"
    private const val MAX_LENGTH = 1024

    /** The cleaned address, or null when the administrator cleared it. Refuses anything that is not a plain https address. */
    fun normalize(raw: String?): String? {
        val url = raw?.trim().orEmpty()
        if (url.isEmpty()) return null
        if (url.length > MAX_LENGTH) throw InvalidLaunchUrlException("The launch URL must be at most $MAX_LENGTH characters.")
        if (url.any { it.isWhitespace() || it.isISOControl() }) throw InvalidLaunchUrlException("The launch URL must not contain spaces or control characters.")
        if (!url.startsWith("https://")) throw InvalidLaunchUrlException("The launch URL must start with https://")

        // The only thing allowed between braces is {email}; test the rest as a real address with a sample email in its place.
        val withSample = url.replace(EMAIL_PLACEHOLDER, "user%40example.com")
        if (withSample.contains('{') || withSample.contains('}')) {
            throw InvalidLaunchUrlException("The launch URL may only contain the placeholder {email}.")
        }
        val uri = try {
            URI(withSample)
        } catch (ex: Exception) {
            throw InvalidLaunchUrlException("The launch URL is not a valid web address.")
        }
        if (uri.host.isNullOrBlank()) throw InvalidLaunchUrlException("The launch URL needs a host name (for example https://mail.google.com/...).")
        // "https://trusted.com@evil.com" shows one host and goes to another: never accept credentials in the address.
        if (uri.rawUserInfo != null) throw InvalidLaunchUrlException("The launch URL must not contain a user name or password.")
        return url
    }
}

/**
 * Where an app accepts a server-to-server logout (docs/specs/sign-out-everywhere-SPEC.md): an OIDC back-channel logout URI or a SAML single
 * logout URL. Same rules as a launch URL except that no placeholder is allowed. Whether the host is public is checked again by
 * iam-oidcprovider-svc at the moment it sends a logout.
 */
object LogoutUrls {
    private const val MAX_LENGTH = 1024

    fun normalize(raw: String?): String? {
        val url = raw?.trim().orEmpty()
        if (url.isEmpty()) return null
        if (url.length > MAX_LENGTH) throw InvalidLaunchUrlException("The logout URL must be at most $MAX_LENGTH characters.")
        if (url.any { it.isWhitespace() || it.isISOControl() }) throw InvalidLaunchUrlException("The logout URL must not contain spaces or control characters.")
        if (!url.startsWith("https://")) throw InvalidLaunchUrlException("The logout URL must start with https://")
        if (url.contains('{') || url.contains('}')) throw InvalidLaunchUrlException("The logout URL may not contain placeholders.")
        val uri = try {
            URI(url)
        } catch (ex: Exception) {
            throw InvalidLaunchUrlException("The logout URL is not a valid web address.")
        }
        if (uri.host.isNullOrBlank()) throw InvalidLaunchUrlException("The logout URL needs a host name.")
        if (uri.rawUserInfo != null) throw InvalidLaunchUrlException("The logout URL must not contain a user name or password.")
        return url
    }
}

data class SetLogoutUrlRequest(
    // Null or blank clears it (the app is then reported as "not supported" when signing a user out everywhere).
    val logoutUrl: String? = null,

    @field:jakarta.validation.constraints.NotBlank
    @field:jakarta.validation.constraints.Size(max = 500)
    val reason: String,
)

data class SetLaunchUrlRequest(
    // Null or blank clears it (the app then has no tile).
    val launchUrl: String? = null,

    @field:jakarta.validation.constraints.NotBlank
    @field:jakarta.validation.constraints.Size(max = 500)
    val reason: String,
)
