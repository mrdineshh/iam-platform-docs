package com.iamplatform.auth

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.NotNull
import jakarta.validation.constraints.Pattern
import java.time.Instant
import java.util.UUID

data class LoginRequest(
    @field:NotNull
    val tenantId: UUID,

    @field:NotBlank
    val email: String,

    @field:NotBlank
    val password: String,

    // Only a fallback for trusted internal callers (iam-login-portal derives it server-side). Requests
    // that arrive through the public reverse proxy carry X-Forwarded-For, which always wins -- see
    // ClientContext. Optional so clients no longer need to supply (or be trusted for) their own IP.
    val sourceIp: String = "",

    // Added for Service 9 (docs/DECISIONS.md, confirmed with product owner).
    // Present -> TOTP path; absent -> blocking push path. See
    // contracts/iam-auth-svc.yaml for why there's no separate MFA endpoint.
    @field:Pattern(regexp = "^\\d{6}$")
    val totpCode: String? = null,

    // The browser's User-Agent, forwarded by iam-login-portal (whose own request to this service
    // carries the portal's User-Agent, not the person's). Direct browser callers need not send it.
    val userAgent: String? = null,

    // Device-bound sign-in: proof that this sign-in comes from an enrolled laptop (the agent's signature over a
    // platform-issued challenge). Optional and never required: a sign-in without it, or with one that does not
    // verify, succeeds exactly as before and simply carries no device.
    @field:jakarta.validation.Valid
    val deviceProof: DeviceProof? = null,
)

data class DeviceProof(
    @field:NotNull val challengeId: UUID,
    @field:NotNull val deviceId: UUID,
    @field:NotBlank val signature: String,
    @field:NotBlank val origin: String,
)

data class LoginResponse(
    // Nullable -- absent exactly when enrollmentRequired is true (first
    // login, no active 2FA device yet: see AuthService.login). Exactly one
    // of {token set, enrollmentRequired=true} holds for any response.
    val token: String? = null,
    val sessionId: UUID? = null,
    val expiresAt: Instant? = null,
    // Added for Service 14 (iam-admin-console) -- see docs/DECISIONS.md.
    // UI-branching convenience only; every admin-gated backend endpoint
    // independently re-verifies role itself, never trusts this alone.
    val role: String? = null,

    // Self-service first-login 2FA enrollment (see iam-device-svc's
    // ensure-pending). When true, no session was issued -- the caller
    // (iam-login-portal) shows this QR, the user scans + enters the code,
    // and resubmits the exact same /login call with totpCode now filled in
    // to actually complete login and activate the device.
    val enrollmentRequired: Boolean = false,
    val totpSecret: String? = null,
    val provisioningUri: String? = null,
)

// Added for iam-login-portal's multi-step wizard -- see AuthService.precheck.
// Same shape as LoginRequest minus totpCode (a precheck call never carries one).
data class PrecheckRequest(
    @field:NotNull
    val tenantId: UUID,

    @field:NotBlank
    val email: String,

    @field:NotBlank
    val password: String,

    val sourceIp: String = "",

    val userAgent: String? = null,

    // Same optional proof as LoginRequest.deviceProof, so the platform's "authorised laptop to sign in" rule can be applied
    // at the password step, before a code is asked for. Only ever consulted; a bad or missing one is just "no device".
    val deviceProof: DeviceProof? = null,
)

/**
 * Asked by the sign-in page as soon as the email is entered, before any password: would the tenant's location and network rules
 * let this person in from here? Carries the email so the person's OU rules apply. See AuthService.ipPreview for what it reveals.
 */
data class IpPreviewRequest(
    @field:NotNull
    val tenantId: UUID,

    @field:NotBlank
    val email: String,

    val sourceIp: String = "",

    val userAgent: String? = null,
)

/** [errorCode] is an [AuthErrorCode] name (POLICY_DENIED, LOCATION_UNVERIFIED, POLICY_UNAVAILABLE) when [allowed] is false. */
/**
 * [policyScope] says which level of the merged policy decided (TENANT, OU or USER), so an administrator can tell why an address was
 * refused. Internal-only: the sign-in page does not pass it on to the person.
 */
data class IpPreviewResponse(val allowed: Boolean, val errorCode: String? = null, val reason: String? = null, val policyScope: String? = null)

data class PrecheckResponse(
    val mfaRequired: Boolean,
    val enrollmentRequired: Boolean,
    val totpSecret: String? = null,
    val provisioningUri: String? = null,
)

class InvalidCredentialsException : RuntimeException("Invalid credentials")

// Added for Service 13 (iam-login-portal) -- see docs/DECISIONS.md, Service 13
// pre-implementation entry, and contracts/iam-auth-svc.yaml. Lets a caller
// branch on the denial cause without parsing the free-text reason string.
enum class AuthErrorCode {
    ACCOUNT_SUSPENDED,
    ACCOUNT_LOCKED,
    LOCATION_UNVERIFIED,
    POLICY_UNAVAILABLE,
    POLICY_DENIED,
    NO_SECOND_FACTOR_ENROLLED,
    NO_PUSH_DEVICE_ENROLLED,
    SECOND_FACTOR_UNAVAILABLE,
    TOTP_INVALID,
    TOTP_LOCKED,
    PUSH_DENIED,
    PUSH_TIMEOUT,

    // Platform-level sign-in rule (docs/DECISIONS.md, 2026-11-19): the tenant requires an authorised laptop to sign in.
    DEVICE_REQUIRED,
    DEVICE_NOT_APPROVED,
    DEVICE_NON_COMPLIANT,
    DEVICE_CHECK_UNAVAILABLE,

    // The password is a temporary one an administrator set: the person must choose their own before signing in
    // (docs/specs/force-password-change-SPEC.md). No session is issued while this stands.
    PASSWORD_CHANGE_REQUIRED,
    PASSWORD_CHANGE_NOT_REQUIRED,
    // The password is older than the tenant's expiry setting (FR-3.3): replace it before signing in. Same step as a temporary password.
    PASSWORD_EXPIRED,
}

class LoginDeniedException(reason: String, val errorCode: AuthErrorCode) : RuntimeException(reason)

/** The new password was refused for a reason the person can fix (a rule it breaks, the same password, a wrong current one). [code] says which. */
class PasswordChangeRefusedException(message: String, val code: String) : RuntimeException(message)

/**
 * The person replaces the temporary password an administrator set. [password] is the temporary one. It is checked exactly like a sign-in
 * password (same lockout counting, same location rules) and no session is issued: the person signs in afterwards, second factor included.
 */
data class ChangePasswordRequest(
    @field:NotNull
    val tenantId: UUID,

    @field:NotBlank
    val email: String,

    @field:NotBlank
    val password: String,

    @field:NotBlank
    val newPassword: String,

    val sourceIp: String = "",

    val userAgent: String? = null,
)

class LogoutSessionNotFoundException : RuntimeException("Session not found, expired, or terminated")
