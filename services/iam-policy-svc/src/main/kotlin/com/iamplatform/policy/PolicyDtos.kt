package com.iamplatform.policy

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.NotNull
import jakarta.validation.constraints.Size
import java.time.Instant
import java.util.UUID

data class PutPolicyRequest(
    @field:NotNull
    val tenantId: UUID,

    @field:NotNull
    val scope: PolicyScope,

    val scopeId: UUID? = null,

    val allowedCountries: List<String>? = null,
    val allowedCountriesHardCap: Boolean = false,
    val blockedCountries: List<String>? = null,
    val blockedCountriesHardCap: Boolean = false,

    val allowedCidrs: List<String>? = null,
    val allowedCidrsHardCap: Boolean = false,
    val blockedCidrs: List<String>? = null,
    val blockedCidrsHardCap: Boolean = false,

    val mfaRequired: Boolean? = null,
    val mfaRequiredHardCap: Boolean = false,

    val totpReenrollEveryLogin: Boolean? = null,
    val totpReenrollEveryLoginHardCap: Boolean = false,

    // TENANT scope only (FR-3.1 / FR-3.5). Null = platform default.
    val passwordMinLength: Int? = null,
    val passwordRequireUppercase: Boolean? = null,
    val passwordRequireLowercase: Boolean? = null,
    val passwordRequireDigit: Boolean? = null,
    val passwordRequireSymbol: Boolean? = null,
    val lockoutThreshold: Int? = null,
    val lockoutDurationMinutes: Int? = null,
    val lockoutPermanent: Boolean? = null,

    // TENANT scope only. Null = leave the stored value unchanged (an older console that does not send it must not switch it off).
    val multiGroupIpEnabled: Boolean? = null,
    // Required (non-blank) when the request CHANGES multiGroupIpEnabled; kept in the audit log (spec 13.2).
    @field:Size(max = 500)
    val multiGroupIpReason: String? = null,

    // TENANT scope only. Null = leave the stored value unchanged. A reason is required when the request CHANGES it.
    val forcePasswordChangeEnabled: Boolean? = null,
    @field:Size(max = 500)
    val forcePasswordChangeReason: String? = null,

    // USER scope only: extra IP locations for this person, ADDED to the OU's/organization's allowed list. Null = leave unchanged (a caller
    // that does not know about it never wipes it); an empty list clears it.
    @field:Size(max = 100)
    val extraAllowedCidrs: List<String>? = null,

    // TENANT scope only (FR-3.3). Null = leave the stored value unchanged; 0 = off; otherwise 1..3650 days. A reason is required when the value CHANGES.
    val passwordExpiryDays: Int? = null,
    @field:Size(max = 500)
    val passwordExpiryReason: String? = null,
)

data class PolicyResponse(
    val id: UUID,
    val tenantId: UUID,
    val scope: PolicyScope,
    val scopeId: UUID,
    val allowedCountries: List<String>?,
    val allowedCountriesHardCap: Boolean,
    val blockedCountries: List<String>?,
    val blockedCountriesHardCap: Boolean,
    val allowedCidrs: List<String>?,
    val allowedCidrsHardCap: Boolean,
    val blockedCidrs: List<String>?,
    val blockedCidrsHardCap: Boolean,
    val mfaRequired: Boolean?,
    val mfaRequiredHardCap: Boolean,
    val totpReenrollEveryLogin: Boolean?,
    val totpReenrollEveryLoginHardCap: Boolean,
    val passwordMinLength: Int?,
    val passwordRequireUppercase: Boolean?,
    val passwordRequireLowercase: Boolean?,
    val passwordRequireDigit: Boolean?,
    val passwordRequireSymbol: Boolean?,
    val lockoutThreshold: Int?,
    val lockoutDurationMinutes: Int?,
    val lockoutPermanent: Boolean?,
    val multiGroupIpEnabled: Boolean,
    val forcePasswordChangeEnabled: Boolean,
    val passwordExpiryDays: Int?,
    val extraAllowedCidrs: List<String>?,
    val updatedAt: Instant,
)

fun PolicyEntity.toResponse(): PolicyResponse =
    PolicyResponse(
        id = id,
        tenantId = tenantId,
        scope = scope,
        scopeId = scopeId,
        allowedCountries = allowedCountriesList,
        allowedCountriesHardCap = allowedCountriesHardCap,
        blockedCountries = blockedCountriesList,
        blockedCountriesHardCap = blockedCountriesHardCap,
        allowedCidrs = allowedCidrsList,
        allowedCidrsHardCap = allowedCidrsHardCap,
        blockedCidrs = blockedCidrsList,
        blockedCidrsHardCap = blockedCidrsHardCap,
        mfaRequired = mfaRequired,
        mfaRequiredHardCap = mfaRequiredHardCap,
        totpReenrollEveryLogin = totpReenrollEveryLogin,
        totpReenrollEveryLoginHardCap = totpReenrollEveryLoginHardCap,
        passwordMinLength = passwordMinLength,
        passwordRequireUppercase = passwordRequireUppercase,
        passwordRequireLowercase = passwordRequireLowercase,
        passwordRequireDigit = passwordRequireDigit,
        passwordRequireSymbol = passwordRequireSymbol,
        lockoutThreshold = lockoutThreshold,
        lockoutDurationMinutes = lockoutDurationMinutes,
        lockoutPermanent = lockoutPermanent,
        multiGroupIpEnabled = multiGroupIpEnabled,
        forcePasswordChangeEnabled = forcePasswordChangeEnabled,
        passwordExpiryDays = passwordExpiryDays,
        extraAllowedCidrs = extraAllowedCidrsList,
        updatedAt = updatedAt,
    )

data class EvaluateRequest(
    @field:NotNull
    val tenantId: UUID,

    val ouId: UUID? = null,
    val userId: UUID? = null,

    // The user's extra IP-only groups. Used only when the tenant has switched multi-group IP on; ignored otherwise.
    @field:Size(max = 50)
    val extraOuIds: List<UUID> = emptyList(),

    // True when the caller is the continuous enforcement point. Such a call applies group rules only if the tenant switched
    // multi-group IP on; with it off the call behaves exactly as it always did (tenant and user policy only).
    val continuousCheck: Boolean = false,

    @field:NotBlank
    val country: String,

    // Added for per-user/group IP allowlisting. Optional -- callers that
    // don't pass it simply can't be matched against an allowedCidrs list
    // (which then fails closed, see PolicyEvaluator).
    val sourceIp: String? = null,
)

data class EvaluateResponse(
    val allowed: Boolean,
    val reason: String?,
    val policyScopeApplied: PolicyScope?,
    val mfaRequired: Boolean,
    val totpReenrollEveryLogin: Boolean,
)

/**
 * The effective sign-in security settings for a tenant, defaults filled in --
 * what iam-identity-svc enforces on password changes and failed logins.
 * lockoutThreshold = 0 means lockout is off.
 */
data class SecuritySettingsResponse(
    val passwordMinLength: Int,
    val passwordRequireUppercase: Boolean,
    val passwordRequireLowercase: Boolean,
    val passwordRequireDigit: Boolean,
    val passwordRequireSymbol: Boolean,
    val lockoutThreshold: Int,
    val lockoutDurationMinutes: Int,
    val lockoutPermanent: Boolean,
    // Multi-group IP switch. The identity service reads it so a user's IP-only groups count (for sign-in and for app access) only when it is on.
    val multiGroupIpEnabled: Boolean = false,
    // Force-password-change switch. The identity service reads it so a user's "must change password" mark is enforced only when it is on.
    val forcePasswordChangeEnabled: Boolean = false,
    // After how many days a password must be replaced (FR-3.3); 0 = off. The identity service reads it to decide whether a password has expired.
    val passwordExpiryDays: Int = 0,
) {
    companion object {
        const val DEFAULT_MIN_LENGTH = 8
        const val DEFAULT_LOCKOUT_MINUTES = 15
    }
}

class InvalidPolicyRequestException(message: String) : RuntimeException(message)

// Added for Service 14 (iam-admin-console).
class PolicyNotFoundException(tenantId: UUID, scope: PolicyScope, scopeId: UUID) :
    RuntimeException("No policy stored for tenant $tenantId at scope=$scope scopeId=$scopeId")
