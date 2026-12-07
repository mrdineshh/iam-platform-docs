package com.iamplatform.identity

import jakarta.validation.constraints.Email
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.NotNull
import jakarta.validation.constraints.Size
import java.time.Instant
import java.util.UUID

data class CreateUserRequest(
    @field:NotNull
    val tenantId: UUID,

    @field:NotBlank
    @field:Email
    val email: String,

    @field:NotBlank
    @field:Size(max = 255)
    val displayName: String,

    // Optional -- JIT-provisioned users (Service 8, Google Workspace) have no
    // local password at all. Only set when a caller explicitly provides one.
    @field:Size(min = 8)
    val password: String? = null,

    // Added for Service 14 (iam-admin-console). Defaults to USER.
    val role: UserRole? = null,

    // True when an administrator sets the password: the person must choose their own at first sign-in (while the tenant switch is on).
    val mustChangePassword: Boolean = false,

    // Optional: when given, displayName is ignored and becomes "firstName lastName".
    @field:Size(max = 127)
    val firstName: String? = null,
    @field:Size(max = 127)
    val lastName: String? = null,
)

/** Changing a person's name from their profile page. */
data class UpdateNameRequest(
    @field:NotBlank
    @field:Size(max = 127)
    val firstName: String,

    @field:Size(max = 127)
    val lastName: String = "",
)

data class UpdateStatusRequest(
    @field:NotNull
    val status: UserStatus,
)

// Added for Service 14 (iam-admin-console) -- bootstraps the first admin
// user (see docs/specs/iam-admin-console-SPEC.md Section 6: deliberately
// unauthenticated in this pass, chicken-and-egg problem, flagged not hidden).
data class UpdateRoleRequest(
    @field:NotNull
    val role: UserRole,
)

data class AssignGroupRequest(
    val groupId: UUID? = null,
)

data class SetPasswordRequest(
    @field:NotBlank
    @field:Size(min = 8)
    val password: String,

    // True for an administrator-set password (a temporary one). Default false: a caller that does not know about it never marks anyone.
    val mustChangePassword: Boolean = false,
)

/** The person changing their own password. Both are checked here again; the caller (iam-auth-svc) has already verified the current one. */
data class ChangePasswordRequest(
    @field:NotBlank
    val currentPassword: String,

    @field:NotBlank
    @field:Size(min = 8)
    val newPassword: String,
)

data class VerifyPasswordRequest(
    @field:NotNull
    val tenantId: UUID,

    @field:NotBlank
    val email: String,

    @field:NotBlank
    val password: String,
)

/** Just enough to evaluate a person's sign-in policy before they have typed a password: who they are and which OU they are in. */
data class UserLookupResponse(val id: UUID, val groupId: UUID?, val ipGroupIds: List<UUID> = emptyList())

/** In the body, not the address: an email in a query string gets percent-encoded twice by the calling client and then never matches. */
data class UserLookupRequest(@field:NotNull val tenantId: UUID?, @field:NotBlank val email: String)

data class VerifyPasswordResponse(
    val valid: Boolean,
    val userId: UUID? = null,
    val status: UserStatus? = null,
    val role: UserRole? = null,
    // Added for group-based policy -- iam-auth-svc forwards this as the
    // evaluate call's ouId, so group-scoped 2FA/IP policy actually applies.
    val groupId: UUID? = null,

    // Set only when the CORRECT password was supplied for a locked account
    // (valid stays false): a wrong password gets the same generic answer as an
    // unknown user, so lock state never leaks to someone guessing passwords.
    val locked: Boolean = false,
    val lockedUntil: Instant? = null,
    val permanentlyLocked: Boolean = false,

    // The user's IP-only groups (multi-group IP). iam-auth-svc forwards them to the policy engine next to groupId.
    val ipGroupIds: List<UUID> = emptyList(),

    // The correct password was given but it is a temporary one: the user's mark is set AND the tenant's switch is on.
    val mustChangePassword: Boolean = false,

    // The correct password was given but it is older than the tenant's expiry setting (FR-3.3): it must be replaced before signing in.
    val passwordExpired: Boolean = false,
)

data class UserResponse(
    val id: UUID,
    val tenantId: UUID,
    val email: String,
    val displayName: String,
    val status: UserStatus,
    val role: UserRole,
    val groupId: UUID?,
    val createdAt: Instant,
    val locked: Boolean = false,
    val lockedUntil: Instant? = null,
    val permanentlyLocked: Boolean = false,
    val ipGroupIds: List<UUID> = emptyList(),
    val firstName: String? = null,
    val lastName: String? = null,
)

fun UserEntity.toResponse(): UserResponse =
    UserResponse(
        id = id,
        tenantId = tenantId,
        email = email,
        displayName = displayName,
        status = status,
        role = role,
        groupId = groupId,
        createdAt = createdAt,
        locked = isLockedAt(Instant.now()),
        lockedUntil = lockedUntil?.takeIf { it.isAfter(Instant.now()) },
        permanentlyLocked = permanentlyLocked,
        firstName = firstName,
        lastName = lastName,
    )

data class CreateGroupRequest(
    @field:NotNull
    val tenantId: UUID,

    @field:NotBlank
    @field:Size(max = 255)
    val name: String,
)

data class GroupResponse(
    val id: UUID,
    val tenantId: UUID,
    val name: String,
    val createdAt: Instant,
    val kind: GroupKind = GroupKind.STANDARD,
)

fun GroupEntity.toResponse(): GroupResponse = GroupResponse(id, tenantId, name, createdAt, kind)

data class SetIpGroupsRequest(@field:NotNull @field:Size(max = 50) val groupIds: List<UUID>?)

data class IpGroupsResponse(val groupIds: List<UUID>)

data class SetGroupKindRequest(@field:NotNull val kind: GroupKind?)

data class BulkMembersRequest(@field:NotNull @field:Size(max = 500) val emails: List<String>?)

data class RejectedMember(val email: String, val why: String)

/** Every address lands in exactly one list; one bad line never fails the whole call. */
data class BulkMembersResult(
    val added: List<String>,
    val alreadyMember: List<String>,
    val notFound: List<String>,
    val rejected: List<RejectedMember>,
)
