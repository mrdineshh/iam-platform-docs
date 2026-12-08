package com.iamplatform.identity

import jakarta.persistence.Column
import jakarta.persistence.Entity
import jakarta.persistence.EnumType
import jakarta.persistence.Enumerated
import jakarta.persistence.Id
import jakarta.persistence.Table
import java.time.Instant
import java.util.UUID

enum class UserStatus { ACTIVE, SUSPENDED }

/** STANDARD groups give app access; IP_ONLY groups decide sign-in networks only (docs/specs/multi-group-ip-SPEC.md). */
enum class GroupKind { STANDARD, IP_ONLY }

// Added for Service 14 (iam-admin-console) -- see docs/DECISIONS.md.
// BUILD_PLAN.md's "two fixed roles" deviation (D3), actually implemented
// for the first time here.
// SUPER_ADMIN: an admin with the extra super-only powers (docs/specs/super-admin-SPEC.md). Everywhere an admin is meant, a super admin is too.
enum class UserRole { ADMIN, USER, SUPER_ADMIN;

    val isAdmin: Boolean get() = this == ADMIN || this == SUPER_ADMIN
}

@Entity
@Table(name = "users")
class UserEntity(
    @Id
    @Column(name = "id")
    var id: UUID,

    @Column(name = "tenant_id", nullable = false)
    var tenantId: UUID,

    @Column(name = "email", nullable = false)
    var email: String,

    @Column(name = "display_name", nullable = false)
    var displayName: String,

    // Editable on the profile page; displayName is always "firstName lastName" once either is set through it.
    @Column(name = "first_name")
    var firstName: String? = null,

    @Column(name = "last_name")
    var lastName: String? = null,

    @Column(name = "password_hash")
    var passwordHash: String? = null,

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    var status: UserStatus = UserStatus.ACTIVE,

    @Enumerated(EnumType.STRING)
    @Column(name = "role", nullable = false, length = 16)
    var role: UserRole = UserRole.USER,

    // Added for group-based policy (2FA requirement, IP allowlisting) --
    // null means "no group", which the policy engine treats as "no OU-level
    // policy applies, fall through to tenant-level" (same as every other
    // OU-scoped attribute already does).
    @Column(name = "group_id")
    var groupId: UUID? = null,

    // Account lockout (FR-3.5). Reset on a successful sign-in or an admin unlock.
    @Column(name = "failed_login_attempts", nullable = false)
    var failedLoginAttempts: Int = 0,

    @Column(name = "locked_until")
    var lockedUntil: Instant? = null,

    @Column(name = "permanently_locked", nullable = false)
    var permanentlyLocked: Boolean = false,

    // An administrator set this password, so the person must choose their own at first sign-in. Enforced only while the tenant's switch is on.
    @Column(name = "must_change_password", nullable = false)
    var mustChangePassword: Boolean = false,

    // When the password was last set or changed (FR-3.3). Null = not recorded yet; the first correct sign-in after expiry is switched on records it.
    @Column(name = "password_changed_at")
    var passwordChangedAt: Instant? = null,

    @Column(name = "created_at", nullable = false)
    var createdAt: Instant = Instant.now(),
) {
    fun isLockedAt(now: Instant): Boolean = permanentlyLocked || (lockedUntil?.isAfter(now) == true)
}

@Entity
@Table(name = "groups")
class GroupEntity(
    @Id
    @Column(name = "id")
    var id: UUID,

    @Column(name = "tenant_id", nullable = false)
    var tenantId: UUID,

    @Column(name = "name", nullable = false)
    var name: String,

    @Column(name = "created_at", nullable = false)
    var createdAt: Instant = Instant.now(),

    @Enumerated(EnumType.STRING)
    @Column(name = "kind", nullable = false, length = 16)
    var kind: GroupKind = GroupKind.STANDARD,
)
