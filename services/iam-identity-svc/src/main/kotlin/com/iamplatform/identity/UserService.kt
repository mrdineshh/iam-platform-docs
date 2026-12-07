package com.iamplatform.identity

import com.iamplatform.servicekit.audit.ActorType
import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import com.iamplatform.servicekit.audit.AuditResult
import com.iamplatform.servicekit.correlation.CorrelationId
import org.springframework.stereotype.Service
import java.time.Clock
import java.time.Duration
import java.util.UUID

@Service
class UserService(
    private val repository: UserRepository,
    private val tenantClient: TenantClient,
    private val auditPublisher: AuditPublisher,
    private val passwordService: PasswordService,
    private val policyClient: PolicyClient,
    private val clock: Clock = Clock.systemUTC(),
) {

    fun createUser(request: CreateUserRequest): UserEntity {
        if (!tenantClient.exists(request.tenantId)) {
            throw TenantNotFoundException(request.tenantId)
        }
        if (repository.existsByTenantIdAndEmail(request.tenantId, request.email)) {
            throw EmailAlreadyExistsException(request.email)
        }
        request.password?.let { enforcePasswordRules(request.tenantId, it) }

        val first = request.firstName?.trim()?.takeIf { it.isNotEmpty() }
        val last = request.lastName?.trim().orEmpty()
        val user = repository.save(
            UserEntity(
                id = UUID.randomUUID(),
                tenantId = request.tenantId,
                email = request.email,
                displayName = if (first != null) fullName(first, last) else request.displayName,
                firstName = first ?: request.displayName.trim().substringBeforeLast(' ', request.displayName.trim()),
                lastName = if (first != null) last else request.displayName.trim().let { if (it.contains(' ')) it.substringAfterLast(' ') else "" },
                passwordHash = request.password?.let { passwordService.hash(it) },
                role = request.role ?: UserRole.USER,
                mustChangePassword = request.password != null && request.mustChangePassword,
                passwordChangedAt = if (request.password != null) clock.instant() else null,
            ),
        )

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = user.tenantId,
                actorType = ActorType.SYSTEM,
                actorId = "iam-identity-svc",
                action = "identity.created",
                result = AuditResult.SUCCESS,
            ),
        )

        return user
    }

    fun getUser(id: UUID): UserEntity =
        repository.findById(id).orElseThrow { UserNotFoundException(id) }

    // Added for the admin-console "Switch to user" picker. No audit event --
    // listing is not itself a security-relevant action; the actual
    // impersonation (iam-tenant-svc's /api/v1/admin/impersonate) is what
    // gets audited.
    fun listUsers(tenantId: UUID): List<UserEntity> = repository.findByTenantId(tenantId)

    /** The person's first and last name, from their profile page. displayName follows ("First Last"). Email is never changed here. */
    fun updateName(id: UUID, request: UpdateNameRequest): UserEntity {
        val user = getUser(id)
        val before = user.displayName
        user.firstName = request.firstName.trim()
        user.lastName = request.lastName.trim()
        user.displayName = fullName(user.firstName!!, user.lastName!!)
        repository.save(user)

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = user.tenantId,
                actorType = ActorType.SYSTEM,
                actorId = "iam-identity-svc",
                action = "identity.name_changed",
                result = AuditResult.SUCCESS,
                reason = "user=${user.id}; '$before' -> '${user.displayName}'".take(480),
            ),
        )
        return user
    }

    private fun fullName(first: String, last: String): String = listOf(first.trim(), last.trim()).filter { it.isNotEmpty() }.joinToString(" ")

    fun updateStatus(id: UUID, request: UpdateStatusRequest): UserEntity {
        val user = getUser(id)
        val previousStatus = user.status
        user.status = request.status
        repository.save(user)

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = user.tenantId,
                actorType = ActorType.SYSTEM,
                actorId = "iam-identity-svc",
                action = "identity.status_changed",
                result = AuditResult.SUCCESS,
                reason = "$previousStatus -> ${request.status}",
            ),
        )

        return user
    }

    fun updateRole(id: UUID, request: UpdateRoleRequest): UserEntity {
        val user = getUser(id)
        val previousRole = user.role
        user.role = request.role
        repository.save(user)

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = user.tenantId,
                actorType = ActorType.SYSTEM,
                actorId = "iam-identity-svc",
                action = "identity.role_changed",
                result = AuditResult.SUCCESS,
                reason = "$previousRole -> ${request.role}",
            ),
        )

        return user
    }

    fun assignGroup(id: UUID, request: AssignGroupRequest): UserEntity {
        val user = getUser(id)
        val previousGroup = user.groupId
        user.groupId = request.groupId
        repository.save(user)

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = user.tenantId,
                actorType = ActorType.SYSTEM,
                actorId = "iam-identity-svc",
                action = "identity.group_changed",
                result = AuditResult.SUCCESS,
                reason = "$previousGroup -> ${request.groupId}",
            ),
        )

        return user
    }

    // Hard delete, not a status flag -- "deleted from everywhere" means
    // gone, not just disabled (SUSPENDED already covers "disabled but
    // recoverable"). Existing audit_events referencing this user's id as
    // actorId are untouched -- that history stays readable by id even
    // after the row backing it is gone, same as any other foreign
    // reference in this system (cross-service, logical only, no DB-level
    // FK). Returns the entity as it was immediately before deletion so
    // the caller (iam-tenant-svc, which also needs the email to delete
    // the matching Google Workspace account) doesn't need a second call.
    fun deleteUser(id: UUID): UserEntity {
        val user = getUser(id)
        repository.delete(user)

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = user.tenantId,
                actorType = ActorType.SYSTEM,
                actorId = "iam-identity-svc",
                action = "identity.deleted",
                result = AuditResult.SUCCESS,
                reason = "email=${user.email}",
            ),
        )

        return user
    }

    fun setPassword(id: UUID, request: SetPasswordRequest) {
        val user = getUser(id)
        enforcePasswordRules(user.tenantId, request.password)
        user.passwordHash = passwordService.hash(request.password)
        user.mustChangePassword = request.mustChangePassword
        user.passwordChangedAt = clock.instant()
        repository.save(user)

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = user.tenantId,
                actorType = ActorType.SYSTEM,
                actorId = "iam-identity-svc",
                action = "identity.password_set",
                result = AuditResult.SUCCESS,
            ),
        )
    }

    /**
     * The person changes their own (temporary) password. The caller, iam-auth-svc, has already verified the current one through the normal
     * sign-in check, which counts wrong guesses towards the lockout; it is checked here again so this endpoint is safe on its own. Refused
     * when the new password breaks the tenant's rules (WeakPasswordException) or is the same as the current one. Clears the "must change" mark.
     */
    fun changePassword(id: UUID, request: ChangePasswordRequest) {
        val user = getUser(id)
        val hash = user.passwordHash
        if (hash == null || !passwordService.matches(request.currentPassword, hash)) {
            throw PasswordChangeRefusedException("The current password is not correct.", "CURRENT_PASSWORD_INCORRECT")
        }
        if (request.newPassword == request.currentPassword) {
            throw PasswordChangeRefusedException("Choose a password that is different from your current one.", "SAME_PASSWORD")
        }
        enforcePasswordRules(user.tenantId, request.newPassword)
        user.passwordHash = passwordService.hash(request.newPassword)
        user.mustChangePassword = false
        user.passwordChangedAt = clock.instant()
        repository.save(user)

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = user.tenantId,
                actorType = ActorType.USER,
                actorId = user.id.toString(),
                action = "identity.password_changed",
                result = AuditResult.SUCCESS,
                reason = "user replaced their password (temporary or expired)",
            ),
        )
    }

    /**
     * The user with this email in this tenant, or null. Matches exactly as verifyPassword does. Used by iam-auth-svc's early
     * location check (before a password exists); returns nothing secret -- no hash, status, role or lock state.
     */
    fun lookup(tenantId: UUID, email: String): UserLookupResponse? =
        repository.findByTenantIdAndEmail(tenantId, email)?.let { UserLookupResponse(it.id, it.groupId) }

    // No audit event published here -- this is an internal credential check,
    // not itself the security decision. iam-auth-svc (Service 7), the actual
    // login orchestrator, publishes the login outcome. Same reasoning as
    // iam-policy-svc's evaluate endpoint (docs/DECISIONS.md, Service 5 entry).
    fun verifyPassword(request: VerifyPasswordRequest): VerifyPasswordResponse {
        val user = repository.findByTenantIdAndEmail(request.tenantId, request.email)
            ?: return VerifyPasswordResponse(valid = false)
        val hash = user.passwordHash ?: return VerifyPasswordResponse(valid = false)
        val now = clock.instant()
        // Administrators are never locked out by failed attempts (owner's decision 2026-11-30): a locked admin could leave an
        // organization with nobody able to unlock anyone. A lock recorded on an admin before this rule is ignored too.
        val lockedNow = user.role != UserRole.ADMIN && user.isLockedAt(now)

        if (!passwordService.matches(request.password, hash)) {
            // Deliberately the same shape as "user not found" above -- never
            // give a caller a way to distinguish a bad email from a bad
            // password (user enumeration). A locked account also answers this
            // way to a wrong guess: lock state is revealed only to someone who
            // already knows the password (below). Guesses against a locked
            // account are not counted, so a lock can't be extended by an attacker.
            // Owner's decision 2026-12-01: a locked account is reported as locked even to a wrong password, so the person is told
            // to ask an administrator instead of seeing "incorrect password" forever. Trade-off accepted: someone guessing emails
            // can tell that a locked one exists. The attempt that causes the lock is reported as locked too.
            if (lockedNow) return lockedResponse(user, now)
            val lockedNowByThis = recordFailedAttempt(user, now)
            if (lockedNowByThis != null) return lockedResponse(lockedNowByThis, now)
            return VerifyPasswordResponse(valid = false)
        }

        if (lockedNow) return lockedResponse(user, now)

        // An expired temporary lock is a fresh start. Otherwise a correct password alone does NOT clear the count: a wrong
        // second-factor code also counts as a failed sign-in (recordFailedSignIn), so someone who knows the password cannot keep
        // guessing codes. The count is cleared when the whole sign-in succeeds (recordSignInSucceeded) or an admin unlocks.
        if (user.lockedUntil != null) {
            user.failedLoginAttempts = 0
            user.lockedUntil = null
            repository.save(user)
        }
        val (mustChange, expired) = passwordChangeNeeded(user, now)
        return VerifyPasswordResponse(
            valid = true, userId = user.id, status = user.status, role = user.role, groupId = user.groupId,
            mustChangePassword = mustChange, passwordExpired = expired,
        )
    }

    /**
     * After a correct password: must it be replaced before signing in? Returns (temporary password, expired password), at most one of them.
     *
     * A temporary password (an administrator set it) counts only while the tenant's switch is on, and FAILS CLOSED: if the settings cannot be read
     * a marked user is asked to change rather than let through on an unknown setting. Expiry (FR-3.3) is off unless the tenant set N days, and FAILS
     * OPEN: an unreadable setting never locks everyone out (a policy outage already stops the sign-in at the location step). A user with no recorded
     * password date gets it recorded now, so their N days start at their first correct sign-in after expiry was switched on.
     */
    private fun passwordChangeNeeded(user: UserEntity, now: java.time.Instant): Pair<Boolean, Boolean> {
        val settings = try {
            policyClient.securitySettings(user.tenantId)
        } catch (ex: Exception) {
            null
        }
        if (user.mustChangePassword && (settings?.forcePasswordChangeEnabled ?: true)) return true to false

        val days = settings?.passwordExpiryDays ?: 0
        if (days <= 0) return false to false
        val changedAt = user.passwordChangedAt
        if (changedAt == null) {
            user.passwordChangedAt = now
            repository.save(user)
            return false to false
        }
        return false to changedAt.plus(Duration.ofDays(days.toLong())).isBefore(now)
    }

    // FR-3.5. The counter is incremented atomically in the database; the lock
    // decision then reads the tenant's threshold. If iam-policy-svc cannot be
    // reached the failure is still counted and the lock simply engages on the
    // next failed attempt once settings are readable: an outage must neither
    // lock everyone out nor lose the count.
    private fun lockedResponse(user: UserEntity, now: java.time.Instant) = VerifyPasswordResponse(
        valid = false,
        locked = true,
        lockedUntil = user.lockedUntil?.takeIf { it.isAfter(now) },
        permanentlyLocked = user.permanentlyLocked,
    )

    /** Counts one failure. Returns the user when THIS failure locked the account, otherwise null. */
    private fun recordFailedAttempt(user: UserEntity, now: java.time.Instant): UserEntity? {
        if (user.role == UserRole.ADMIN) return null // administrators are never locked out (see verifyPassword)
        repository.incrementFailedAttempts(user.id)
        val settings = try {
            policyClient.securitySettings(user.tenantId)
        } catch (ex: Exception) {
            return null
        }
        if (settings.lockoutThreshold <= 0) return null

        val fresh = repository.findById(user.id).orElse(null) ?: return null
        if (fresh.isLockedAt(now) || fresh.failedLoginAttempts < settings.lockoutThreshold) return null

        val permanent = settings.lockoutPermanent
        fresh.failedLoginAttempts = 0
        if (permanent) {
            fresh.permanentlyLocked = true
        } else {
            fresh.lockedUntil = now.plus(Duration.ofMinutes(settings.lockoutDurationMinutes.toLong()))
        }
        repository.save(fresh)

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = fresh.tenantId,
                actorType = ActorType.SYSTEM,
                actorId = "iam-identity-svc",
                action = "identity.account_locked",
                result = AuditResult.SUCCESS,
                reason = "after ${settings.lockoutThreshold} failed sign-ins; " +
                    (if (permanent) "until an admin unlocks it" else "for ${settings.lockoutDurationMinutes} minutes") +
                    "; user=${fresh.id}",
            ),
        )
        return fresh
    }

    /**
     * A sign-in that got past the password failed at the second factor (a wrong code). Counted exactly like a wrong password, so
     * the tenant's lockout (for example 3 attempts, until an admin unlocks) covers both. Not counted while already locked.
     */
    fun recordFailedSignIn(id: UUID): UserEntity {
        val user = getUser(id)
        val now = clock.instant()
        if (!user.isLockedAt(now)) recordFailedAttempt(user, now)
        return getUser(id)
    }

    /** The whole sign-in succeeded (password and second factor): earlier failures no longer count. */
    fun recordSignInSucceeded(id: UUID): UserEntity {
        val user = getUser(id)
        if (user.failedLoginAttempts != 0) {
            user.failedLoginAttempts = 0
            repository.save(user)
        }
        return user
    }

    /** Clears the lock and the failed-attempt counter. The admin who asked is audited by iam-tenant-svc. */
    fun unlockUser(id: UUID): UserEntity {
        val user = getUser(id)
        user.failedLoginAttempts = 0
        user.lockedUntil = null
        user.permanentlyLocked = false
        repository.save(user)

        auditPublisher.publish(
            AuditEvent(
                correlationId = CorrelationId.get(),
                tenantId = user.tenantId,
                actorType = ActorType.SYSTEM,
                actorId = "iam-identity-svc",
                action = "identity.account_unlocked",
                result = AuditResult.SUCCESS,
                reason = "user=${user.id}",
            ),
        )
        return user
    }

    // Fails closed: if the tenant's rules can't be read, the password is not
    // accepted (the caller gets the standard 503), rather than silently
    // falling back to weaker rules than the tenant configured.
    private fun enforcePasswordRules(tenantId: UUID, password: String) {
        PasswordRules.enforce(password, policyClient.securitySettings(tenantId))
    }
}
