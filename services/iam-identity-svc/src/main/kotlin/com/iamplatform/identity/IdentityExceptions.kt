package com.iamplatform.identity

import java.util.UUID

class UserNotFoundException(id: UUID) : RuntimeException("No user with id $id")

class EmailAlreadyExistsException(email: String) :
    RuntimeException("Email '$email' is already in use within this tenant")

class TenantNotFoundException(tenantId: UUID) : RuntimeException("No tenant with id $tenantId")

class InvalidIpGroupRequestException(message: String) : RuntimeException(message)

class GroupKindConflictException(message: String) : RuntimeException(message)

/** The person's own password change was refused for a reason they can fix; [code] tells the screen which. */
class PasswordChangeRefusedException(message: String, val code: String) : RuntimeException(message)
