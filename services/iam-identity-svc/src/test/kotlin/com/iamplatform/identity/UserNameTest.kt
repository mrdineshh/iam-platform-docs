package com.iamplatform.identity

import com.iamplatform.servicekit.audit.AuditEvent
import com.iamplatform.servicekit.audit.AuditPublisher
import org.junit.jupiter.api.Test
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.mock
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import java.util.Optional
import java.util.UUID
import kotlin.test.assertEquals

/** docs/specs/user-profile-and-access-SPEC.md: first and last name. */
class UserNameTest {

    private val repository = mock<UserRepository>()
    private val tenantClient = mock<TenantClient>()
    private val audit = mock<AuditPublisher>()
    private val policyClient = mock<PolicyClient>()
    private val service = UserService(repository, tenantClient, audit, mock<PasswordService>(), policyClient)
    private val tenantId = UUID.randomUUID()

    init {
        whenever(repository.save(any())).thenAnswer { it.arguments[0] }
        whenever(tenantClient.exists(tenantId)).thenReturn(true)
        whenever(repository.existsByTenantIdAndEmail(any(), any())).thenReturn(false)
    }

    @Test
    fun `changing the name sets first, last and the display name, and is audited`() {
        val u = UserEntity(id = UUID.randomUUID(), tenantId = tenantId, email = "a@grt.com", displayName = "Insurance Helpdesk")
        whenever(repository.findById(u.id)).thenReturn(Optional.of(u))

        service.updateName(u.id, UpdateNameRequest("  Bala ", " Subramanian "))

        assertEquals("Bala", u.firstName)
        assertEquals("Subramanian", u.lastName)
        assertEquals("Bala Subramanian", u.displayName)
        assertEquals("a@grt.com", u.email)
        val captor = argumentCaptor<AuditEvent>()
        verify(audit).publish(captor.capture())
        assertEquals("identity.name_changed", captor.firstValue.action)
    }

    @Test
    fun `a last name may be empty`() {
        val u = UserEntity(id = UUID.randomUUID(), tenantId = tenantId, email = "a@grt.com", displayName = "x")
        whenever(repository.findById(u.id)).thenReturn(Optional.of(u))
        service.updateName(u.id, UpdateNameRequest("Payroll", ""))
        assertEquals("Payroll", u.displayName)
        assertEquals("", u.lastName)
    }

    @Test
    fun `creating with first and last name builds the display name from them`() {
        val u = service.createUser(CreateUserRequest(tenantId, "a@grt.com", "ignored", firstName = "Ratnesh", lastName = "Singh"))
        assertEquals("Ratnesh Singh", u.displayName)
        assertEquals("Ratnesh", u.firstName)
        assertEquals("Singh", u.lastName)
    }

    @Test
    fun `creating with only a display name splits it at the last space`() {
        val u = service.createUser(CreateUserRequest(tenantId, "b@grt.com", "Insurance Help Desk"))
        assertEquals("Insurance Help Desk", u.displayName)
        assertEquals("Insurance Help", u.firstName)
        assertEquals("Desk", u.lastName)
        val single = service.createUser(CreateUserRequest(tenantId, "c@grt.com", "payroll"))
        assertEquals("payroll", single.firstName)
        assertEquals("", single.lastName)
    }
}
