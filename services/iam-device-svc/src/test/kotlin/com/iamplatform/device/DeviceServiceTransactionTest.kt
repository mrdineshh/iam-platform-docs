package com.iamplatform.device

import org.junit.jupiter.api.Test
import org.springframework.transaction.annotation.Transactional
import kotlin.test.assertNotNull

/**
 * DeviceServiceTest mocks the repository, so it cannot notice that a derived delete query needs a database transaction
 * (JPA refuses "remove" outside one). Found live 2026-12-15: "Reset 2FA" failed for every user. This pins the one thing that was missing.
 */
class DeviceServiceTransactionTest {

    @Test
    fun `resetDevice runs in a transaction, because it deletes rows through a derived delete query`() {
        val method = DeviceService::class.java.getMethod("resetDevice", java.util.UUID::class.java, java.util.UUID::class.java)
        assertNotNull(method.getAnnotation(Transactional::class.java), "resetDevice must be @Transactional")
    }
}
