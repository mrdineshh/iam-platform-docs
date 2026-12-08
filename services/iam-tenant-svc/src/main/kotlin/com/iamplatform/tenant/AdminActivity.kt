package com.iamplatform.tenant

import org.springframework.beans.factory.annotation.Value
import org.springframework.http.ResponseEntity
import org.springframework.stereotype.Component
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.client.RestClient
import java.time.Instant
import java.util.UUID

data class AdminActivityEvent(
    val occurredAt: Instant,
    val actorId: String,
    val action: String,
    val result: String,
    val reason: String?,
    val sourceIp: String?,
)

/** One row of the admin activity page: the event plus who the administrator was. */
data class AdminActivityRow(
    val occurredAt: Instant,
    val actorId: String,
    val actorEmail: String?,
    val actorName: String?,
    val action: String,
    val result: String,
    val reason: String?,
    val sourceIp: String?,
)

/** Reads administrator actions from iam-audit-svc's internal endpoint (plain HTTP inside the platform network, never through the public proxy). */
@Component
class AuditActivityClient(@Value("\${iam.dependencies.audit-svc:http://iam-audit-svc:8081}") baseUrl: String) {
    private val client = RestClient.builder().baseUrl(baseUrl).build()

    fun adminActivity(tenantId: UUID, page: Int): List<AdminActivityEvent> =
        client.get()
            .uri("/internal/audit/admin-activity?tenantId={t}&page={p}&size=200", tenantId, page)
            .retrieve()
            .body(Array<AdminActivityEvent>::class.java)
            ?.toList()
            .orEmpty()
}

/** Admin activity (docs/specs/super-admin-SPEC.md section 5): super admin only, this company only, read only. */
@RestController
@RequestMapping("/api/v1/admin/activity")
class AdminActivityController(
    private val adminAccessGuard: AdminAccessGuard,
    private val auditActivityClient: AuditActivityClient,
    private val identityClient: IdentityClient,
) {
    @GetMapping
    fun activity(
        @RequestParam tenantId: UUID,
        @RequestParam(defaultValue = "0") page: Int,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<List<AdminActivityRow>> {
        adminAccessGuard.requireSuperAdmin(sessionToken, tenantId, "view admin activity")
        val people = identityClient.listUsers(tenantId).associateBy { it.id.toString() }
        val rows = auditActivityClient.adminActivity(tenantId, page).map {
            val who = people[it.actorId]
            AdminActivityRow(it.occurredAt, it.actorId, who?.email, who?.displayName, it.action, it.result, it.reason, it.sourceIp)
        }
        return ResponseEntity.ok(rows)
    }
}
