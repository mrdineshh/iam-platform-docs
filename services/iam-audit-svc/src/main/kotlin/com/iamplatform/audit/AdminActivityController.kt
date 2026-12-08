package com.iamplatform.audit

import com.iamplatform.servicekit.audit.ActorType
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.data.domain.PageRequest
import org.springframework.http.ResponseEntity
import org.springframework.stereotype.Component
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.filter.OncePerRequestFilter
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

/**
 * Read-only: one company's administrator actions, newest first (docs/specs/super-admin-SPEC.md section 5). Internal only: called by iam-tenant-svc, which
 * checks the caller is a super admin of that company before forwarding. Never reachable through the public proxy (see [AuditInternalOnlyFilter]).
 */
@RestController
@RequestMapping("/internal/audit")
class AdminActivityController(private val repository: AuditEventRepository) {
    @GetMapping("/admin-activity")
    fun adminActivity(
        @RequestParam tenantId: UUID,
        @RequestParam(defaultValue = "0") page: Int,
        @RequestParam(defaultValue = "200") size: Int,
    ): ResponseEntity<List<AdminActivityEvent>> {
        val pageable = PageRequest.of(page.coerceAtLeast(0), size.coerceIn(1, 500))
        val events = repository.findByTenantIdAndActorTypeOrderByOccurredAtDesc(tenantId, ActorType.ADMIN, pageable)
        return ResponseEntity.ok(events.map { AdminActivityEvent(it.occurredAt, it.actorId, it.action, it.result.name, it.reason, it.sourceIp) })
    }
}

/** Same rule as the other services' InternalOnlyFilter: a request that came through a reverse proxy (it carries forwarding headers) is answered 404. */
@Component
class AuditInternalOnlyFilter : OncePerRequestFilter() {
    override fun shouldNotFilter(request: HttpServletRequest): Boolean = !request.requestURI.startsWith("/internal/")

    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
        if (PROXY_HEADERS.any { request.getHeader(it) != null }) {
            response.status = HttpServletResponse.SC_NOT_FOUND
            return
        }
        chain.doFilter(request, response)
    }

    companion object {
        private val PROXY_HEADERS = listOf("X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "X-Real-IP")
    }
}
