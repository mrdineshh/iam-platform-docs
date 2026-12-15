package com.iamplatform.enforcement

import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.NotNull
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import java.util.UUID

data class NetworkCheckRequest(
    @field:NotNull val tenantId: UUID?,
    @field:NotNull val userId: UUID?,
    @field:NotBlank val sourceIp: String,
)

/**
 * docs/specs/device-network-check-SPEC.md: may this person be on this network? The same location + merged-policy decision the gateway
 * applies to every proxied request (user status, country, IP lists), asked by iam-tenant-svc when an enrolled laptop reports a new public
 * IP. Service-to-service only (see [InternalOnlyFilter]). Only `shouldTerminate = true` is a policy refusal; `allowed = false` without it
 * means the check could not be made and nobody should be signed out for it.
 */
@RestController
@RequestMapping("/internal/network-check")
class NetworkCheckController(private val enforcementService: EnforcementService) {

    @PostMapping
    fun check(@Valid @RequestBody request: NetworkCheckRequest): ResponseEntity<GatewayCheckResult> =
        ResponseEntity.ok(enforcementService.checkLocationAndPolicy(request.tenantId!!, request.userId!!, request.sourceIp.trim()))
}
