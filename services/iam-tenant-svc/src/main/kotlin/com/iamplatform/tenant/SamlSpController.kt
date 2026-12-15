package com.iamplatform.tenant

import jakarta.validation.Valid
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import java.util.UUID

@RestController
@RequestMapping("/api/v1/saml-sps")
class SamlSpController(
    private val service: SamlSpService,
    private val adminAccessGuard: AdminAccessGuard,
) {

    @PostMapping
    fun createSamlSp(
        @Valid @RequestBody request: CreateSamlSpRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<SamlSpResponse> {
        adminAccessGuard.requireSuperAdmin(sessionToken, request.tenantId, "add a connected app")
        return ResponseEntity.status(HttpStatus.CREATED).body(service.createSamlSp(request).toResponse())
    }

    @GetMapping
    fun listSamlSps(
        @RequestParam tenantId: UUID,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<List<SamlSpResponse>> {
        val session = adminAccessGuard.requireValidSession(sessionToken)
        if (session.tenantId != tenantId) {
            throw AdminAccessDeniedException("session does not belong to this tenant")
        }
        return ResponseEntity.ok(service.listSamlSps(tenantId).map { it.toResponse() })
    }

    @GetMapping("/{id}")
    fun getSamlSp(@PathVariable id: UUID): ResponseEntity<SamlSpResponse> =
        ResponseEntity.ok(service.getSamlSp(id).toResponse())

    // Internal -- iam-oidcprovider-svc resolves an incoming AuthnRequest's
    // Issuer to a registered SP. Unauthenticated at this layer, same as
    // OidcClientController.getClient (mTLS-only inbound network).
    @GetMapping("/by-entity-id")
    fun findBySpEntityId(@RequestParam entityId: String): ResponseEntity<SamlSpResponse> {
        val sp = service.findBySpEntityId(entityId) ?: return ResponseEntity.notFound().build()
        return ResponseEntity.ok(sp.toResponse())
    }

    // Group-based launchpad visibility -- same pattern and reasoning as
    // OidcClientController's /groups endpoints.
    // Changes where this app's launchpad tile goes (docs/specs/launch-url-SPEC.md). Own organization's apps only; the reason is audited.
    @PutMapping("/{id}/launch-url")
    fun setLaunchUrl(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: SetLaunchUrlRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<SamlSpResponse> {
        adminAccessGuard.requireSuperAdmin(sessionToken, tenantId, "change an app's launch URL")
        val actor = adminAccessGuard.requireValidSession(sessionToken).userId.toString()
        return ResponseEntity.ok(service.setLaunchUrl(id, tenantId, request.launchUrl, actor, request.reason).toResponse())
    }

    // Where to send a logout when an admin signs a user out everywhere (docs/specs/sign-out-everywhere-SPEC.md). Super admin, own organization, audited.
    @PutMapping("/{id}/logout-url")
    fun setLogoutUrl(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: SetLogoutUrlRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<SamlSpResponse> {
        adminAccessGuard.requireSuperAdmin(sessionToken, tenantId, "change an app's logout URL")
        val actor = adminAccessGuard.requireValidSession(sessionToken).userId.toString()
        return ResponseEntity.ok(service.setLogoutUrl(id, tenantId, request.logoutUrl, actor, request.reason).toResponse())
    }

    @PutMapping("/{id}/pending-device")
    fun setPendingDevice(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @RequestBody request: SetPendingDeviceRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<SetPendingDeviceRequest> {
        adminAccessGuard.requireSuperAdmin(sessionToken, tenantId, "change an app's device rule")
        service.requireOwnedBy(id, tenantId)
        service.setAllowPendingDevice(id, request.allowed)
        return ResponseEntity.ok(request)
    }

    @PutMapping("/{id}/trusted-device")
    fun setTrustedDevice(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @RequestBody request: SetTrustedDeviceRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<SetTrustedDeviceRequest> {
        adminAccessGuard.requireSuperAdmin(sessionToken, tenantId, "change an app's device rule")
        service.requireOwnedBy(id, tenantId)
        service.setRequireTrustedDevice(id, request.required)
        return ResponseEntity.ok(request)
    }

    @PutMapping("/{id}/groups")
    fun setGroups(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: UpdateAppGroupsRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<AppGroupsResponse> {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        service.requireOwnedBy(id, tenantId)
        service.setGroups(id, request.groupIds)
        return ResponseEntity.ok(AppGroupsResponse(request.groupIds))
    }

    @GetMapping("/{id}/groups")
    fun getGroups(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<AppGroupsResponse> {
        adminAccessGuard.requireTenantAdmin(sessionToken, tenantId)
        service.requireOwnedBy(id, tenantId)
        return ResponseEntity.ok(AppGroupsResponse(service.getGroupIds(id)))
    }
}
