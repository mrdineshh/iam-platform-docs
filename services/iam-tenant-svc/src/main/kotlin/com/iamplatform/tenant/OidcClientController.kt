package com.iamplatform.tenant

import jakarta.validation.Valid
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import java.util.UUID

@RestController
@RequestMapping("/api/v1/oidc-clients")
class OidcClientController(
    private val service: OidcClientService,
    private val adminAccessGuard: AdminAccessGuard,
) {

    @PostMapping
    fun createClient(
        @Valid @RequestBody request: CreateOidcClientRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<CreatedOidcClientResponse> {
        // Until 2026-12-07 this had no login check at all (reachable through the public address). It is an integration change: super admin only.
        adminAccessGuard.requireSuperAdmin(sessionToken, request.tenantId, "add a connected app")
        val (client, secret) = service.createClient(request)
        return ResponseEntity.status(HttpStatus.CREATED).body(
            CreatedOidcClientResponse(
                clientId = client.id,
                clientSecret = secret,
                tenantId = client.tenantId,
                name = client.name,
                redirectUris = client.redirectUriList,
                launchUrl = client.launchUrl,
                createdAt = client.createdAt,
            ),
        )
    }

    @GetMapping("/{id}")
    fun getClient(@PathVariable id: UUID): ResponseEntity<OidcClientResponse> =
        ResponseEntity.ok(service.getClient(id).toResponse())

    // Added for Service 14 (iam-admin-console). Session-gated only, not
    // admin-only -- the app launchpad (any logged-in user, not just
    // admins) needs this same list to render tiles, and nothing sensitive
    // is exposed here (no client_secret; that's only ever returned once,
    // at creation). Loosened from requireTenantAdmin for that reason.
    @GetMapping
    fun listClients(
        @RequestParam tenantId: UUID,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<List<OidcClientResponse>> {
        val session = adminAccessGuard.requireValidSession(sessionToken)
        if (session.tenantId != tenantId) {
            throw AdminAccessDeniedException("session does not belong to this tenant")
        }
        return ResponseEntity.ok(service.listClients(tenantId).map { it.toResponse() })
    }

    @PostMapping("/{id}/verify-secret")
    fun verifySecret(
        @PathVariable id: UUID,
        @Valid @RequestBody request: VerifyClientSecretRequest,
    ): ResponseEntity<VerifyClientSecretResponse> =
        ResponseEntity.ok(service.verifySecret(id, request))

    // Added for group-based launchpad visibility (2026-10-23). Admin-gated
    // like every other app-management endpoint -- deciding who can launch
    // an app is a management action, not something any logged-in user
    // should be able to change about themselves.
    // Changes where this app's launchpad tile goes (docs/specs/launch-url-SPEC.md). Own organization's apps only; the reason is audited.
    @PutMapping("/{id}/launch-url")
    fun setLaunchUrl(
        @PathVariable id: UUID,
        @RequestParam tenantId: UUID,
        @Valid @RequestBody request: SetLaunchUrlRequest,
        @RequestHeader("X-Session-Token") sessionToken: String,
    ): ResponseEntity<OidcClientResponse> {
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
    ): ResponseEntity<OidcClientResponse> {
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
