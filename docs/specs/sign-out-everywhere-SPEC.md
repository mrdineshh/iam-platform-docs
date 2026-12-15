# Sign out everywhere (IAM, OIDC apps, SAML apps, Google Workspace) -- SPEC

Status: BUILT 2026-12-08. Requested by the owner: "as an admin you can terminate the user's session whether it is a third-party app using SAML or OIDC or
Google Workspace". Owner chose all four parts: Google Workspace, OIDC back-channel logout, SAML single logout, and showing what cannot be ended.
BRD: AP-2 (sessions killable), FR-11.1 (session terminations audited). Not otherwise covered by the BRD, hence this spec.

## 1. Behaviour

An admin opens a user's profile -> Active sessions -> **Sign out everywhere**. In one action the platform:

1. Ends every IAM session of the user (as before; this always happens first and its failure fails the whole request).
2. Sends a logout to every app the user signed in to through the platform in the last 30 days:
   - **OIDC apps** with a *back-channel logout URL*: an OpenID Connect Back-Channel Logout 1.0 `logout_token` (signed JWT, `sub` = user id,
     `aud` = client id, `events` = back-channel logout event, no `nonce`), POSTed as `application/x-www-form-urlencoded`. 200/204 = signed out.
   - **SAML apps** with a *single logout URL*: a signed SAML 2.0 `<samlp:LogoutRequest>` (NameID = email, SessionIndex = the assertion id we issued)
     over the SOAP back-channel binding. A response with status `Success` = signed out.
   - Apps without a logout URL: reported as **not supported** ("their own session stays until it expires").
3. **Google Workspace**: if the tenant has Google Workspace configured and the user's email is on that domain, calls the Admin SDK
   `users.signOut` (signs the user out of all Google web and device sessions). The tenant's service account needs the extra domain-wide
   delegation scope `https://www.googleapis.com/auth/admin.directory.user.security`; without it the result is **failed** with that hint.
   A SAML app whose entity id is Google's (`google.com...`) is reported with the Google API outcome, since Google does not accept SAML logout.

The console then shows a result list: one line per target with *Signed out* / *Failed (why)* / *Not supported*.

Every step after (1) is best effort: a failed app never stops the others, and never undoes (1).

## 2. Data

- tenant-svc `V19__app_logout_urls.sql`: `oidc_clients.backchannel_logout_uri VARCHAR(1024) NULL`, `saml_sps.slo_url VARCHAR(1024) NULL`.
  Undo: `docs/rollback/tenant-V19-undo.sql`.
- oidcprovider-svc, Valkey only (no database): per user, the apps they signed in to: hash `sso:apps:{userId}`,
  field `oidc:{clientId}` or `saml:{spId}`, value = JSON `{kind, appId, tenantId, entityId?, nameId?, sessionIndex?}`. TTL 30 days, refreshed
  on every sign-in. Cleared after a sign-out everywhere.

## 3. API

- `PUT /api/v1/oidc-clients/{id}/logout-url?tenantId=` and `PUT /api/v1/saml-sps/{id}/logout-url?tenantId=` -- body `{logoutUrl, reason}`.
  Super admin only (integration setting), own organization only, audited (`oidc_client.logout_url.changed`, `saml_sp.logout_url.changed`).
  Validation: blank clears; https only, at most 1024 characters, no spaces, no placeholders, no user name/password in the address.
- `DELETE /api/v1/admin/users/{id}/sessions?tenantId=` (existing) -- response gains `targets: [{name, kind, outcome, detail}]`
  (`outcome` = `SIGNED_OUT` | `FAILED` | `NOT_SUPPORTED` | `SKIPPED`); `revoked` unchanged.
- oidcprovider-svc `POST /internal/logout/user` `{tenantId, userId, email}` -> `{apps: [...]}`. Internal only (blocked at the proxy like every
  `/internal/` path; see OQ-62 for the directly exposed port).

## 4. Safety

- Outbound logout calls go only to `https://` addresses whose host does **not** resolve to a private, loopback, link-local or any-local address
  (no calls into the platform's own network), no redirects followed, 5 s timeout, a plain HTTP client without the platform's mTLS client
  certificate.
- Only apps of the user's own tenant are contacted (each tracked app is re-checked against the tenant).
- Nothing secret is sent: the logout token and LogoutRequest carry only ids, the email and the issuer.

## 5. Audit

- tenant-svc `session.signed_out_everywhere` (admin actor; reason = target user, sessions ended, per-target outcomes).
- oidcprovider-svc `app.logout_sent` per app (SUCCESS / FAILURE, app and detail).
- tenant-svc `google_workspace_user.signed_out` (SUCCESS / FAILURE).

## 6. Errors

- No logout URL -> NOT_SUPPORTED. Address refused by the safety check, timeout, non-2xx, or SAML status other than Success -> FAILED with a short reason.
- oidcprovider unreachable -> one FAILED line "Apps: could not be contacted"; IAM sessions are still ended.
- Google: not configured or other domain -> SKIPPED; missing scope / API error -> FAILED with the hint.

## 7. Success criteria

- Admin ends all sessions: IAM sessions gone; OIDC/SAML apps with logout URLs receive a valid, signed logout; Google `users.signOut` called;
  console lists each outcome. Tests cover the logout token claims, the signed LogoutRequest, URL validation, the private-address refusal,
  and the tenant-svc orchestration.

## 8. Open questions

- OQ-64 -- The customer must add the `admin.directory.user.security` scope to their Google domain-wide delegation for Google sign-out to work.
- OQ-65 -- Apps without back-channel logout keep their own session until it expires; only the PEP gateway can cut those mid-flight.
