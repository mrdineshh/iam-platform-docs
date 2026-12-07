# App launch URL: edit, and `{email}` -- spec

Status: built (2026-12-07). Found from a GRT report: the Google Workspace tile opened their other identity system (Akku, akkuv2.akku.work).
Traceability: FR-1.x launchpad tiles (existing `launch_url` on OIDC clients and SAML SPs); this adds editing and one placeholder. Tier 2.

## 1. Why
The GRT tile opens `https://mail.google.com/a/grtjewels.com`. Google does not yet know who the person is, so it uses the domain-wide SSO profile, which
at GRT is Akku. When the person types their email on Google's own page, Google routes by their OU instead, which is our profile. Telling Google the email
up front makes the tile behave like that second case. The real fix is in GRT's Google Admin (assign our profile to the top-level OU); this is the backup.

## 2. What it does
- `PUT /api/v1/saml-sps/{id}/launch-url?tenantId=` and `PUT /api/v1/oidc-clients/{id}/launch-url?tenantId=`, body `{ launchUrl, reason }`. Tenant admin
  only; the app must belong to that tenant (another tenant's app id answers "not found"); null/blank removes the tile. Audited as
  `saml_sp.launch_url.changed` / `oidc_client.launch_url.changed` with the administrator, reason, and before/after.
- Validation: https only, no spaces or control characters, a real host, no user name/password before the host, at most 1024 characters, and `{email}` is
  the only placeholder allowed.
- Both launchpads (login portal and admin console "My Apps") replace `{email}` with the signed-in person's own email, URL-encoded, when the tile is opened.
- Admin console: "Edit launch URL" in each app's details.

## 3. Suggested value for Google Workspace (to be verified on GRT's Google)
`https://accounts.google.com/AccountChooser?Email={email}&continue=https%3A%2F%2Fmail.google.com%2Fa%2Fgrtjewels.com`
Whether Google then routes by the person's OU is Google's behaviour; it must be tested with a GRT user before relying on it.

## 4. Rollback
No migration. Set the launch URL back in the console (the old value is in the audit event), or redeploy the previous images (tag `stable-before-launch-url`).
