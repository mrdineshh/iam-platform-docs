# Password expiry (90 days) -- spec

Status: building (2026-12-06). Request from GRT (Bala S, 2026-12-04): "Is a 90-day password expiration option available? How can it be enabled?"
Traceability: **FR-3.3** (optional, configurable password rotation/expiry, default OFF, aligned with NIST 800-63B). Reuses the "choose a new password" step built for
temporary passwords (docs/specs/force-password-change-SPEC.md).

## 1. What it does
- A per-tenant setting on the Access policy page: **Password expires after N days** (0 = off, the default). With it off nothing changes for anyone.
- When someone signs in with the correct password and it is older than N days, the sign-in stops with 403 `PASSWORD_EXPIRED`, before any second factor, device rule
  or session. The portal and the admin console show "Your password has expired. Choose a new password to continue."; the person replaces it and the sign-in carries on.
- Same engine, same step, same rules as the temporary-password change (AP-1, AP-3): no session is issued while the password is expired; the new password follows the
  tenant's password rules and may not equal the old one; a wrong current password counts toward the lockout.

## 2. Age of a password
- `users.password_changed_at` is set whenever a password is set or changed (created with a password, administrator reset, the person's own change).
- Users who have never had one recorded get it set **the first time they sign in with a correct password after the setting is on**, so their N days start then
  (nobody is locked out the moment the setting is switched on). A user's age is never guessed from account creation.

## 3. Setting
- `policies.password_expiry_days INTEGER NULL` on the TENANT row (policy V7). NULL or 0 = off. Allowed range 1..3650.
- Changing it needs a reason, kept in the audit log (spec 13.2): `policy.password_expiry.changed`, reason "from X to Y days: <reason>".
- Exposed in the policy response and in the security settings iam-identity-svc reads.

## 4. API
- policy `PUT /api/v1/policies`: `passwordExpiryDays` (null = leave unchanged, 0 = off) and `passwordExpiryReason`; TENANT scope only.
- identity `POST /api/v1/users/verify-password` response: `passwordExpired`.
- auth `login` / `login/precheck`: 403 `PASSWORD_EXPIRED`. `login/change-password` now also accepts an expired password (still refuses someone whose password is neither temporary nor expired).

## 5. Audit events
`policy.password_expiry.changed`, `auth.password_change_required` (reason "password expired"), `auth.password_changed`, `identity.password_changed`.

## 6. Errors and fail-safe
- If the tenant's settings cannot be read, expiry is NOT enforced for that sign-in (the temporary-password rule still fails closed). A policy outage already stops sign-in at the
  location step, so this only decides what an unreadable setting means for expiry.

## 7. Rollback
Switch off (set 0): no data change. Migrations are additive with tested undo scripts `docs/rollback/policy-V7-undo.sql` and `identity-V8-undo.sql`. Tag `stable-before-password-expiry`.

## 8. Success criteria
1. Setting off: every sign-in behaves exactly as before (tested).
2. Setting on, password older than N days: sign-in stops with PASSWORD_EXPIRED, no session; after the change the new password signs in; the old one does not.
3. A younger password, or a user with no recorded date (stamped now), signs in normally.
4. A temporary password still takes priority over expiry.
5. Setting values outside 0..3650, a missing reason, or a non-tenant scope are refused.

## 9. Not in this build
A warning before expiry, password history (FR-3.2), breached-password screening (FR-3.4), and expiring existing Google passwords.
