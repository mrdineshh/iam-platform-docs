# Force password change on first sign-in -- spec

Status: building (2026-12-03). Owner request: "when a user is created they get a temporary password; the user must change it on first login."
Traceability: extends FR-3.1 (password rules), FR-3.2 and FR-2.14 (user-side password handling). The BRD has no item for "temporary password must be changed", so
this is new scope the owner asked for; the questions below are raised, with the default taken, in `docs/OPEN_QUESTIONS.md` (OQ-49..52).

## 1. What it does
1. An administrator creates a user with a password, or resets a user's password. That password is known to the administrator, so it is *temporary*.
2. The user's record is marked `must_change_password`.
3. When the tenant's switch is ON and that user signs in with the temporary password, the sign-in does not continue. The portal shows "Choose a new password".
4. The user submits the temporary password and a new one. The new password follows the tenant's password rules (FR-3.1), and it may not equal the temporary one.
5. The mark is cleared and the normal sign-in continues from the start (second factor, location, device rules) with the new password.

## 2. Hard rules (AP-1, AP-3)
- Still one login engine. The change is a step of the same orchestrated login in iam-auth-svc, not a second login path.
- No session is ever issued while the mark is set and the switch is on. `login` refuses with `PASSWORD_CHANGE_REQUIRED`, whatever the client sends.
- Changing the password is not a sign-in: it issues no session, and the user must still pass the second factor afterwards.
- The change step applies the same location/policy decision as a sign-in (a denied location cannot use it to try passwords).
- A wrong temporary password in the change step is counted exactly like a wrong password at sign-in (lockout, FR-3.5).

## 3. Switch
- Per tenant, on the TENANT-scope policy row: `force_password_change_enabled`, default FALSE. With it off nothing changes for anyone.
- Changing it needs a reason, which is kept in the audit log (same pattern as the multi-group IP switch, spec 13.2).
- The mark itself is data and is always recorded when an admin sets a password. The switch decides whether it is enforced. Turning the switch on later therefore
  also covers users created or reset since this build shipped and who have not changed their password yet. Users created earlier are not marked.

## 4. Data
| Service | Change |
|---|---|
| iam-policy-svc | `policies.force_password_change_enabled BOOLEAN NOT NULL DEFAULT FALSE` (V6). Exposed in the policy response and in security settings. |
| iam-identity-svc | `users.must_change_password BOOLEAN NOT NULL DEFAULT FALSE` (V7). |

## 5. API
- identity `POST /api/v1/users` and `PATCH /api/v1/users/{id}/password`: optional `mustChangePassword` (default false; tenant-svc sends true for admin-set passwords).
- identity `POST /api/v1/users/verify-password` response: `mustChangePassword` = (user mark AND tenant switch).
- identity `POST /api/v1/users/{id}/change-password` (service-to-service): `{ "currentPassword", "newPassword" }`. Re-checks the current password, applies the password rules, refuses an unchanged password, clears the mark.
- auth `POST /api/v1/login/precheck` and `POST /api/v1/login`: both answer 403 with error code `PASSWORD_CHANGE_REQUIRED` (no new response field, so a client that does not know the
  code still refuses safely). The check sits right after the location decision and before any device rule, second factor or session.
- auth `POST /api/v1/login/change-password`: `{ tenantId, email, password, newPassword }` -> 204. Errors: 401 invalid credentials, 403 locked / suspended / denied by policy /
  `PASSWORD_CHANGE_NOT_REQUIRED` (it is not a general change-password), 400 with the rule named (`WEAK_PASSWORD`) or `SAME_PASSWORD` / `CURRENT_PASSWORD_INCORRECT`.
- Where the mark is set: iam-tenant-svc's identity client sends `mustChangePassword=true` for every password an administrator or the platform chooses (admin-created user,
  admin reset, Google OU provisioning). The first admin created at tenant onboarding is not marked.

## 6. Audit events
`identity.password_set` (existing), `identity.password_changed` (user changed own), `auth.password_change_required` (sign-in stopped), `auth.password_changed`,
`policy.force_password_change.enabled|disabled` (with reason). Each carries tenant, actor, time, source IP where known.

## 7. Error handling and rollback
- Fails closed: if identity cannot be reached the sign-in is refused as today.
- Rollback: the switch defaults off; both migrations are additive and ship with undo scripts (`docs/rollback/policy-V6-undo.sql`, `docs/rollback/identity-V7-undo.sql`),
  run before starting an older image (OQ-43). Git tag `stable-before-force-password-change`.

## 8. Success criteria
1. Switch off: every existing flow behaves exactly as before (tested).
2. Switch on, marked user: `login` and `precheck` stop with the change-required answer, no session; after `change-password` the same user signs in with the new password only.
3. Old (temporary) password stops working; new password breaks nothing else (lockout counters, second factor).
4. A user who is not marked, or an admin-created user after changing, is never asked again.
5. Rule failures and an unchanged password are refused with a readable message.
6. Both sign-in screens (end-user portal and admin console) show the step.

## 9. Not in this build
- Password expiry/rotation (FR-3.3), password history (FR-3.2), breached-password screening (FR-3.4).
- Pushing the user's new password to Google Workspace (OQ-50).
- Forcing a change for users created before this build.
