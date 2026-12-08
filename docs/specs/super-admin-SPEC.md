# Super admin per company -- spec

Status: building (2026-12-07). Owner decisions (2026-12-07): a SUPER_ADMIN role inside each company, above normal admins.
Traceability: FR-7.2 (admin hierarchy; this is the tenant-level part: Tenant super admin -> tenant admin), FR-7.3/7.4 (custom/scoped roles) not built here, FR-11.1 (admin activity).
The platform-level "Econz manages every company" super admin (FR-7.2 vendor level) is NOT this build.

## 1. Roles
| Role | Can do |
|---|---|
| SUPER_ADMIN | Everything an admin can, plus the super-only list below |
| ADMIN | Users (except admins), OUs, app access per OU, devices, sessions, day-to-day work |
| USER | Signs in, uses apps |

A super admin is an admin everywhere an admin check exists (console access, all apps on the launchpad, never locked out by failed attempts, exempt from the
laptop sign-in rule exactly as admins are).

## 2. Super-only actions (owner's choice)
1. **Manage admins:** create an ADMIN or SUPER_ADMIN; change anyone's role; and reset password, reset 2FA, unlock, suspend, reactivate, delete, rename, sign out,
   or "switch user" into an account that is an ADMIN or SUPER_ADMIN.
2. **Access policy:** the organization-wide (TENANT-scope) policy: IP/country lists and hard caps, 2FA default, password rules, lockout, password expiry, forced change at
   first sign-in. OU and user-level rules stay with normal admins.
3. **Integrations:** Google Workspace connection, adding connected apps (OIDC clients, SAML apps), editing launch URLs, SCIM provisioning connections, branding.
4. **Endpoint security settings:** laptop sign-in rule, allowed email domains, personal Microsoft block, per-app trusted-device requirement. Approving, suspending or
   revoking an individual laptop stays with normal admins.

A normal admin who tries any of these gets 403 "Only a super admin can ...". The console hides or disables those controls for normal admins and says why.

## 3. Safety
- **There is always at least one active SUPER_ADMIN per company.** Demoting, suspending or deleting the last one is refused.
- A super admin cannot remove their own super admin role (another super admin must do it), so nobody locks themselves out by mistake.
- Every role change is audited with the actor, the target, before -> after, and a required reason.

## 4. First super admin
Migration (identity V10): in each company, the earliest-created ADMIN becomes SUPER_ADMIN. Today: Econz -> admin@econz.net, GRT -> admin@grtjewels.com
(the owner confirms the list in the dry run). Every other admin stays ADMIN.

## 5. Admin activity (super admin only)
Admin console page "Admin activity": the audit events of this company whose actor is an administrator (ADMIN actor type), newest first, filter by person and action,
200 per page. Source: a new read-only, internal-only endpoint on iam-audit-svc (`GET /internal/audit/events?tenantId=&actorType=ADMIN&...`), reachable only
from inside the platform network (same InternalOnly pattern as other services); iam-tenant-svc checks the super admin and forwards. Read only, no undo.

## 6. Rollout (order matters)
1. auth, policy, tenant (and the console) learn the new role value first; nobody has it yet, so nothing changes.
2. identity adds SUPER_ADMIN and promotes the first admin per company (V10).
If identity went first, the other services would fail to read the role and sign-in would break.

## 7. Rollback
Undo `docs/rollback/identity-V10-undo.sql` (every SUPER_ADMIN back to ADMIN), redeploy tagged images (`stable-before-super-admin`). The new enum value stays
understood by the other services, which is harmless.

## 8. Not in this build
Platform-level (vendor) super admin; custom roles and OU-scoped admins (FR-7.3/7.4); undo of admin actions.
