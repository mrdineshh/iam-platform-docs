# User profile page, one OU per user, per-user extra access -- spec

Status: BUILT and deployed (2026-12-07); migration run with the owner's approval. Owner's request: policy at three levels (organization, OU, user); every user is in exactly one OU; any extra access
for one person is given only from that person's profile page; first and last name editable; a user profile page where actions are listed vertically; remove "IP only" OUs.
Traceability: FR-4.1/4.2/4.3 (three policy levels, merge with hard caps), FR-1.4 (app access), FR-2.14 (user management), AP-4. Replaces docs/specs/multi-group-ip-SPEC.md.

## 1. Model
| Level | Holds | Set on |
|---|---|---|
| Organization | Rules for everyone, hard caps | Access policy page (unchanged) |
| OU (exactly one per user) | The OU's IPs, countries, 2FA, apps | OUs page (unchanged, minus "IP only") |
| User | Extra IPs (added to the OU's), extra apps (added to the OU's), and the existing per-user overrides (2FA, countries) | The user's profile page |

- **Extra IPs are ADDED to the OU's allowed list** (the owner's "additional access"): a user may sign in from the OU's networks OR their own extra ones. A block at any level
  still wins, and an organization hard cap still applies to everyone. (Today a user-level list REPLACES the OU's; the existing "Allow any IP" switch keeps meaning "any IP".)
- **Extra apps are ADDED to the OU's apps**: the user sees and can open the OU's apps plus the ones given on their profile.
- Both are checked at sign-in AND during the session (AP-2), exactly like OU rules.

## 2. One OU per user
- Creating a user requires choosing an OU (console and API). Changing a user's OU is allowed; removing it (no OU) is not.
- Existing users with no OU are listed at the top of the Users page with a warning until an admin assigns one; their sign-in keeps working meanwhile (no lock-out).

## 3. Removing "IP only" OUs -- migration (needs owner approval)
Today a user can be in several "IP only" OUs (multi-group IP switch). To remove them WITHOUT cutting anyone off:
1. For every user in one or more IP-only OUs: copy those OUs' allowed IPs into the user's **extra IPs**, and those OUs' apps into the user's **extra apps**. Blocked lists of
   those OUs are copied to the user's blocked list. Result: each person can do exactly what they could do the day before.
2. Each IP-only OU becomes a normal OU. Users whose MAIN OU is that OU stay in it.
3. The extra-membership table and the multi-group switch are retired (kept in the database, unused, for one release so the change can be rolled back).
4. The migration writes a report of every user and what was copied, and an audit event per user.
A dry run on a copy of the data is shown to the owner before it runs on the live database.

## 4. First and last name
- `users.first_name`, `users.last_name` (identity). The display name shown everywhere becomes "First Last". Existing users: split the current display name at the last space.
- Editable on the profile page; audited (`identity.name_changed`). Email (the sign-in ID) is NOT editable here.
- Google Workspace: open question OQ-58 (also update the name in Google?).

## 5. User profile page (admin console)
Clicking a user on the Users page opens `/users/:id`, one column, sections top to bottom:
1. **Profile**: first name, last name (editable), email, role, status, created date.
2. **OU**: the user's OU (change it).
3. **Sign-in rules**: effective rules with where each comes from (organization / OU / this user); extra IP locations (paste several, validated); 2FA override; countries.
4. **Apps**: apps from the OU (read-only list) and extra apps for this user (add/remove).
5. **Security**: reset password, reset 2FA / authenticator, unlock account, active sessions (sign out everywhere).
6. **Danger zone**: suspend / reactivate, delete.
Every change asks for a reason where the platform already does (password reset, sign-out, rule changes) and is audited.

## 6. Data and API (summary)
- policy-svc: USER-scope `extra_allowed_cidrs` (added to the OU's list), evaluator change, tests; multi-group switch retired.
- identity-svc: `first_name`, `last_name`; OU required on create; IP-only membership retired.
- tenant-svc: `user_app_grants` (user, app kind, app id), endpoints to list/add/remove; launchpad and SSO access checks include them; OQ-57 ownership checks fixed on the same endpoints.
- admin console: user profile page; Users page list simplified (click to open); OUs page loses "IP only".

## 7. Rollback
Each migration additive and with a tested undo script; old tables kept one release; tagged images and a Cloud SQL backup before deploy; the IP-only data migration has its
own undo (restore memberships from the report).

## 8. Open questions
OQ-58 Google name sync. OQ-59 who may give extra apps (any admin, or later only super admin). OQ-60 should per-user extra IPs expire (e.g. for a temporary trip)?
