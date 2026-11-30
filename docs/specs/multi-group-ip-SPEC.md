# Multi-group IP restriction -- SPEC

Status: **backend built and deployed with the switch off (2026-11-30); admin screens not built yet.** Written 2026-11-30. Raised by the GRT Jewellers meeting: 60 outlets, one group per outlet/branch,
a person may work at several outlets and must be able to sign in from any of them. Regional (scoped) admins are **explicitly out of
scope** for this build (owner's decision, 2026-11-30); see OQ-41.

Implements / touches: FR-4.x (contextual access, IP), AP-2 (continuous enforcement), AP-4 (merge with hard caps). Section numbers below
follow `docs/ENGINEERING_GUARDRAILS.md` Section 5.

## 0. Decisions taken (owner, 2026-11-30)

| # | Decision |
|---|---|
| D1 | A sign-in IP is **allowed if ANY** of the user's groups allows it (union of allowed lists). |
| D2 | **Block always wins**: if ANY of the user's groups blocks the IP, the sign-in is refused. |
| D3 | A group can be marked **IP only**: it gives no app access. Apps keep coming from the user's normal (primary) group. |
| D4 | The first build includes **both bulk tools**: paste many emails into a group, paste many IP ranges into a group. |
| D5 | **Rollback must be possible at every step** (see Section 7). The feature ships **off by default, per tenant**. |

## 1. Data schema

All changes are **additive**. No column or table is dropped or renamed, no existing row is rewritten.

**iam-identity-svc (`identity_db`), migration V6**

| Object | Definition |
|---|---|
| `groups.kind` | `VARCHAR(16) NOT NULL DEFAULT 'STANDARD'`, one of `STANDARD`, `IP_ONLY`. Existing rows become `STANDARD`. Tenant-configurable. |
| `user_ip_groups` (new) | `id UUID PK`, `tenant_id UUID NOT NULL`, `user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`, `group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE`, `created_at TIMESTAMPTZ NOT NULL`. Unique `(user_id, group_id)`. Index on `group_id`. |

Rules enforced by the service, not only the database:
- `users.group_id` stays the user's **primary** group and the only source of **app access** and of today's OU policy. It may only point to a `STANDARD` group.
- `user_ip_groups` holds **only `IP_ONLY` groups**. A user may be in any number of them. A group's `tenant_id` must equal the user's.
- Changing a group's kind from `STANDARD` to `IP_ONLY` is refused (409) while it is anyone's primary group or is assigned to any app. Changing `IP_ONLY` back to `STANDARD` is refused while it has members in `user_ip_groups`.
- Limits: at most 50 IP-only groups per user; at most 500 emails per bulk call; at most 500 IP ranges per group.

**iam-policy-svc (`policy_db`), migration V5**

| Object | Definition |
|---|---|
| `policies.multi_group_ip_enabled` | `BOOLEAN NOT NULL DEFAULT FALSE`. Meaningful only on the TENANT-scope row (rejected on OU and USER rows, same pattern as the password settings in V4). Tenant-configurable, **default OFF**. |

IP ranges for a group keep using the existing OU-scope policy row (`allowedCidrsList`, `blockedCidrsList`). Nothing changes there.

## 2. API surface

| Method and path | Purpose | Auth | Request / response | FR |
|---|---|---|---|---|
| `PATCH /api/v1/groups/{id}` (identity, via tenant-svc proxy `PATCH /api/v1/admin/groups/{id}?tenantId`) | Set a group's `kind` | tenant admin | `{kind, reason}` -> group | FR-4.x |
| `PATCH /api/v1/users/{id}/ip-groups` (identity, replaces the set; the shared HTTP client has no PUT; proxy `PUT /api/v1/admin/users/{id}/ip-groups?tenantId`) | Replace a user's set of IP-only groups | tenant admin | `{groupIds[], reason}` -> `{groupIds[]}` | FR-4.x |
| `GET /api/v1/users/{id}/ip-groups` | Read the set | tenant admin | -> `{groupIds[]}` | |
| `POST /api/v1/admin/groups/{id}/members/bulk?tenantId` (tenant-svc, calls identity) | Add many users by email to an IP-only group | tenant admin | `{emails[], reason}` -> `{added[], alreadyMember[], notFound[], rejected[{email, why}]}` | |
| `PUT /api/v1/policies` (existing) | Set the group's allowed/blocked ranges. The console's "paste many ranges" splits lines and sends the existing list fields. No new endpoint. | tenant admin | unchanged | |
| `PUT /api/v1/policies` TENANT scope | Turn the feature on or off per tenant: new field `multiGroupIpEnabled` | tenant admin | `{..., multiGroupIpEnabled, reason}` | |
| `POST /api/v1/evaluate` (existing, service-to-service) | New optional field `extraOuIds: UUID[]` | internal | unchanged otherwise | AP-2, AP-4 |
| `POST /api/v1/users/lookup` (existing, internal) | Response gains `ipGroupIds: UUID[]` | internal | | |

Every admin call above requires a **reason** (spec 13.2) and is refused (400) without one. The bulk call and the set-replace call are the
only new write paths for membership.

## 3. Evaluation rule (policy engine)

When `multiGroupIpEnabled` is **false** for the tenant, `extraOuIds` is ignored and evaluation is **byte-for-byte what it is today**.

When true, for one sign-in with the user's primary OU `P` and IP-only groups `E1..En`:
- **Blocked list** (OU level) = union of the blocked lists of `P`, `E1..En`.
- **Allowed list** (OU level) = union of the allowed lists of those groups that **have** an allowed list. A group with no allowed list adds nothing; if none has one, there is no OU-level allowed opinion.
- Precedence is unchanged (AP-4): tenant hard cap, then the user's own list, then the OU-level value above, then the tenant list. The blocked check still runs before the allowed check, so **block wins** (D2) at the same level.
- Fail-closed stays: no source IP while an allowed list applies means deny.

## 4. Where it is applied

| Place | Change |
|---|---|
| iam-auth-svc (sign-in, early IP preview) | Read `ipGroupIds` from the user lookup and send them as `extraOuIds`. |
| iam-enforcement-svc (continuous check, AP-2) | **Today it sends no OU at all**, so group IP rules are checked only at sign-in (OQ-39). When the tenant flag is on, send the primary OU and `extraOuIds` as well. This is a deliberate behaviour change for tenants that turn the flag on, and sessions can then end mid-flight for a user on a blocked network. |
| iam-admin-console | OUs page: kind selector, "paste emails", "paste IP ranges" (one per line, validated, shows which lines were rejected). Users page: the user's IP-only groups. Access policy page: the tenant switch. The OU search box already exists. |
| iam-login-portal | No change. The early IP message already shows the server's reason. |

## 5. Audit events (Guardrails Section 3 schema)

| Action | Actor | Notes |
|---|---|---|
| `identity.group_kind_changed` | admin | old and new kind, reason |
| `identity.user_ip_groups_changed` | admin | user, before/after group ids, reason |
| `identity.group_members_bulk_added` | admin | group, counts added/skipped/not found, reason; emails are not repeated beyond a count of 50 |
| `policy.multi_group_ip.enabled` / `.disabled` | admin | tenant, reason |
| `auth.login_denied` (existing) | system | reason names the refusing group ids when the block came from an IP-only group |

## 6. Error handling and tests

- Partial success in the bulk call is normal: each email lands in exactly one of `added`, `alreadyMember`, `notFound`, `rejected`. The call does not fail as a whole because of one bad line.
- If the identity service cannot be reached when auth looks up `ipGroupIds`, the sign-in falls back to **no extra groups** for the allow list but **still refuses** if the policy service is unreachable (existing fail-closed behaviour). A missing group list never widens access: it can only remove the union's extra allowances, never skip a block.
- Required tests: evaluator unit tests for D1/D2 (any-allow, any-block, block-beats-allow, empty list, flag off identical to today, hard cap still wins, user list still wins); service tests for the membership rules and limits; migration test from the V5 identity schema; a regression test that a tenant with the flag off behaves exactly as before; console tests for the paste parsers.

## 7. Rollback plan (D5)

1. **Instant, no deploy:** switch `multiGroupIpEnabled` off for the tenant. Evaluation returns to today's behaviour (Section 3). Stored memberships are kept and ignored.
2. **Code:** git tag `stable-before-multigroup-ip`; all work on branch `feature/multi-group-ip`, not `dev`, until it is proven.
3. **Servers:** the 12 running images on the demo VM are tagged `stable-before-multigroup-ip`. Roll back one service with `docker tag <image>:stable-before-multigroup-ip <image>:latest` then `docker compose up -d <service>`.
4. **Database (important):** Flyway refuses to start an older image against a database that has a newer migration applied ("applied migration not resolved locally"), and the tagged images do not have an ignore setting. Therefore **every new migration ships with a tested undo script** (`docs/rollback/`): it drops the added table/column **and deletes its `flyway_schema_history` row**. Run the undo before starting the old image. The migrations are additive so the undo loses only data created by the new feature.
5. **Before any migration touches the shared database:** take a Cloud SQL backup/on-demand snapshot and record its id in `docs/DECISIONS.md`. (Needs the owner's go-ahead: it is a change to shared infrastructure.)
6. Deploy order for a safe release: policy-svc, identity-svc, tenant-svc, auth-svc, enforcement-svc, admin-console. Receivers of new fields first.

## 8. Success criteria (beyond the Definition of Done)

- A user in two IP-only groups can sign in from an address in either group's allowed list, and is refused from an address in neither.
- A block in any of the user's groups refuses the sign-in, whatever the other groups allow.
- With the tenant flag off, every existing test passes unchanged and behaviour is identical to the tagged version.
- Pasting 60 outlets' ranges and 100 emails completes in one action each, with a clear per-line result.
- With the flag on, a signed-in user who moves to a blocked network has their session ended by continuous enforcement. The policy decision is cached per user and country for 30 seconds (not per IP, as before), so it can take up to 30 seconds to take effect (OQ-44).
- App access is unchanged: a user's apps still come only from their primary group.

## 9. Open questions / Tier-3 flags

See `docs/OPEN_QUESTIONS.md` OQ-39 to OQ-43.
