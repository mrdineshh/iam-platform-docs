# Console-managed allowed email domains (endpoint agent) -- SPEC

Status: **spec written 2026-12-02; server and console to be built first, agent after.** Raised because the agent's list of allowed
email domains (Chrome/Edge `RestrictSigninToPattern`, Chrome `AllowedDomainsForApps`) is fixed in the installer per customer
(`build_msi.ps1 -AllowedDomains ...`, stored in each laptop's `config.json`). For a SaaS product with many customers, every change of
domain would need a new installer or a visit to each laptop. The administrator must manage the list from the Admin Console.

Touches: AP-7 (the agent is a policy/posture/network-control agent; native Chromium enterprise policy only, no TLS inspection),
FR-5.x (device trust agent), spec 13.2 (privileged actions: confirmation, reason, audit). Section numbers follow
`docs/ENGINEERING_GUARDRAILS.md` Section 5.

## 0. Decisions taken (owner, 2026-12-02: "start karo" on the proposal below)

| # | Decision |
|---|---|
| D1 | The list is managed from the Admin Console, per tenant, and travels to the laptops in the **signed device policy**, in its **own signed block** (same pattern as the personal-Microsoft switch), so installed agents keep verifying what they verify today. |
| D2 | **Console list wins when it is set.** If the tenant never set one, each laptop keeps using the list from its installer (today's behaviour). |
| D3 | An **explicitly empty** console list means "restriction off" (the agent's existing rule: an empty list leaves browser sign-in unrestricted). It needs a separate, clearly dangerous confirmation. |
| D4 | Rollback must stay possible: the feature is inert until an administrator sets a list; the server change is additive; the agent change ships as a new version (see Section 7). |

D2 and D3 were the proposed defaults; the owner did not change them.

## 1. Data schema

**iam-tenant-svc (`tenant_db`), migration V17** (additive; the undo script is `docs/rollback/tenant-V17-undo.sql`)

| Object | Definition |
|---|---|
| `tenant_browser_controls.allowed_identity_domains` | `TEXT NULL`. **NULL = not managed from the console** (laptops use their installer list). `''` = managed, empty (restriction off). `'a.com,b.com'` = managed list: lower-case, sorted, comma-separated, no spaces. Tenant-configurable. |

No new table. A tenant with no row, or a row with NULL, behaves exactly as today.

Rules enforced by the service: at most **100** domains; each lower-case, ≤ 253 characters, at least one dot, labels of letters, digits and hyphens
only (not starting or ending with a hyphen, ≤ 63 characters), the same rule as the agent's `normalize_domain`; duplicates removed; wildcards,
`@`, spaces, schemes and paths are rejected (400). Stored sorted, so the signed text is stable.

## 2. API surface

| Method and path | Purpose | Auth | Request / response | FR |
|---|---|---|---|---|
| `GET /api/v1/endpoint/browser-controls` (existing) | Also returns the managed list | tenant admin | `{blockPersonalMicrosoft, allowedIdentityDomains: string[] \| null}`; `null` = not managed | |
| `PUT /api/v1/endpoint/allowed-domains?tenantId` | Set the list (managed, possibly empty) | tenant admin | `{domains: string[], reason}` -> `{allowedIdentityDomains}` | spec 13.2 |
| `POST /api/v1/endpoint/allowed-domains/reset?tenantId` | Stop managing from the console (laptops go back to their installer list). POST, not DELETE: the reason travels in the body | tenant admin | `{reason}` -> `{blockPersonalMicrosoft, allowedIdentityDomains: null}` | spec 13.2 |
| `GET /api/v1/endpoint/devices/{id}/policy` (existing, signed by the platform, called by the agent) | New optional block `allowedDomains` | device signature | `{managed: boolean, domains: string[], signature}`; absent for a tenant that does not manage a list | spec 15.3 |

Every admin call needs a **reason** (400 without one) and the caller must be an admin of that tenant.

## 3. Signed block

Signed on its own with the existing `device-policy` OpenBao transit key (so the policy signature every installed agent already checks does
not change by a byte). Canonical text, joined with `|`:

`iam-allowed-domains-v1 | tenantId | deviceId | policyId | policyVersion | issuedAtEpoch | expiresAtEpoch | managed | domains`

`domains` is the sorted, comma-separated list (empty text when `managed` is false or the list is empty). Binding to tenant, device, policy and
expiry is the same as the other blocks, so a block cannot be replayed to another device or after expiry. Older agents do not know the
field and ignore it (the agent's response type does not reject unknown fields); they keep using the installer list.

## 4. Agent behaviour (next agent release)

| Situation | What the agent does |
|---|---|
| Block absent | Nothing new: uses the installer list (applied at start-up), exactly as today. |
| Block verified, `managed` = true, non-empty list | Applies that list instead of the installer's, to Chrome and Edge, and re-applies on every start. Does this on the sync loop when the verified list differs from what it last applied. |
| Block verified, `managed` = true, empty list | Switches the restriction **off**: removes only the registry values this agent itself wrote (it records that it wrote them), never values set by someone else's Group Policy. Logged locally. |
| Block verified, `managed` = false | Returns to the installer list (applies it; if the installer list is empty, removes only what this agent wrote). |
| **Block absent after a console list was applied** | The same hand-back: the platform sends no block exactly when the tenant stops managing the list ("Stop managing here"), so an absent block with a remembered console list means "go back to the installer's list". With nothing from the console remembered, nothing changes. |
| Block present but the signature, tenant, device or expiry check fails | **Ignored.** The previous state stays. Logged as `agent.allowed_domains_rejected`. Never fails open and never takes the rest of the policy down. |
| Offline / policy expired | The last applied state stays (the browser rules live in the registry). |

New agent version is the minimum for this feature (`ALLOWED_DOMAINS_MIN_AGENT`, proposed `0.3.6`, confirmed at release). Windows only,
like the rest of the agent today.

## 5. Console

Endpoint Security page, next to the personal-Microsoft switch: **Allowed email domains**
- Status line: "Managed from the console: a.com, b.com" or "Not managed: each laptop uses the list in its installer".
- Add and remove domains (chips). **Save** needs a confirmation and a required **reason**.
- **Turn the restriction off** (empty list) is a separate button with a danger confirmation.
- **Stop managing from the console** returns laptops to their installer list.
- A notice when some enrolled laptops run an agent older than `ALLOWED_DOMAINS_MIN_AGENT`: "N laptops will ignore this until updated" (reuses
  the existing `agentOlderThan` helper).
- Input is checked in the browser with the same rule as the server, and the server is the real check.

## 6. Audit events (Guardrails Section 3 schema)

| Action | Actor | Notes |
|---|---|---|
| `tenant.allowed_domains.changed` | admin | reason; before and after lists (domains are not secret; at most 100) |
| `tenant.allowed_domains.reset_to_installer` | admin | reason |
| `agent.allowed_domains_rejected` / `agent.allowed_domains_applied` | agent (local log) | local event log only; the platform learns the effect from the agent's next heartbeat/event upload, as for other agent events |

## 7. Rollback and safety (D4)

1. **Instant, no deploy:** an administrator uses "Stop managing from the console"; laptops return to the installer list. Or the switch off by setting
   the column back to NULL on the server.
2. **Server:** git tag `stable-before-allowed-domains`; images of the deployed tenant service and admin console are tagged the same on the VM; the
   migration is additive (V17) with a tested undo script (`docs/rollback/tenant-V17-undo.sql`, drops the column and deletes its
   `flyway_schema_history` row) that must be run before an older tenant-svc image is started (Flyway refuses an older image on a newer schema).
   A Cloud SQL backup is taken before the migration touches the shared database.
3. **Agent:** a new version. The agent **never accepts an older release** (OQ-35), so a bad agent release is corrected by publishing a newer, fixed
   one, not by going back. Mitigation: the old behaviour is a strict subset (block absent = unchanged), the new code path is exercised by
   unit tests, and the first real run is on one laptop before publishing.
4. **A mistake in the list** can stop people signing in to Chrome/Edge with their company account: the console warns, requires a reason, and the
   previous list is in the audit entry so it can be restored.

## 8. Error handling

Standard pattern (Guardrails Section 2). Deviations: the agent treats any problem with the new block as "ignore it" (never as "apply a default",
never as "remove restrictions"); the server returns 400 with the offending domain named.

## 9. Success criteria (beyond the Definition of Done)

- A tenant that never uses the feature is byte-for-byte unchanged: no new field in its policy, same signatures.
- An administrator changes the list in the console and a laptop on the new agent has the new browser rules within a few minutes, without a new
  installer.
- A laptop on an older agent keeps working with its installer list and the console says so.
- A tampered, replayed or expired block is ignored and logged.
- Emptying the list removes only what the agent wrote.
- Every change is in the audit log with the admin, the reason and before/after.

## 10. Open questions / Tier-3 flags

See `docs/OPEN_QUESTIONS.md` OQ-45 to OQ-48.
