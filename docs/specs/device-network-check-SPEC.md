# Laptop network check: sign the user out when their enrolled laptop leaves an allowed network -- SPEC

Status: BUILT 2026-12-14 (server side deployed; agent side built and tested, release pending the owner's signing step).
Requested by the owner after GRT (Bala): users must be able to use the IAM and Gmail only from the office network. Our console and portal
re-check the IP on every request (docs/specs/continuous-network-check-SPEC.md), but Gmail runs on Google's own session and never asks us
again, so the IAM alone cannot cut it. The enrolled laptop's agent can: it sees the network change and every heartbeat reaches us through
the public proxy, which tells us the laptop's public IP.
BRD: FR-4.4 (terminate a session when the source IP becomes non-compliant), AP-2, FR-5.4. Windows agent only (the only agent that exists).

## 1. Behaviour

When the organization switches **"Sign users out when their laptop leaves an allowed network"** on (off by default, super admin only,
reason audited):

1. Every heartbeat the platform records the laptop's public IP (the address the public proxy saw, never one the agent reports).
2. When that IP is different from the last one checked for this laptop, the platform asks the PEP (iam-enforcement-svc) whether the
   laptop's **owner** may be on that network, using the same merged policy as sign-in (organization -> OU -> user, hard caps, blocks).
3. If the PEP says the policy refuses it, the platform signs the owner out everywhere: IAM sessions, the apps with a logout URL, and Google
   Workspace (Admin API `users.signOut`). This is the same step as an admin's "Sign out everywhere", with the system as the actor.
4. Each (laptop, IP) is acted on once. A laptop that stays on the refused network does not sign the user out again at every heartbeat; the IAM
   itself refuses a new sign-in from that network anyway.

Never fails open and never signs anyone out by mistake:
- A check that could not be made (location unknown, policy service down) is retried at the next heartbeat; the IP is only remembered after
  a conclusive answer.
- Only an actual policy refusal signs the user out (the PEP's `shouldTerminate`).
- If the request did not come through the public proxy (no `X-Forwarded-For`), nothing is checked.

## 2. Faster detection on the laptop (agent)

Without a change the platform learns the new network at the next heartbeat (every 60 seconds since 2026-12-14; it was 5 minutes). The agent shortens that:
every 10 seconds it reads the laptop's local outbound address (a UDP "connect" that sends no packet). When it changes it waits 3 seconds for
the new network to settle and sends a heartbeat at once, retrying every 10 seconds (up to 5 times) while the new network is not usable yet.

Limit: two networks that hand out the same private address (for example 192.168.1.x at the office and at home) look identical to the agent,
so then detection falls back to the normal heartbeat interval: 60 seconds (the signed policy's `heartbeatIntervalSeconds`, server-side for every laptop; the agent accepts 30 s at the lowest).
The policy's validity stays 15 minutes (`policyValiditySeconds`), so the shorter heartbeat does not make a short outage look like an expired policy.

## 3. Data (tenant-svc V20)

- `tenant_device_network_rule(tenant_id PK, sign_out_on_network_change bool default false, updated_at, updated_by)` -- no row = off.
- `iam_device_heartbeats.last_checked_ip varchar(64) null` -- the last IP given a conclusive answer.
Undo: `docs/rollback/tenant-V20-undo.sql`.

## 4. API

- `GET|PUT /api/v1/endpoint/network-rule?tenantId=` (admin to read, super admin to change, reason required). Body `{signOutOnNetworkChange, reason}`.
- iam-enforcement-svc `POST /internal/network-check` `{tenantId, userId, sourceIp}` -> `{allowed, reason, shouldTerminate, country, policyScopeApplied}`.
  Internal only: refused (404) when the request carries any `X-Forwarded-*` header, i.e. came through the public proxy.
- The heartbeat request does not change; older agents work (checked at their normal heartbeat).

## 5. Audit

- `tenant.device_network_rule.enabled|disabled` (admin, with reason).
- `device.network_violation` (actor: the device; reason: owner, IP, what was signed out).
- `session.signed_out_network` (system actor) with the per-target result, as for "Sign out everywhere".
- `enforcement.violation` from the PEP (as for any policy refusal).

## 6. Success criteria

- Switch off: nothing changes for anyone. Switch on: a laptop heartbeat from an allowed IP changes nothing; from a refused IP signs the owner
  out once; an inconclusive check signs nobody out and is retried; an unchanged IP is not checked again.
- Agent: a changed local address triggers a heartbeat within about 15 seconds; no change, no extra heartbeats.

## 7. Known limits

- Only laptops with the agent. A phone with Gmail is not covered (use Google session control or Context-Aware Access).
- The platform knows the laptop's network only when it hears from it; a laptop that is switched off or offline is not checked.
- Relies on the service ports not being reachable directly from the internet (OQ-62): a direct call to a service port can forge
  `X-Forwarded-For`.
- Signing the user out also signs out their other devices; a user working legitimately at the office on a second laptop must sign in again
  when their first laptop moves to a refused network.
- Google sign-out needs the customer's `admin.directory.user.security` scope (OQ-64).
