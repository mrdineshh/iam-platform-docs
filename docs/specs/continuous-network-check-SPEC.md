# Continuous network check for the console and portal -- SPEC

Status: BUILT 2026-12-14. Requested by the owner after GRT (Bala) asked that users reach the IAM portal only from the office network.
BRD: AP-2 / FR-4.4 ("IP restriction shall be continuously enforced for the full session duration ... if a session's source IP changes to a
non-compliant network after login, the platform shall terminate that session immediately"). No endpoint agent involved: the check uses the
public IP every request arrives from.

## 1. The gap

The sign-in IP/country rule was checked only when signing in. A person who signed in at the office kept using the admin console, My Apps and
SSO into apps from any other network until the session ended (console session up to 8 hours, portal sign-in cookie 1 hour). Apps behind the
PEP gateway were already re-checked on every request; the console and the portal were not.

## 2. Behaviour

Every request that carries a session and arrives through the public proxy is re-checked against the same merged policy as sign-in
(organization -> OU -> user, hard caps, blocks), using the request's current IP and country:

- Allowed: nothing changes.
- Refused by policy (e.g. the IP is not on the allowed list): the session is ended (same as the PEP gateway), audited as
  `enforcement.violation`, and the user is sent to the sign-in page with "You were signed out because you are no longer on an allowed network."
- The location or policy could not be checked (a platform service is down): the request is refused (never fail open), the session is kept.

Where:
- **Admin console API** (iam-tenant-svc, iam-policy-svc): a Spring MVC interceptor on `/api/v1/**`. Only requests with `X-Session-Token` AND
  `X-Forwarded-For` (i.e. from the browser through Caddy) are checked; service-to-service calls carry no forwarding header and are unaffected.
  It runs inside Spring MVC so its 401 carries the CORS headers the browser needs.
- **Login portal** (My Apps, portal landing, reuse of the sign-in cookie for OIDC and SAML SSO): checked server-side before the page or the
  SSO completion, with the IP from the portal's own real-IP header. A refused session is treated as no session.

The decision itself is made by iam-enforcement-svc's existing `POST /api/v1/enforce` (session + user status + device trust + geo + policy),
so the console, the portal and the gateway apply one rule.

## 3. Caching

- iam-enforcement-svc's policy-decision cache key now includes the IP (was tenant + user + country, so an IP change within the same country
  could reuse an "allowed" decision for 30 s).
- Each checking service caches an "allowed" answer for 30 s per (session token hash, IP), so a page that makes several calls costs one check.
  A refusal is never cached.

## 4. Errors

- Console API: 401 with `errorCode: "SESSION_NETWORK_DENIED"`; the console clears the session and shows the message above on the sign-in page.
- Check unavailable: 503 `errorCode: "SESSION_CHECK_UNAVAILABLE"`; the console shows "temporarily unavailable" and keeps the session.

## 5. Known limits

- Apps that hold their own session after SSO (Google Workspace, Pulse) do not come back to us on each click; use short app sessions, sign out
  everywhere with a logout URL, or the app's own network controls.
- Relies on the service ports not being reachable directly from the internet (OQ-62): a direct call to a service port can forge
  `X-Forwarded-For` or omit it.
- Impersonation ("switch to user") follows the target user's network rule.
