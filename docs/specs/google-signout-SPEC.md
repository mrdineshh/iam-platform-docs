# Google sign-out page -- spec

Status: built (2026-12-03). Owner request: when a person signs out of Google (Gmail), the next sign-in through Google must ask for the platform password and
second factor again, instead of being recognised from the platform's still-live session.
Traceability: not in the BRD (Google Workspace SAML has no single logout); a new, additive page. Question raised as OQ-53.

## 1. The problem
Two sessions exist: Google's, and the platform's (`iam_sso_session` cookie, session in iam-session-svc). Signing out of Google does not tell the platform, so the
platform still recognises the person and issues the SAML assertion without a password or second factor.

## 2. What it does
- `GET /saml/signout` on the login portal host. Google's SSO profile has a "Sign-out page URL" setting; Google sends the browser there after a Google sign-out.
- It ends the platform session behind the person's own SSO cookie (iam-auth-svc `POST /api/v1/logout`, which audits `session.terminated`), deletes the cookie,
  and redirects (relative Location) to `/signed-out`, which says so and links back to the sign-in page.
- Best effort: if the auth service is unreachable or there is no cookie, the cookie is still cleared and the person lands on the same page.
- The launchpad's Sign out button uses the same helper (`lib/signOut.ts`), so both paths end a session the same way.

## 3. Limits (said plainly)
- Only runs when the person actually signs out of Google. Closing the browser or a Google session timing out does not call it.
- It ends only the caller's own session (the one in their own cookie). It cannot be used to end anyone else's.
- Applies to the people covered by the SSO profile where the URL is set.

## 4. Setting it up in Google Admin
Security -> Authentication -> SSO with third-party IdP -> the SSO profile -> **Sign-out page URL** = `https://<login portal host>/saml/signout`
(for the demo: `https://login.34-71-129-0.sslip.io/saml/signout`). Test: sign in to Gmail, sign out of Gmail, sign in again: the platform asks for the password and code.

## 5. Audit and errors
`session.terminated` (existing, reason "logout") is written by iam-auth-svc when a live session is ended. No new event is needed. No error is ever shown for a failed
logout call; the person is signed out of this browser either way.

## 6. Rollback
Additive only: a new route and a new page, no data change. Rolling back = remove the URL from Google Admin and redeploy the previous portal image (tag
`stable-before-google-signout`).

## 7. Success criteria
1. A request with a live SSO cookie ends that session and clears the cookie (tested).
2. A request with no cookie, or with the auth service down, still clears the cookie and lands on the signed-out page (tested).
3. The redirect is always to the portal's own `/signed-out` page, never to a caller-supplied address (tested).
4. After a Google sign-out, signing in through Google asks for the password and the second factor (verified by the owner on a real Gmail account).
