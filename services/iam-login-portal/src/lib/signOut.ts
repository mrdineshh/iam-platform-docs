import { config } from "./config";

/**
 * Ends the platform session behind an SSO cookie value. Best effort: if the auth service is unreachable or the session is already gone,
 * the caller still clears the cookie, so the browser is signed out either way. Shared by the launchpad's Sign out button and by the
 * page Google sends people to when they sign out of Google (app/saml/signout/route.ts).
 */
export async function endPlatformSession(token: string | undefined): Promise<void> {
  if (!token) return;
  try {
    await fetch(`${config.authSvcUrl}/api/v1/logout`, {
      method: "POST",
      headers: { "X-Session-Token": token },
      signal: AbortSignal.timeout(config.defaultTimeoutMs),
    });
  } catch {
    // The cookie is cleared by the caller regardless.
  }
}
