// Last organization this browser signed in to. Only a non-secret hint, so the
// sign-in page still knows which organization to use after a sign-out or an
// automatic idle sign-out, when the URL no longer carries ?tenant=.
// Kept in its own module (no imports) so the HTTP client can use it without a circular import.
const LAST_TENANT_KEY = "iam-admin-console:last-tenant";

export function rememberTenantSubdomain(subdomain: string): void {
  try {
    localStorage.setItem(LAST_TENANT_KEY, subdomain);
  } catch {
    // Storage unavailable (private mode, quota): the hint is optional.
  }
}

export function lastTenantSubdomain(): string | null {
  try {
    return localStorage.getItem(LAST_TENANT_KEY);
  } catch {
    return null;
  }
}

/**
 * The sign-in page address after a sign-out, keeping the organization in the link (?tenant=) so the page never has to guess it
 * from the console's own address. `reason` shows why the person was signed out ("idle", "network").
 */
export function loginPath(reason?: "idle" | "network"): string {
  const params = new URLSearchParams();
  const tenant = lastTenantSubdomain();
  if (tenant) params.set("tenant", tenant);
  if (reason) params.set("reason", reason);
  const query = params.toString();
  return query ? `/login?${query}` : "/login";
}
