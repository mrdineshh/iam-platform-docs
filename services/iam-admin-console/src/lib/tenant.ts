import { config } from "./config";
import { http } from "./http";
import { lastTenantSubdomain } from "./lastTenant";
import type { Branding } from "./branding";

export interface Tenant {
  id: string;
  name: string;
  subdomain: string;
  status: "ACTIVE" | "SUSPENDED";
  createdAt: string;
  branding?: Branding | null;
}

/**
 * FR-6.2 subdomain resolution -- identical logic to
 * iam-login-portal's src/lib/tenant.ts resolveTenantSubdomain, reimplemented
 * here (browser-side, no shared code across the two frontend repos, same
 * "duplication is the cost of independence" reasoning used across every
 * backend client pair in this platform).
 */
export { rememberTenantSubdomain } from "./lastTenant";

// The console's own address is admin.<root domain>. That first label is the console, never an organization: reading it as one made
// every sign-in without ?tenant= fail with "No organization was found" (found live at GRT, 2026-12-14).
const CONSOLE_HOST_LABEL = "admin";

export function resolveTenantSubdomain(hostname: string, tenantOverride: string | null): string | null {
  // The explicit override always wins. This console is served from one
  // fixed hostname (admin.<rootDomain>) shared by every tenant -- it is
  // never itself "a tenant's subdomain" the way iam-login-portal's host
  // can be, even though "admin" happens to parse as one if the hostname
  // check runs first. Found live 2026-10-26 (docs/DECISIONS.md): once
  // ADMIN_CONSOLE_ROOT_DOMAIN was set to its real value, this function
  // started extracting "admin" from the hostname and silently ignoring
  // ?tenant=econz entirely -- checking the override first fixes it for
  // good, not just for the current root domain value.
  if (tenantOverride && tenantOverride.length > 0) return tenantOverride;

  const suffix = `.${config.rootDomain}`;
  if (hostname.endsWith(suffix)) {
    const subdomain = hostname.slice(0, -suffix.length);
    if (subdomain.length > 0 && subdomain !== CONSOLE_HOST_LABEL) return subdomain;
  }
  return lastTenantSubdomain();
}

export async function findTenantBySubdomain(subdomain: string): Promise<Tenant | null> {
  try {
    return await http.get<Tenant>(`${config.tenantSvcUrl}/api/v1/tenants/by-subdomain/${encodeURIComponent(subdomain)}`);
  } catch {
    return null;
  }
}

export async function getTenant(tenantId: string): Promise<Tenant> {
  return http.get<Tenant>(`${config.tenantSvcUrl}/api/v1/tenants/${tenantId}`);
}

/**
 * Onboards a brand-new tenant. No X-Session-Token -- there's no session to
 * hold yet at this point (this is how the very first tenant/user comes to
 * exist at all), matching iam-tenant-svc's POST /api/v1/tenants, which is
 * deliberately unauthenticated server-side (see contracts/iam-tenant-svc.yaml).
 */
export async function createTenant(name: string, subdomain: string, sessionToken: string): Promise<Tenant> {
  return http.post<Tenant>(`${config.tenantSvcUrl}/api/v1/tenants`, { name, subdomain }, { sessionToken });
}

/** True only for an administrator of the platform operator's own organization. */
export async function canOnboardTenants(sessionToken: string): Promise<boolean> {
  try {
    const r = await http.get<{ allowed: boolean }>(`${config.tenantSvcUrl}/api/v1/tenants/can-onboard`, { sessionToken });
    return r.allowed;
  } catch {
    return false;
  }
}
