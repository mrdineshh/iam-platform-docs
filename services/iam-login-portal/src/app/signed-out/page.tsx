import { headers } from "next/headers";
import { randomUUID } from "node:crypto";
import { BrandHeader } from "../BrandHeader";
import { SplitShell } from "../SplitShell";
import { brandStyle, safeLogoUrl } from "@/lib/branding";
import { findTenantBySubdomain, resolveTenantSubdomain, type Tenant } from "@/lib/tenant";
import { rememberedTenant } from "@/lib/rememberedTenant";

interface SearchParams {
  // Dev-only tenant override, passed through so "Sign in again" lands on the same organization.
  tenant?: string;
}

/**
 * Where people land after signing out of Google: their platform session has just been ended (app/saml/signout/route.ts). Dressed like the
 * sign-in page (same frame, the organization's logo and colour) and says nothing more than that they are signed out. If the organization
 * cannot be resolved the page still renders, just without the branding: a sign-out confirmation must never fail.
 */
export default async function SignedOutPage({ searchParams }: { searchParams: Promise<SearchParams> }) {
  const { tenant: asked } = await searchParams;
  // No ?tenant= in the address: use the organization this browser last signed in to, so "Sign in again" does not land on another company.
  const tenantOverride = asked ?? (await rememberedTenant());
  const signInAgain = tenantOverride ? `/portal?tenant=${encodeURIComponent(tenantOverride)}` : "/portal";

  let tenant: Tenant | null = null;
  try {
    const subdomain = resolveTenantSubdomain((await headers()).get("host"), tenantOverride);
    if (subdomain) tenant = await findTenantBySubdomain(subdomain, randomUUID());
  } catch {
    tenant = null;
  }

  return (
    <SplitShell style={tenant ? brandStyle(tenant.branding) : undefined}>
      {tenant && <BrandHeader tenantName={tenant.name} logoUrl={safeLogoUrl(tenant.branding)} />}
      <div className="login-form signed-out">
        <div className="signed-out__icon" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">
            <path d="M5 12.5l4.5 4.5L19 7.5" />
          </svg>
        </div>
        <h1>You have been signed out</h1>
        {tenant && <p className="signed-out__sub">Thank you for using {tenant.name}.</p>}
        <a className="signed-out__button" href={signInAgain}>
          Sign in again
        </a>
      </div>
    </SplitShell>
  );
}
