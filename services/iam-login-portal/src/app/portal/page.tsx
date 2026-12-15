import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { randomUUID } from "node:crypto";
import { LoginForm } from "../login/LoginForm";
import { SplitShell } from "../SplitShell";
import { config } from "@/lib/config";
import { sessionUsableHere, REAL_IP_HEADER } from "@/lib/networkCheck";
import { findTenantBySubdomain, resolveTenantSubdomain } from "@/lib/tenant";
import { rememberedTenant } from "@/lib/rememberedTenant";
import { brandStyle, safeLogoUrl } from "@/lib/branding";
import { POST_LOGIN_NEXT_COOKIE, safePostLoginNext } from "@/lib/deviceEnroll";
import { deviceSignInRequired } from "@/lib/deviceChallenge";

interface SearchParams {
  // Dev-only tenant override -- see resolveTenantSubdomain.
  tenant?: string;
}

/**
 * The direct, "no specific app yet" entry point -- what a user visits by
 * going straight to the platform instead of clicking "Sign in with SSO"
 * from an app like Pulse. Same LoginForm wizard as /login (group-based
 * policy/2FA, identical backend contract), but with no clientId/redirectUri
 * to complete an OIDC authorization for -- on success it just lands on
 * /apps, the launchpad, instead of bouncing back to a third-party app.
 */
export default async function PortalLoginPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  const params = await searchParams;
  const requestHeaders = await headers();
  // No ?tenant= in the link (a bookmark, the page after a sign-out): stay on the organization this browser last used, not the default one.
  const tenantOverride = params.tenant ?? (await rememberedTenant());

  // Already holding a live session -- skip the form entirely. A pending endpoint-agent enrollment
  // takes priority over the launchpad (the /device-enroll route clears that cookie once used; a
  // Server Component can't modify cookies itself).
  const cookieStore = await cookies();
  const ssoToken = cookieStore.get(config.ssoCookieName)?.value;
  // An existing sign-in counts only if the network rules still allow it here (docs/specs/continuous-network-check-SPEC.md); otherwise the
  // sign-in form below is shown, where the same rules decide again.
  if (ssoToken && (await sessionUsableHere(ssoToken, requestHeaders.get(REAL_IP_HEADER) ?? "", randomUUID()))) {
    redirect(safePostLoginNext(cookieStore.get(POST_LOGIN_NEXT_COOKIE)?.value) ?? appsUrl(tenantOverride));
  }

  const subdomain = resolveTenantSubdomain(requestHeaders.get("host"), tenantOverride);
  if (!subdomain) {
    redirect("/login/error?reason=tenant_unresolved");
  }

  const correlationId = randomUUID();
  let tenant;
  try {
    tenant = await findTenantBySubdomain(subdomain, correlationId);
  } catch {
    redirect("/login/error?reason=unavailable");
  }
  if (!tenant) {
    redirect("/login/error?reason=tenant_not_found");
  }

  const deviceSignIn = await deviceSignInRequired(tenant.id, correlationId);

  return (
    <SplitShell style={brandStyle(tenant.branding)}>
      <LoginForm
        deviceSignIn={deviceSignIn}
        clientId=""
        redirectUri=""
        scope="openid"
        state=""
        tenantOverride={tenantOverride}
        tenantName={tenant.name}
        logoUrl={safeLogoUrl(tenant.branding)}
        headline={tenant.branding?.headline}
      />
    </SplitShell>
  );
}

function appsUrl(tenantOverride: string | null): string {
  return tenantOverride ? `/apps?tenant=${encodeURIComponent(tenantOverride)}` : "/apps";
}
