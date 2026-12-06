import { NextResponse, type NextRequest } from "next/server";
import { config } from "../../../lib/config";
import { endPlatformSession } from "../../../lib/signOut";
import { TENANT_COOKIE, validRememberedTenant } from "../../../lib/rememberedTenant";

/**
 * The "Sign-out page URL" for Google Workspace's SSO profile (docs/specs/google-signout-SPEC.md). When someone signs out of Google, Google
 * sends their browser here; this ends their platform session and clears the SSO cookie, so the next sign-in through Google asks for the
 * password and the second factor again instead of being recognised from this session.
 *
 * Reached by the browser itself (a redirect from Google), so it is a plain GET that carries the SSO cookie. It never reveals anything and
 * only ever ends the caller's own session. The redirect is a RELATIVE Location (behind the reverse proxy `request.url` is the container's
 * internal address, see app/device-enroll/route.ts).
 */
export async function GET(request: NextRequest) {
  await endPlatformSession(request.cookies.get(config.ssoCookieName)?.value);

  // The link's ?tenant= wins; a link without it falls back to the organization this browser last signed in to.
  const tenant = request.nextUrl.searchParams.get("tenant") ?? validRememberedTenant(request.cookies.get(TENANT_COOKIE)?.value);
  const target = tenant ? `/signed-out?tenant=${encodeURIComponent(tenant)}` : "/signed-out";
  const response = new NextResponse(null, { status: 302, headers: { Location: target, "Cache-Control": "no-store" } });
  response.cookies.delete(config.ssoCookieName);
  return response;
}
