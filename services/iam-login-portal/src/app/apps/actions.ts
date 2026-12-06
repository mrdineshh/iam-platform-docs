"use server";

import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { config } from "@/lib/config";
import { endPlatformSession } from "@/lib/signOut";
import { rememberedTenant } from "@/lib/rememberedTenant";

/**
 * Ends the platform session behind the SSO cookie and clears the cookie, then
 * sends the person back to the sign-in page. Ending the session is best-effort:
 * if the auth service is unreachable or the session is already gone, the cookie
 * is still cleared, so this browser is signed out either way.
 */
export async function signOutAction(tenantOverride: string | null): Promise<void> {
  const jar = await cookies();
  const token = jar.get(config.ssoCookieName)?.value;

  await endPlatformSession(token);

  jar.delete(config.ssoCookieName);
  // Back to the SAME organization's sign-in page, even when this page was opened without ?tenant=.
  const tenant = tenantOverride ?? (await rememberedTenant());
  redirect(tenant ? `/portal?tenant=${encodeURIComponent(tenant)}` : "/portal");
}
