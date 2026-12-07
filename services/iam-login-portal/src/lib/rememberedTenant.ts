import { cookies } from "next/headers";

/**
 * The organization this browser last signed in to. The portal serves every organization from one address, so which one a page belongs to
 * normally travels in the link (`?tenant=`). A page opened WITHOUT it (a bookmark of /portal, the page after a sign-out, "Sign in again")
 * used to fall back to the platform's default organization, which showed people another company's sign-in page. Falling back to the
 * organization they last used (and only then to the default) keeps them on their own.
 *
 * It is a hint, never a credential: it only picks which sign-in page is shown, and an explicit `?tenant=` always wins. The value is a
 * subdomain, validated before use, so a hand-edited cookie can never carry anything else into a redirect or a lookup.
 */
export const TENANT_COOKIE = "iam_tenant";
export const TENANT_COOKIE_MAX_AGE_SECONDS = 60 * 60 * 24 * 30;

const SUBDOMAIN = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

export function validRememberedTenant(value: string | undefined | null): string | null {
  return value && SUBDOMAIN.test(value) ? value : null;
}

/** For server components and server actions. */
export async function rememberedTenant(): Promise<string | null> {
  return validRememberedTenant((await cookies()).get(TENANT_COOKIE)?.value);
}
